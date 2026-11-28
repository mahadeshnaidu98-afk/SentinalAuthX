"""
SentinelAuth X — Production GeoIP, Reverse-Proxy IP Intelligence & Threat Reputation

Provides:
  1. Authoritative client IP extraction with strict trusted reverse-proxy traversal (RFC 7239).
  2. IPv4 & IPv6 parsing, private/loopback/link-local/reserved classification using `ipaddress`.
  3. Configurable real-world GeoIP resolution (HTTP provider, offline MaxMind DB, safe fallback).
     Distinguishes clearly between 'resolved', 'unknown', 'private_reserved', 'provider_unavailable', and 'simulated'.
  4. Configurable Tor exit node & VPN/datacenter reputation feeds with validation, freshness tracking,
     and safe fallback.
  5. Impossible travel velocity evaluation with Null-Island (0,0) and missing-intel guards.
"""

import ipaddress
import json
import logging
import os
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models import LocationModel
from app.risk_engine import (
    MAX_PLAUSIBLE_VELOCITY_KMH,
    MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM,
    haversine_distance_km,
)

logger = logging.getLogger("sentinelauth.location")

# Known simulation / testing prefixes (deterministic baseline regression preservation)
DEV_SIMULATION_PREFIXES = {
    "198.51.100.": {"city": "Frankfurt", "country": "DE", "lat": 50.1109, "lon": 8.6821, "is_vpn": True},
    "10.99.": {"city": "Unknown", "country": "KP", "lat": 39.0392, "lon": 125.7625, "is_vpn": True},
    "203.0.113.": {"city": "Sydney", "country": "AU", "lat": -33.8688, "lon": 151.2093, "is_vpn": True},
    "185.220.": {"city": "Amsterdam", "country": "NL", "lat": 52.3676, "lon": 4.9041, "is_tor": True, "is_vpn": True},
    "194.26.": {"city": "Reykjavik", "country": "IS", "lat": 64.1466, "lon": -21.9426, "is_vpn": True},
}

LOOPBACK_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]

# RFC 5737 & RFC 3849 Documentation / Test IP Ranges (must never be assigned real geolocation)
DOCUMENTATION_TEST_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),    # IPv6 Documentation prefix
]

# Standard private and loopback networks (used when TRUSTED_PROXY_CIDRS is unset in dev/test)
STANDARD_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

# Static baseline Tor exit node ranges & datacenter VPN subnets (RFC 5737 test nets + documented relays)
STATIC_TOR_EXIT_SUBNETS = [
    ipaddress.ip_network("185.220.101.0/24"),
    ipaddress.ip_network("185.220.102.0/24"),
    ipaddress.ip_network("185.220.100.0/24"),
    ipaddress.ip_network("195.176.3.0/24"),
    ipaddress.ip_network("194.26.29.0/24"),
]

STATIC_DATACENTER_VPN_SUBNETS = [
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("104.244.72.0/21"),
    ipaddress.ip_network("198.98.48.0/20"),
]


class IPParser:
    """Robust IP parsing, classification, and trusted reverse-proxy extraction."""

    @staticmethod
    def parse_ip(ip_str: Optional[str]) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """Parses a string into an IPv4 or IPv6 object; returns None if invalid."""
        if not ip_str or not isinstance(ip_str, str):
            return None
        cleaned = ip_str.strip()
        if cleaned.startswith("[") and "]" in cleaned:
            cleaned = cleaned[1:cleaned.find("]")]
        elif ":" in cleaned and cleaned.count(":") == 1:
            cleaned = cleaned.split(":", 1)[0]
        try:
            return ipaddress.ip_address(cleaned)
        except ValueError:
            return None

    @staticmethod
    def is_documentation_or_test_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Determines if an IP belongs to RFC 5737 / RFC 3849 documentation or test IP ranges."""
        return any(ip_obj in net for net in DOCUMENTATION_TEST_NETWORKS)

    @staticmethod
    def is_private_or_loopback(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Determines if an IP address is private, loopback, link-local, unspecified, or reserved."""
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )

    @classmethod
    def classify_ip(cls, ip_str: Optional[str]) -> Tuple[Optional[ipaddress.IPv4Address | ipaddress.IPv6Address], str]:
        """
        Parses and classifies an IP string into one of:
          'invalid', 'documentation_test', 'loopback', 'link_local',
          'private', 'reserved', 'multicast', 'unspecified', 'public'.
        """
        ip_obj = cls.parse_ip(ip_str)
        if not ip_obj:
            return None, "invalid"
        if cls.is_documentation_or_test_ip(ip_obj):
            return ip_obj, "documentation_test"
        if ip_obj.is_loopback:
            return ip_obj, "loopback"
        if ip_obj.is_link_local:
            return ip_obj, "link_local"
        if ip_obj.is_unspecified:
            return ip_obj, "unspecified"
        if ip_obj.is_multicast:
            return ip_obj, "multicast"
        if ip_obj.is_private:
            return ip_obj, "private"
        if ip_obj.is_reserved:
            return ip_obj, "reserved"
        return ip_obj, "public"

    @classmethod
    def _parse_proxy_cidrs(cls, proxy_sources: List[str]) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for ps in proxy_sources:
            try:
                nets.append(ipaddress.ip_network(ps, strict=False))
            except ValueError:
                parsed_single = cls.parse_ip(ps)
                if parsed_single:
                    suffix = "/32" if parsed_single.version == 4 else "/128"
                    nets.append(ipaddress.ip_network(f"{parsed_single}{suffix}"))
        return nets

    @classmethod
    def extract_client_ip(
        cls,
        remote_addr: Optional[str],
        headers: Optional[Dict[str, str]] = None,
        trusted_proxies: Optional[List[str]] = None,
    ) -> str:
        """
        Securely resolves the originating client IP following RFC 7239 guidelines.
        Inspects X-Forwarded-For / X-Real-IP ONLY if the immediate peer is a trusted proxy.
        - If explicit TRUSTED_PROXY_CIDRS or `trusted_proxies` is configured, only loopback
          (when TRUST_PRIVATE_PROXIES=true) plus those explicit CIDRs are trusted.
        - Traverses X-Forwarded-For right-to-left to prevent header-spoofing injection attacks.
        """
        raw_headers = {k.lower(): v for k, v in (headers or {}).items()}
        peer_ip = cls.parse_ip(remote_addr)

        if not peer_ip:
            return "127.0.0.1"

        env_proxies_raw = os.getenv("TRUSTED_PROXY_CIDRS", "").strip()
        env_proxy_list = [p.strip() for p in env_proxies_raw.split(",") if p.strip()] if env_proxies_raw else []
        explicit_sources = list(trusted_proxies or []) + env_proxy_list
        configured_trusted = cls._parse_proxy_cidrs(explicit_sources)

        trust_private_env = os.getenv("TRUST_PRIVATE_PROXIES", "").strip().lower()
        if configured_trusted:
            # Explicit proxy list configured: do NOT implicitly trust all RFC 1918 networks unless explicitly requested
            trust_private = trust_private_env in ("true", "1", "yes")
            base_nets = STANDARD_PRIVATE_NETWORKS if trust_private else LOOPBACK_NETWORKS
            trusted_nets = base_nets + configured_trusted
        else:
            # No explicit proxy CIDRs set: honor TRUST_PRIVATE_PROXIES (defaults to true in dev/test, false only if explicitly disabled)
            trust_private = trust_private_env not in ("false", "0", "no")
            trusted_nets = STANDARD_PRIVATE_NETWORKS if trust_private else LOOPBACK_NETWORKS

        is_peer_trusted = any(peer_ip in net for net in trusted_nets)

        if not is_peer_trusted:
            return str(peer_ip)

        xff = raw_headers.get("x-forwarded-for")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            # Traverse right-to-left; stop at the first non-trusted public IP
            for candidate in reversed(parts):
                cand_obj = cls.parse_ip(candidate)
                if cand_obj and not any(cand_obj in net for net in trusted_nets):
                    return str(cand_obj)
            if parts:
                valid_left = cls.parse_ip(parts[0])
                if valid_left:
                    return str(valid_left)

        x_real_ip = raw_headers.get("x-real-ip")
        if x_real_ip:
            cand = cls.parse_ip(x_real_ip)
            if cand:
                return str(cand)

        return str(peer_ip)


class IPReputationService:
    """
    Evaluates IP reputation against Tor exit nodes and VPN/datacenter prefixes.
    Supports configurable external/file threat intelligence feeds with entry validation,
    freshness timestamps, staleness tracking, and safe fallback.
    """

    _feed_lock = threading.Lock()
    _tor_exit_ips: Set[str] = set()
    _tor_exit_subnets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    _custom_vpn_subnets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    _tor_feed_meta: Dict[str, Any] = {
        "source": "static_baseline",
        "lastUpdatedAt": None,
        "entryCount": 0,
        "rejectedEntries": 0,
        "lastError": None,
    }
    _vpn_feed_meta: Dict[str, Any] = {
        "source": "static_baseline",
        "lastUpdatedAt": None,
        "entryCount": 0,
        "rejectedEntries": 0,
        "lastError": None,
    }

    @classmethod
    def reset_feeds(cls) -> None:
        """Clears dynamically loaded feed entries (for testing)."""
        cls._tor_exit_ips.clear()
        cls._tor_exit_subnets.clear()
        cls._custom_vpn_subnets.clear()
        cls._tor_feed_meta = {
            "source": "static_baseline",
            "lastUpdatedAt": None,
            "entryCount": 0,
            "rejectedEntries": 0,
            "lastError": None,
        }
        cls._vpn_feed_meta = {
            "source": "static_baseline",
            "lastUpdatedAt": None,
            "entryCount": 0,
            "rejectedEntries": 0,
            "lastError": None,
        }

    @classmethod
    def load_feed_lines(
        cls,
        lines: List[str],
        feed_type: str = "tor",
        source: str = "configured_feed",
        updated_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Parses, validates, and loads IP/CIDR entries from a threat feed.
        Rejects malformed entries without crashing.
        """
        valid_ips: Set[str] = set()
        valid_nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        rejected = 0

        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Handle inline comments or CSV first column
            token = line.split("#", 1)[0].split(",", 1)[0].strip()
            if not token:
                continue
            try:
                if "/" in token:
                    valid_nets.append(ipaddress.ip_network(token, strict=False))
                else:
                    parsed = ipaddress.ip_address(token)
                    valid_ips.add(str(parsed))
            except ValueError:
                rejected += 1

        ts = (updated_at or datetime.now(timezone.utc)).isoformat()
        total_valid = len(valid_ips) + len(valid_nets)
        meta = {
            "source": source,
            "lastUpdatedAt": ts,
            "entryCount": total_valid,
            "rejectedEntries": rejected,
            "lastError": None,
        }

        with cls._feed_lock:
            if feed_type == "tor":
                cls._tor_exit_ips = valid_ips
                cls._tor_exit_subnets = valid_nets
                cls._tor_feed_meta = meta
            elif feed_type == "vpn":
                for ip_s in valid_ips:
                    addr = ipaddress.ip_address(ip_s)
                    suffix = "/32" if addr.version == 4 else "/128"
                    valid_nets.append(ipaddress.ip_network(f"{addr}{suffix}"))
                cls._custom_vpn_subnets = valid_nets
                cls._vpn_feed_meta = meta

        return meta

    @classmethod
    def _fetch_feed_content(cls, url_or_path: str, timeout: Optional[float] = None) -> List[str]:
        effective_timeout = timeout if timeout is not None else float(
            os.getenv("REPUTATION_FEED_TIMEOUT_SECONDS", "5.0")
        )
        if url_or_path.startswith("http://") or url_or_path.startswith("https://"):
            req = urllib.request.Request(
                url_or_path,
                headers={"User-Agent": "SentinelAuth-X-Reputation-Engine/1.0"},
            )
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Feed HTTP status {resp.status}")
                return resp.read().decode("utf-8", errors="replace").splitlines()
        p = Path(url_or_path)
        if not p.is_file():
            raise FileNotFoundError(f"Feed file not found: {url_or_path}")
        return p.read_text(encoding="utf-8", errors="replace").splitlines()

    @classmethod
    def refresh_reputation_feeds(cls, force: bool = False) -> Dict[str, Any]:
        """
        Refreshes configurable Tor and VPN feeds from environment URLs or file paths.
        On failure, retains previously validated entries and records error/staleness safely.
        """
        ttl = int(os.getenv("REPUTATION_FEED_TTL_SECONDS", "3600"))
        now = datetime.now(timezone.utc)

        tor_source = os.getenv("TOR_EXIT_FEED_URL") or os.getenv("TOR_EXIT_FEED_PATH")
        if tor_source and tor_source.strip():
            last_ts = cls._tor_feed_meta.get("lastUpdatedAt")
            needs_refresh = force or not last_ts or (
                (now - datetime.fromisoformat(last_ts)).total_seconds() >= ttl
            )
            if needs_refresh:
                try:
                    lines = cls._fetch_feed_content(tor_source.strip())
                    cls.load_feed_lines(lines, feed_type="tor", source=tor_source.strip(), updated_at=now)
                except Exception as exc:
                    cls._tor_feed_meta["lastError"] = str(type(exc).__name__)
                    logger.warning(f"Tor reputation feed refresh failed: {type(exc).__name__}")

        vpn_source = os.getenv("VPN_FEED_URL") or os.getenv("VPN_FEED_PATH")
        if vpn_source and vpn_source.strip():
            last_ts = cls._vpn_feed_meta.get("lastUpdatedAt")
            needs_refresh = force or not last_ts or (
                (now - datetime.fromisoformat(last_ts)).total_seconds() >= ttl
            )
            if needs_refresh:
                try:
                    lines = cls._fetch_feed_content(vpn_source.strip())
                    cls.load_feed_lines(lines, feed_type="vpn", source=vpn_source.strip(), updated_at=now)
                except Exception as exc:
                    cls._vpn_feed_meta["lastError"] = str(type(exc).__name__)
                    logger.warning(f"VPN reputation feed refresh failed: {type(exc).__name__}")

        return cls.get_feed_health()

    @classmethod
    def get_feed_health(cls, current_time: Optional[datetime] = None) -> Dict[str, Any]:
        """Evaluates freshness and operational status of configured threat reputation feeds."""
        max_stale = int(os.getenv("REPUTATION_FEED_MAX_STALE_SECONDS", "86400"))
        now = current_time or datetime.now(timezone.utc)

        def _check_stale(meta: Dict[str, Any]) -> bool:
            ts_str = meta.get("lastUpdatedAt")
            if not ts_str:
                return False
            try:
                ts = datetime.fromisoformat(ts_str)
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                return (now - ts).total_seconds() > max_stale
            except Exception:
                return True

        tor_stale = _check_stale(cls._tor_feed_meta)
        vpn_stale = _check_stale(cls._vpn_feed_meta)
        return {
            "torFeed": {**cls._tor_feed_meta, "isStale": tor_stale},
            "vpnFeed": {**cls._vpn_feed_meta, "isStale": vpn_stale},
            "anyStale": tor_stale or vpn_stale,
        }

    @classmethod
    def is_tor_exit_node(cls, ip: str) -> bool:
        """Checks whether the IP belongs to a known Tor exit relay."""
        ip_obj = IPParser.parse_ip(ip)
        if not ip_obj:
            return False

        if str(ip_obj) in cls._tor_exit_ips:
            return True

        for subnet in STATIC_TOR_EXIT_SUBNETS + cls._tor_exit_subnets:
            if ip_obj in subnet:
                return True
        return False

    @classmethod
    def is_vpn_or_datacenter(cls, ip: str) -> bool:
        """Checks whether the IP is from a commercial VPN provider or cloud datacenter."""
        ip_obj = IPParser.parse_ip(ip)
        if not ip_obj:
            return False

        for subnet in STATIC_DATACENTER_VPN_SUBNETS + cls._custom_vpn_subnets:
            if ip_obj in subnet:
                return True

        for prefix, meta in DEV_SIMULATION_PREFIXES.items():
            if ip.startswith(prefix) and meta.get("is_vpn"):
                return True

        return False

    @classmethod
    def evaluate_reputation(cls, ip: str) -> Dict[str, Any]:
        """Produces a threat reputation assessment with feed freshness metadata."""
        if (
            os.getenv("TOR_EXIT_FEED_URL")
            or os.getenv("TOR_EXIT_FEED_PATH")
            or os.getenv("VPN_FEED_URL")
            or os.getenv("VPN_FEED_PATH")
        ):
            cls.refresh_reputation_feeds(force=False)

        is_tor = cls.is_tor_exit_node(ip)
        is_vpn = cls.is_vpn_or_datacenter(ip)
        threat_score = 0
        categories: List[str] = []

        if is_tor:
            threat_score += 45
            categories.append("TOR_EXIT_NODE")
        if is_vpn:
            threat_score += 35
            categories.append("ANONYMOUS_PROXY_OR_VPN")

        health = cls.get_feed_health()
        has_dynamic = bool(
            cls._tor_feed_meta.get("lastUpdatedAt") or cls._vpn_feed_meta.get("lastUpdatedAt")
        )
        if health["anyStale"]:
            feed_status = "stale"
        elif has_dynamic:
            feed_status = "fresh"
        else:
            feed_status = "static_baseline"

        return {
            "ip": ip,
            "isTor": is_tor,
            "isVpn": is_vpn,
            "threatScore": min(100, threat_score),
            "threatCategories": categories,
            "feedStatus": feed_status,
            "feedStale": health["anyStale"],
        }


class GeoIPService:
    """
    Authoritative GeoIP resolution supporting offline MaxMind GeoLite2 databases and HTTP providers,
    with strict Null-Island (0,0) protection, sanitization, and explicit resolution state classification.
    """

    _reader_lock = threading.Lock()
    _cached_reader = None
    _cached_reader_path: Optional[str] = None
    _cached_reader_mtime: Optional[float] = None

    _asn_reader_lock = threading.Lock()
    _cached_asn_reader = None
    _cached_asn_path: Optional[str] = None
    _cached_asn_mtime: Optional[float] = None

    @classmethod
    def _resolve_db_file(cls, raw_env_val: str) -> str:
        raw = raw_env_val.strip()
        if not raw:
            return ""
        p = Path(raw)
        if p.is_file():
            return str(p.resolve())
        backend_dir = Path(__file__).resolve().parents[2]
        if (backend_dir / raw).is_file():
            return str((backend_dir / raw).resolve())
        repo_root = Path(__file__).resolve().parents[3]
        if (repo_root / raw).is_file():
            return str((repo_root / raw).resolve())
        return raw

    @classmethod
    def _get_mmdb_path(cls) -> str:
        """Returns the configured GeoIP database path from environment (supporting both modern and legacy names)."""
        return cls._resolve_db_file(os.getenv("GEOIP_DATABASE_PATH") or os.getenv("MAXMIND_DB_PATH", ""))

    @classmethod
    def _get_asn_mmdb_path(cls) -> str:
        """Returns the optional MaxMind ASN database path from environment if configured."""
        return cls._resolve_db_file(os.getenv("GEOIP_ASN_DATABASE_PATH") or os.getenv("MAXMIND_ASN_DB_PATH", ""))

    @classmethod
    def close_reader(cls) -> None:
        """Closes any active cached MaxMind database readers (for testing or reconfiguration)."""
        with cls._reader_lock:
            if cls._cached_reader is not None:
                try:
                    cls._cached_reader.close()
                except Exception:
                    pass
                cls._cached_reader = None
                cls._cached_reader_path = None
                cls._cached_reader_mtime = None
        with cls._asn_reader_lock:
            if cls._cached_asn_reader is not None:
                try:
                    cls._cached_asn_reader.close()
                except Exception:
                    pass
                cls._cached_asn_reader = None
                cls._cached_asn_path = None
                cls._cached_asn_mtime = None

    @classmethod
    def _get_reader(cls, db_path: str):
        """Thread-safe retrieval of a cached geoip2 Reader, auto-reloading if the file was updated."""
        import geoip2.database

        p = Path(db_path)
        if not p.is_file():
            raise FileNotFoundError(f"GeoIP database file not found: {p.name}")

        mtime = p.stat().st_mtime
        with cls._reader_lock:
            if (
                cls._cached_reader is not None
                and cls._cached_reader_path == db_path
                and cls._cached_reader_mtime == mtime
            ):
                return cls._cached_reader

            if cls._cached_reader is not None:
                try:
                    cls._cached_reader.close()
                except Exception:
                    pass

            cls._cached_reader = geoip2.database.Reader(db_path)
            cls._cached_reader_path = db_path
            cls._cached_reader_mtime = mtime
            return cls._cached_reader

    @staticmethod
    def _is_valid_coordinates(lat: Any, lon: Any) -> bool:
        """Validates coordinate bounds and rejects Null-Island (0, 0) placeholders."""
        if lat is None or lon is None:
            return False
        try:
            f_lat = float(lat)
            f_lon = float(lon)
        except (TypeError, ValueError):
            return False
        if not (-90.0 <= f_lat <= 90.0 and -180.0 <= f_lon <= 180.0):
            return False
        if abs(f_lat) < 1e-6 and abs(f_lon) < 1e-6:
            return False
        return True

    @classmethod
    def get_provider_status(cls) -> Dict[str, Any]:
        """Returns non-secret operational configuration status for GeoIP resolution."""
        provider_pref = os.getenv("GEOIP_PROVIDER", "auto").strip().lower()
        http_url = os.getenv("GEOIP_HTTP_URL", "").strip()
        mmdb_path = cls._get_mmdb_path()

        mmdb_ready = False
        db_metadata = None
        if mmdb_path and Path(mmdb_path).is_file():
            try:
                import geoip2.database  # noqa: F401
                reader = cls._get_reader(mmdb_path)
                meta = reader.metadata()
                mmdb_ready = True
                build_date = (
                    datetime.fromtimestamp(meta.build_epoch, tz=timezone.utc).isoformat()
                    if meta.build_epoch
                    else None
                )
                db_metadata = {
                    "databaseType": meta.database_type,
                    "ipVersion": meta.ip_version,
                    "nodeCount": meta.node_count,
                    "buildDate": build_date,
                }
            except Exception as exc:
                mmdb_ready = False
                db_metadata = {"error": type(exc).__name__}

        if provider_pref == "none":
            configured = False
            active_provider = "none"
        elif provider_pref == "maxmind":
            configured = bool(mmdb_path)
            active_provider = "maxmind" if mmdb_ready else "maxmind_unconfigured_or_missing"
        elif provider_pref == "http":
            configured = bool(http_url)
            active_provider = "http" if http_url else "http_unconfigured"
        else:
            configured = bool(http_url or mmdb_ready)
            active_provider = "maxmind" if mmdb_ready else ("http" if http_url else "unconfigured")

        return {
            "configured": configured,
            "provider": active_provider,
            "maxmindAvailable": mmdb_ready,
            "databasePath": Path(mmdb_path).name if mmdb_path else None,
            "databaseMetadata": db_metadata,
            "httpProviderConfigured": bool(http_url),
        }

    @classmethod
    def _resolve_via_maxmind(cls, ip: str, db_path: str) -> Optional[LocationModel]:
        try:
            reader = cls._get_reader(db_path)
            resp = reader.city(ip)
        except ImportError:
            logger.warning("GeoIP: 'geoip2' package is not installed.")
            return None
        except (FileNotFoundError, OSError):
            logger.warning("GeoIP: MaxMind database file not found or inaccessible.")
            return None
        except Exception as exc:
            exc_name = type(exc).__name__
            if exc_name == "AddressNotFoundError":
                # Address is unmapped in the database -> genuine unknown resolution
                return LocationModel(
                    city="Unknown",
                    country="Unknown",
                    country_code=None,
                    region=None,
                    timezone=None,
                    latitude=None,
                    longitude=None,
                    resolutionStatus="unknown",
                    provider="maxmind",
                )
            # Corrupt database (e.g. InvalidDatabaseError) or I/O failure -> provider failed
            logger.warning(f"GeoIP: MaxMind database lookup error: {exc_name}")
            return None

        country_code = (resp.country.iso_code or "").upper() or None
        country_name = resp.country.name or country_code or "Unknown"
        city = resp.city.name or "Unknown"
        subdivision = resp.subdivisions.most_specific
        region = subdivision.name or subdivision.iso_code or None
        tz = resp.location.time_zone or None
        lat = resp.location.latitude
        lon = resp.location.longitude
        raw_acc = getattr(resp.location, "accuracy_radius", None)
        accuracy_radius = int(raw_acc) if raw_acc is not None else None
        is_test_db = "test" in Path(db_path).name.lower()

        if not cls._is_valid_coordinates(lat, lon):
            lat, lon = None, None
        else:
            lat, lon = float(lat), float(lon)

        if (not country_code or country_name in ("UNKNOWN", "Unknown", "")) and city == "Unknown" and lat is None:
            return LocationModel(
                city="Unknown",
                country="Unknown",
                country_code=None,
                region=None,
                timezone=None,
                latitude=None,
                longitude=None,
                resolutionStatus="unknown",
                provider="maxmind",
                isTestDatabase=is_test_db,
            )

        asn_num, asn_org = cls._resolve_asn_via_maxmind(ip)

        return LocationModel(
            city=city,
            country=country_name,
            country_code=country_code,
            region=region,
            timezone=tz,
            latitude=lat,
            longitude=lon,
            accuracyRadius=accuracy_radius,
            isp=asn_org,
            asn=asn_num,
            networkProvider=asn_org,
            resolutionStatus="resolved",
            provider="maxmind",
            isTestDatabase=is_test_db,
        )

    @classmethod
    def _resolve_asn_via_maxmind(cls, ip: str) -> Tuple[Optional[int], Optional[str]]:
        """Resolves ASN and network organization from an optional MaxMind ASN database without fabricating."""
        asn_path = cls._get_asn_mmdb_path()
        if not asn_path or not Path(asn_path).is_file():
            return None, None
        try:
            import geoip2.database

            p = Path(asn_path)
            mtime = p.stat().st_mtime
            with cls._asn_reader_lock:
                if (
                    cls._cached_asn_reader is None
                    or cls._cached_asn_path != asn_path
                    or cls._cached_asn_mtime != mtime
                ):
                    if cls._cached_asn_reader is not None:
                        try:
                            cls._cached_asn_reader.close()
                        except Exception:
                            pass
                    cls._cached_asn_reader = geoip2.database.Reader(asn_path)
                    cls._cached_asn_path = asn_path
                    cls._cached_asn_mtime = mtime
                reader = cls._cached_asn_reader

            asn_resp = reader.asn(ip)
            asn_num = getattr(asn_resp, "autonomous_system_number", None)
            asn_org = getattr(asn_resp, "autonomous_system_organization", None)
            return (int(asn_num) if asn_num is not None else None), (str(asn_org) if asn_org else None)
        except Exception:
            return None, None

    @classmethod
    def _resolve_via_http(cls, ip: str, http_url: str) -> Tuple[Optional[LocationModel], bool]:
        """Returns (LocationModel or None, provider_failed_bool)."""
        timeout = float(os.getenv("GEOIP_HTTP_TIMEOUT_SECONDS", "2.5"))
        api_key = os.getenv("GEOIP_API_KEY", "").strip()
        try:
            target_url = http_url.replace("{ip}", urllib.parse.quote(ip))
            if "{api_key}" in target_url and api_key:
                target_url = target_url.replace("{api_key}", urllib.parse.quote(api_key))

            headers = {"User-Agent": "SentinelAuth-X-GeoIP-Engine/1.0"}
            if api_key and "{api_key}" not in http_url:
                headers["Authorization"] = f"Bearer {api_key}"

            req = urllib.request.Request(target_url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None, True
                data = json.loads(resp.read().decode("utf-8"))
                if not isinstance(data, dict):
                    return None, True
                # Support ip-api.com error indicator
                if data.get("status") == "fail":
                    return None, True

                raw_country_code = data.get("countryCode") or data.get("country_code") or ""
                country_code = str(raw_country_code).strip().upper() or None
                raw_country = data.get("country") or country_code or "Unknown"
                country = str(raw_country).strip() if str(raw_country).strip() else "Unknown"
                if country.upper() == "UNKNOWN":
                    country = "Unknown"

                raw_city = data.get("city") or "Unknown"
                city = str(raw_city).strip() if str(raw_city).strip() else "Unknown"
                raw_region = data.get("region") or data.get("regionName") or data.get("state")
                region = str(raw_region).strip() if raw_region else None
                raw_tz = data.get("timezone") or data.get("time_zone")
                timezone_name = str(raw_tz).strip() if raw_tz else None

                lat = data.get("lat") if data.get("lat") is not None else data.get("latitude")
                lon = data.get("lon") if data.get("lon") is not None else data.get("longitude")
                if not cls._is_valid_coordinates(lat, lon):
                    lat, lon = None, None
                else:
                    lat, lon = float(lat), float(lon)

                if country == "Unknown" and city == "Unknown" and lat is None:
                    return LocationModel(
                        city="Unknown",
                        country="Unknown",
                        country_code=None,
                        region=None,
                        timezone=None,
                        latitude=None,
                        longitude=None,
                        resolutionStatus="unknown",
                        provider="http",
                    ), False

                return LocationModel(
                    city=city,
                    country=country,
                    country_code=country_code,
                    region=region,
                    timezone=timezone_name,
                    latitude=lat,
                    longitude=lon,
                    resolutionStatus="resolved",
                    provider="http",
                ), False
        except Exception as exc:
            # Never leak raw client IP in application logs
            logger.warning(f"GeoIP: HTTP provider query failed: {type(exc).__name__}")
            return None, True

    @classmethod
    def resolve_location(
        cls,
        ip: str,
        simulation_location: Optional[LocationModel] = None,
    ) -> LocationModel:
        """
        Resolves an IP address to geographic metadata with explicit resolutionStatus:
          - 'simulated': explicit simulation or deterministic dev prefix
          - 'private_reserved': private, loopback, link-local, reserved, or malformed
          - 'resolved': resolved by MaxMind or HTTP GeoIP provider
          - 'provider_unavailable': provider configured but failed/timed out/corrupt
          - 'unknown': valid public IP with no configured GeoIP provider or no match
        Never treats (0, 0) or 'Unknown' as a genuine geographic location.
        """
        if simulation_location:
            if not simulation_location.resolution_status:
                simulation_location.resolution_status = "simulated"
            return simulation_location

        # 1. Deterministic simulation / baseline fixture match
        for prefix, fixture in DEV_SIMULATION_PREFIXES.items():
            if ip and ip.startswith(prefix):
                return LocationModel(
                    city=fixture["city"],
                    country=fixture["country"],
                    country_code=fixture.get("country"),
                    latitude=fixture["lat"],
                    longitude=fixture["lon"],
                    resolutionStatus="simulated",
                    provider="simulation_fixture",
                )

        # 2. Validate & classify private / loopback / reserved / malformed IPs
        parsed_ip = IPParser.parse_ip(ip)
        if not parsed_ip:
            return LocationModel(
                city="Unknown",
                country="Unknown",
                country_code=None,
                region=None,
                timezone=None,
                latitude=None,
                longitude=None,
                resolutionStatus="invalid",
                provider="none",
            )

        if IPParser.is_private_or_loopback(parsed_ip):
            return LocationModel(
                city="Local Network",
                country="Private",
                country_code=None,
                region=None,
                timezone=None,
                latitude=None,
                longitude=None,
                resolutionStatus="private_reserved",
                provider="local_cidr",
            )

        provider_pref = os.getenv("GEOIP_PROVIDER", "auto").strip().lower()
        if provider_pref == "none":
            return LocationModel(
                city="Unknown",
                country="Unknown",
                country_code=None,
                region=None,
                timezone=None,
                latitude=None,
                longitude=None,
                resolutionStatus="unknown",
                provider="none",
            )

        provider_attempted = False
        provider_failed = False

        # 3. Offline MaxMind Database (if configured)
        mmdb_path = cls._get_mmdb_path()
        if mmdb_path and provider_pref in ("auto", "maxmind"):
            provider_attempted = True
            loc = cls._resolve_via_maxmind(str(parsed_ip), mmdb_path)
            if loc is not None:
                return loc
            provider_failed = True

        # 4. Configured HTTP GeoIP Provider
        http_provider_url = os.getenv("GEOIP_HTTP_URL", "").strip()
        if http_provider_url and provider_pref in ("auto", "http"):
            provider_attempted = True
            loc, failed = cls._resolve_via_http(str(parsed_ip), http_provider_url)
            if loc is not None:
                return loc
            provider_failed = provider_failed or failed

        # 5. Safe fail-open unknown / provider_unavailable fallback (never invent coordinates)
        return LocationModel(
            city="Unknown",
            country="Unknown",
            country_code=None,
            region=None,
            timezone=None,
            latitude=None,
            longitude=None,
            resolutionStatus="provider_unavailable" if (provider_attempted and provider_failed) else "unknown",
            provider="none",
        )

    @classmethod
    def lookup_ip_intelligence(cls, ip_str: Optional[str]) -> Dict[str, Any]:
        """
        Strict public-IP geolocation & threat reputation lookup for the Threat Map & GeoIP API.
        Never assigns real geographic coordinates to documentation/test IP ranges
        (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) or private/loopback/reserved IPs.
        """
        parsed_ip, category = IPParser.classify_ip(ip_str)
        raw_ip = (ip_str or "").strip()

        if category == "invalid" or not parsed_ip:
            return {
                "ipAddress": raw_ip or "missing",
                "ipVersion": None,
                "ipCategory": "invalid",
                "eligible": False,
                "resolutionStatus": "invalid",
                "message": "Geolocation unavailable — invalid or missing IP address.",
                "country": "Unknown",
                "countryCode": None,
                "region": None,
                "city": "Unknown",
                "latitude": None,
                "longitude": None,
                "timezone": None,
                "accuracyRadius": None,
                "isp": None,
                "asn": None,
                "networkProvider": None,
                "isVpn": False,
                "isTor": False,
                "provider": "none",
                "databaseType": None,
                "isTestDatabase": False,
            }

        if category in ("documentation_test", "private", "loopback", "link_local", "reserved", "multicast", "unspecified"):
            return {
                "ipAddress": str(parsed_ip),
                "ipVersion": parsed_ip.version,
                "ipCategory": category,
                "eligible": False,
                "resolutionStatus": "private_reserved",
                "message": "Geolocation unavailable — reserved/test IP address.",
                "country": "Reserved / Private" if category != "documentation_test" else "Reserved / Test",
                "countryCode": None,
                "region": None,
                "city": "Unavailable",
                "latitude": None,
                "longitude": None,
                "timezone": None,
                "accuracyRadius": None,
                "isp": None,
                "asn": None,
                "networkProvider": None,
                "isVpn": False,
                "isTor": False,
                "provider": "local_cidr",
                "databaseType": None,
                "isTestDatabase": False,
            }

        # Public IP: resolve via MaxMind or HTTP provider without simulation prefix overrides
        rep = IPReputationService.evaluate_reputation(str(parsed_ip))
        provider_pref = os.getenv("GEOIP_PROVIDER", "auto").strip().lower()
        provider_status = cls.get_provider_status()
        db_meta = provider_status.get("databaseMetadata") or {}
        db_type = db_meta.get("databaseType") if isinstance(db_meta, dict) else None

        loc: Optional[LocationModel] = None
        provider_attempted = False
        provider_failed = False

        if provider_pref != "none":
            mmdb_path = cls._get_mmdb_path()
            if mmdb_path and provider_pref in ("auto", "maxmind"):
                provider_attempted = True
                loc = cls._resolve_via_maxmind(str(parsed_ip), mmdb_path)
                if loc is None:
                    provider_failed = True

            if loc is None:
                http_url = os.getenv("GEOIP_HTTP_URL", "").strip()
                if http_url and provider_pref in ("auto", "http"):
                    provider_attempted = True
                    loc, failed = cls._resolve_via_http(str(parsed_ip), http_url)
                    provider_failed = provider_failed or failed

        if loc is None:
            res_status = "provider_unavailable" if (provider_attempted and provider_failed) else "unknown"
            msg = (
                "GeoIP provider unavailable or unreadable."
                if res_status == "provider_unavailable"
                else "No geolocation record found for this public IP address."
            )
            return {
                "ipAddress": str(parsed_ip),
                "ipVersion": parsed_ip.version,
                "ipCategory": category,
                "eligible": True,
                "resolutionStatus": res_status,
                "message": msg,
                "country": "Unknown",
                "countryCode": None,
                "region": None,
                "city": "Unknown",
                "latitude": None,
                "longitude": None,
                "timezone": None,
                "accuracyRadius": None,
                "isp": None,
                "asn": None,
                "networkProvider": None,
                "isVpn": bool(rep.get("isVpn", False)),
                "isTor": bool(rep.get("isTor", False)),
                "provider": "none",
                "databaseType": db_type,
                "isTestDatabase": False,
            }

        is_test_db = bool(loc.is_test_database)
        msg = loc.message
        if loc.resolution_status == "unknown":
            msg = "No geolocation record found for this public IP address."
        elif is_test_db:
            msg = "Resolved using MaxMind test fixture database (not production-accurate)."

        return {
            "ipAddress": str(parsed_ip),
            "ipVersion": parsed_ip.version,
            "ipCategory": category,
            "eligible": True,
            "resolutionStatus": loc.resolution_status or "unknown",
            "message": msg,
            "country": loc.country,
            "countryCode": loc.country_code,
            "region": loc.region,
            "city": loc.city,
            "latitude": loc.latitude,
            "longitude": loc.longitude,
            "timezone": loc.timezone,
            "accuracyRadius": loc.accuracy_radius,
            "isp": loc.isp,
            "asn": loc.asn,
            "networkProvider": loc.network_provider,
            "isVpn": bool(rep.get("isVpn", False)),
            "isTor": bool(rep.get("isTor", False)),
            "provider": loc.provider,
            "databaseType": db_type,
            "isTestDatabase": is_test_db,
        }


class LocationService:
    """Unified location intelligence interface preserving full backwards compatibility."""

    @staticmethod
    def extract_client_ip(
        remote_addr: Optional[str],
        headers: Optional[Dict[str, str]] = None,
        trusted_proxies: Optional[List[str]] = None,
    ) -> str:
        return IPParser.extract_client_ip(remote_addr, headers, trusted_proxies)

    @staticmethod
    def resolve_ip_location(
        ip: str,
        simulation_location: Optional[LocationModel] = None,
    ) -> LocationModel:
        return GeoIPService.resolve_location(ip, simulation_location)

    @staticmethod
    def evaluate_ip_reputation(ip: str) -> Dict[str, Any]:
        return IPReputationService.evaluate_reputation(ip)

    @staticmethod
    def check_impossible_travel(
        last_event: Optional[Dict[str, Any]],
        current_lat: Optional[float],
        current_lon: Optional[float],
        current_time: Optional[datetime] = None,
    ) -> Tuple[bool, float, float]:
        """Calculates physical travel velocity between the previous login and current coordinates."""
        if not last_event or not GeoIPService._is_valid_coordinates(current_lat, current_lon):
            return False, 0.0, 0.0

        prev_lat = last_event.get("latitude")
        prev_lon = last_event.get("longitude")
        prev_ts_raw = last_event.get("timestamp")

        if not GeoIPService._is_valid_coordinates(prev_lat, prev_lon) or not prev_ts_raw:
            return False, 0.0, 0.0

        try:
            if isinstance(prev_ts_raw, str):
                prev_ts = datetime.fromisoformat(prev_ts_raw.replace("Z", "+00:00"))
            elif isinstance(prev_ts_raw, datetime):
                prev_ts = prev_ts_raw
            else:
                return False, 0.0, 0.0

            if prev_ts.tzinfo is None:
                prev_ts = prev_ts.replace(tzinfo=timezone.utc)

            eval_time = current_time or datetime.now(timezone.utc)
            delta_seconds = abs((eval_time - prev_ts).total_seconds())
            distance_km = haversine_distance_km(float(prev_lat), float(prev_lon), float(current_lat), float(current_lon))

            if distance_km >= MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM:
                delta_hours = max(delta_seconds / 3600.0, 0.00028)
                velocity_kmh = distance_km / delta_hours
                if velocity_kmh > MAX_PLAUSIBLE_VELOCITY_KMH:
                    return True, distance_km, velocity_kmh
            return False, distance_km, 0.0
        except (ValueError, TypeError) as exc:
            logger.debug(f"Impossible travel calculation error: {exc}")
            return False, 0.0, 0.0

    @staticmethod
    def is_country_allowed(country_code: str, allowed_countries: Optional[List[str]]) -> bool:
        if not allowed_countries:
            return True
        clean = (country_code or "").strip().upper()
        if clean in ("UNKNOWN", "PRIVATE", ""):
            return True
        normalized = [c.strip().upper() for c in allowed_countries]
        return clean in normalized

    @staticmethod
    def compute_impossible_travel_segments(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Groups qualifying login events by user identity (never connecting unrelated users),
        orders chronologically, and computes Haversine distance, time delta, and implied velocity.
        Only connects events with valid, non-Null-Island coordinates and reliable resolution status.
        Preserves MAX_PLAUSIBLE_VELOCITY_KMH (900 km/h) and MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM thresholds.
        """
        grouped: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}

        for evt in events:
            loc = evt.get("location") or {}
            lat = loc.get("latitude")
            lon = loc.get("longitude")
            res_status = loc.get("resolutionStatus") or loc.get("resolution_status")

            if res_status in ("private_reserved", "invalid", "unknown", "provider_unavailable"):
                continue
            if not GeoIPService._is_valid_coordinates(lat, lon):
                continue

            ts_raw = evt.get("timestamp")
            if not ts_raw:
                continue
            try:
                if isinstance(ts_raw, str):
                    ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                elif isinstance(ts_raw, datetime):
                    ts = ts_raw
                else:
                    continue
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except (ValueError, TypeError):
                continue

            user_key = (evt.get("userEmail") or evt.get("userId") or "").strip().lower()
            if not user_key:
                continue

            grouped.setdefault(user_key, []).append((ts, evt))

        segments: List[Dict[str, Any]] = []
        for user_key, items in grouped.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda pair: pair[0])

            for idx in range(len(items) - 1):
                prev_ts, prev_evt = items[idx]
                curr_ts, curr_evt = items[idx + 1]

                prev_loc = prev_evt.get("location") or {}
                curr_loc = curr_evt.get("location") or {}
                prev_lat, prev_lon = float(prev_loc["latitude"]), float(prev_loc["longitude"])
                curr_lat, curr_lon = float(curr_loc["latitude"]), float(curr_loc["longitude"])

                distance_km = round(haversine_distance_km(prev_lat, prev_lon, curr_lat, curr_lon), 2)
                delta_seconds = max(abs((curr_ts - prev_ts).total_seconds()), 1.0)
                delta_hours = max(delta_seconds / 3600.0, 0.00028)
                velocity_kmh = round(distance_km / delta_hours, 2)

                is_suspicious = (
                    distance_km >= MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM
                    and velocity_kmh > MAX_PLAUSIBLE_VELOCITY_KMH
                )

                # Also mark suspicious if the target event already triggered FACTOR-GEO-IMPOSSIBLE-TRAVEL
                curr_factors = curr_evt.get("triggeredFactors") or []
                if any(
                    (f.get("id") if isinstance(f, dict) else getattr(f, "id", None)) == "FACTOR-GEO-IMPOSSIBLE-TRAVEL"
                    for f in curr_factors
                ):
                    is_suspicious = True

                # Only emit meaningful travel segments (>10 km displacement or flagged impossible travel)
                if distance_km < 10.0 and not is_suspicious:
                    continue

                prev_id = str(prev_evt.get("id") or prev_evt.get("eventId"))
                curr_id = str(curr_evt.get("id") or curr_evt.get("eventId"))
                segments.append({
                    "id": f"route-{prev_id}-{curr_id}",
                    "userId": curr_evt.get("userId") or prev_evt.get("userId"),
                    "userEmail": curr_evt.get("userEmail") or prev_evt.get("userEmail") or user_key,
                    "fromEventId": prev_id,
                    "toEventId": curr_id,
                    "fromLocation": prev_loc,
                    "toLocation": curr_loc,
                    "fromIp": prev_evt.get("ipAddress") or "Unknown",
                    "toIp": curr_evt.get("ipAddress") or "Unknown",
                    "fromTimestamp": prev_ts.isoformat(),
                    "toTimestamp": curr_ts.isoformat(),
                    "distanceKm": distance_km,
                    "timeDeltaSeconds": round(delta_seconds, 1),
                    "impliedVelocityKmh": velocity_kmh,
                    "isSuspicious": is_suspicious,
                    "thresholdKmh": float(MAX_PLAUSIBLE_VELOCITY_KMH),
                    "isSimulated": bool(prev_evt.get("isSimulated") or curr_evt.get("isSimulated")),
                })

        return segments
