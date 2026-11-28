# SentinelAuth X — Phase 4: IP Geolocation & Live Threat Map Report

**Date:** 2026-11-27  
**Status:** Complete & Verified  
**Target Platform:** SentinelAuth X Adaptive Authentication & Risk-Based Access Control  

---

## 1. Architecture Overview

The Phase 4 IP Geolocation & Live Threat Intelligence Map extends the existing Risk Events and Audit capabilities of SentinelAuth X without introducing a separate application or bypassing existing authentication, `SentinelAccessGrant` verification, organization RBAC, or PostgreSQL Row-Level Security (RLS).

- **Backend Geolocation & Threat Engine (`backend/app/services/location_service.py`):**
  - Enhances `IPParser` with RFC 5737 / RFC 3849 documentation-range detection (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and full IPv4/IPv6 classification (`public`, `private`, `loopback`, `link_local`, `reserved`, `multicast`, `unspecified`, `documentation_test`, `invalid`).
  - Enhances `GeoIPService` to extract `accuracyRadius`, detect test fixture databases (`isTestDatabase`), and optionally query a MaxMind ASN database (`GEOIP_ASN_DATABASE_PATH` / `MAXMIND_ASN_DB_PATH`) for `asn` and `isp` / `networkProvider` without fabricating missing values.
  - Adds `GeoIPService.lookup_ip_intelligence(ip)` for strict public-IP intelligence lookups with Tor/VPN enrichment (`IPReputationService`).
  - Adds `LocationService.compute_impossible_travel_segments(events)` to connect same-user chronological login events, calculate Haversine distance, time delta, and implied velocity, and flag routes exceeding the preserved `900 km/h` (`MAX_PLAUSIBLE_VELOCITY_KMH`) and minimum-distance thresholds.

- **Frontend Interactive Mapping (`frontend/src/features/risk-events/`):**
  - Integrates into `RiskEventsPage.tsx` with a 3-way view mode switcher: **Events Table**, **Threat Map**, and **Combined View**.
  - Adds `ThreatMap.tsx` (interactive world map with marker clustering, severity legend, filters, impossible-travel route polylines, and full 16-field marker detail panel).
  - Adds `AuditLocationMap.tsx` inside `AuditDetailModal` to visualize the estimated login origin, accuracy radius circle, Tor/VPN indicators, risk decision, and safe reserved/test IP empty states.

---

## 2. Map Library & Tile Provider

- **Selected Library:** **Leaflet** (`leaflet` + `@types/leaflet`, BSD-2-Clause license) with **Leaflet.markercluster** (`leaflet.markercluster` + `@types/leaflet.markercluster`, MIT license).
- **Tile Provider:** **OpenStreetMap** standard raster tiles (`https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png`) with required attribution (`© OpenStreetMap contributors`).
- **Rationale:** Zero API keys required, no paid third-party subscriptions, lightweight React integration, built-in zoom/pan, native clustering, and clean polyline/circle overlays for impossible-travel routes and GeoIP accuracy radii.

---

## 3. GeoIP Integration, Verified Test Fixture IPs & Production Configuration

- **Offline MaxMind Resolution:** Uses `geoip2.database.Reader` via `GEOIP_DATABASE_PATH` (or `MAXMIND_DB_PATH`).
- **Optional ASN/ISP Resolution:** Supports `GEOIP_ASN_DATABASE_PATH` (or `MAXMIND_ASN_DB_PATH`) with `GeoLite2-ASN.mmdb` to populate `asn`, `isp`, and `networkProvider`. When unconfigured, fields remain `null` (never fabricated).
- **Verified MaxMind Test Fixture IPs (`backend/tests/fixtures/GeoIP2-City-Test.mmdb`):**
  Every simulated demo IP was directly queried against `GeoIP2-City-Test.mmdb`:

  | IP Address | City | Country (ISO) | Latitude | Longitude | Accuracy Radius | Status |
  | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
  | `81.2.69.142` | London | United Kingdom (`GB`) | `51.5142` | `-0.0931` | `±10 km` | Resolved |
  | `216.160.83.56` | Milton | United States (`US`) | `47.2513` | `-122.3149` | `±22 km` | Resolved |
  | `175.16.199.1` | Changchun | China (`CN`) | `43.8800` | `125.3228` | `±100 km` | Resolved |
  | `89.160.20.112` | Linköping | Sweden (`SE`) | `58.4167` | `15.6167` | `±76 km` | Resolved |
  | `2001:220::1` | Unknown | South Korea (`KR`) | `37.0000` | `127.5000` | `±100 km` | Resolved (IPv6) |
  | `198.51.100.44` | Unavailable | Reserved / Test | `null` | `null` | `null` | Excluded (RFC 5737) |

- **Simulated Demo Dataset Results:**
  - Frontend baseline fixtures (`MOCK_RISK_EVENTS`): **3 geolocated markers plotted** (`81.2.69.142`, `175.16.199.1`, `216.160.83.56`) + **1 excluded reserved/test IP** (`198.51.100.44`), all explicitly marked `SIMULATED`.
  - Backend seed fixtures (`event_store.py`): **3 geolocated events** (`2001:220::1` -> `81.2.69.142` same-user impossible-travel pair + `89.160.20.112`), all marked `is_simulated=True`.
  - Live `GET /api/v1/risk/map/events?includeSimulated=true` verification: `totalCount: 105`, `geolocatedCount: 48`, `impossibleTravelSegments: 37`, `geoipStatus.databasePath: "GeoIP2-City-Test.mmdb"`.

- **Production GeoLite2 Configuration (Private Environment Only):**
  1. Download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` from your private MaxMind account (never commit license keys or `.mmdb` binaries to version control).
  2. Mount or place the files securely on the host/container and set in `backend/.env`:
     ```env
     GEOIP_PROVIDER=maxmind
     GEOIP_DATABASE_PATH=/app/geoip/GeoLite2-City.mmdb
     GEOIP_ASN_DATABASE_PATH=/app/geoip/GeoLite2-ASN.mmdb
     ```
  3. Restart `sentinel-api` and verify `GET /health` reports `geoip.databasePath: "GeoLite2-City.mmdb"`.

---

## 4. API Endpoints

All new endpoints strictly require a valid Supabase Bearer JWT (`401` if missing), active `SentinelAccessGrant` (`403` if missing/invalid), organization membership (`require_membership=True`), RBAC (`owner`, `admin`, `analyst`, `viewer`), tenant isolation, and rate limiting:

1. **`GET /api/v1/risk/map/events`**
   - Supports pagination (`limit`, `offset`), `severity`, `country`, `threatType` (`tor`, `vpn`, `impossible_travel`), ISO-8601 `startDate`/`endDate`, and `includeSimulated` filtering.
   - Returns geolocated `events`, `impossibleTravelSegments`, `totalCount`, `geoipStatus`, and `privacyNotice`.
2. **`GET /api/v1/risk/geoip/{ip_address}`**
   - Returns `IPIntelligenceResponse` with IP classification, GeoIP metadata, accuracy radius, ASN/ISP (if available), Tor/VPN flags, and test-DB indicator.
   - Reserved, private, loopback, link-local, and documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) return `eligible: false`, `latitude: null`, `longitude: null`, and `"Geolocation unavailable — reserved/test IP address."`.
3. **`GET /api/v1/risk/events/{event_id}/location`**
   - Returns tenant-isolated location, GeoIP confidence/accuracy metadata, Tor/VPN indicators, triggered factors, and authentication decision for an audit event (`403` on cross-tenant access, `404` if missing).
4. **`GET /api/v1/risk/map/impossible-travel`**
   - Returns same-user impossible-travel route segments for the authorized tenant with Haversine distance, time delta, implied velocity, and `thresholdKmh: 900.0`.

---

## 5. Privacy Protections & Accuracy Limitations

- **Approximate Estimation Only:** UI banners (`privacy-notice-banner` and `AuditLocationMap`) and API `privacyNotice` fields explicitly state that IP geolocation provides an approximate regional estimate, not an exact physical or home address.
- **No Silent GPS Collection:** Browser GPS is not collected or substituted for IP geolocation.
- **Null-Island & Insufficient Data Guards:** `(0, 0)` coordinates, out-of-bounds values, private/reserved IPs, and unrelated users' events are never plotted or connected in impossible-travel calculations.
- **Simulated vs. Genuine Distinction:** Simulated events are explicitly tagged (`SIMULATED` badge, `isSimulated: true`) and can be toggled off via `Include Simulated` / `includeSimulated=false`.

---

## 6. Test Results

| Test Suite | Scope Covered | Result |
| :--- | :--- | :--- |
| **Backend Pytest** (`backend/tests/test_ip_geolocation_threat_map.py` + full suite) | Public IPv4/IPv6 GeoIP, private/loopback/link-local/reserved/documentation IP rejection, Null-Island guard, unavailable DB, Tor/VPN flags, impossible-travel same-user vs unrelated users, tenant isolation, 401/403 enforcement, simulated filter | **234 passed, 0 failed** (1.62s) |
| **Frontend Vitest** (`frontend/src/test/threat-map.test.tsx` + full suite) | 3-way view switcher, legend & privacy banner, reserved IP empty state in `AuditLocationMap`, valid coordinate audit map rendering, existing Risk Events & Audit modal tests | **35 passed** across 10 test files (2.69s) |
| **Frontend Production Build** (`npm --prefix frontend run build`) | TypeScript compilation (`tsc -b`) + Vite bundle | **0 errors** (2.73s) |
| **Docker Deployment** (`sentinelauth/api:v3.1.0`) | Rebuilt & restarted `sentinelauth-api` alongside `sentinelauth-redis` | **Healthy** |

---

## 7. Remaining Limitations

1. **Test GeoIP Database:** Local development uses `GeoIP2-City-Test.mmdb`, which only maps a small subset of test IP blocks; production deployments require mounting `GeoLite2-City.mmdb` (and optionally `GeoLite2-ASN.mmdb` for ISP/ASN enrichment).
2. **External Tile Connectivity:** OpenStreetMap tile rendering requires outbound browser access to `tile.openstreetmap.org`; in air-gapped environments, markers and impossible-travel overlays still operate over the fallback canvas background, or a local tile server can be configured.
