# SentinelAuth X — GeoIP Provider Integration & Maintenance Guide

## Overview

SentinelAuth X incorporates an authoritative, offline-capable Geolocation intelligence subsystem designed around **MaxMind GeoLite2 City** (`.mmdb`) as the preferred provider, with HTTP GeoIP failover and zero-data-fabrication guarantees.

Geolocation telemetry is used strictly for explainable Zero-Trust risk evaluation:
- Detecting first-seen / unfamiliar geographical origins (`FACTOR-GEO-UNFAMILIAR`)
- Enforcing tenant security policy whitelists (`FACTOR-POLICY-GEO-DISALLOWED`)
- Calculating Great-Circle Haversine displacement velocity to detect impossible travel (> 900 km/h) (`FACTOR-GEO-IMPOSSIBLE-TRAVEL`)
- Classifying private, loopback, link-local, and reserved IP ranges without leaking data or triggering false positives (`private_reserved`)

---

## 1. Preferred Provider: MaxMind GeoLite2 City (.mmdb)

### Environment Variables
Configure the following in your deployment environment or ignored `backend/.env` file:

```bash
# Provider selection: 'maxmind' (preferred) | 'http' | 'auto' | 'none'
GEOIP_PROVIDER=maxmind

# Path to the local GeoLite2 City MMDB file
# Standard production paths:
#   Debian/Ubuntu: /var/lib/GeoIP/GeoLite2-City.mmdb
#   RHEL/CentOS:   /usr/share/GeoIP/GeoLite2-City.mmdb
#   macOS (Brew):  /opt/homebrew/var/GeoIP/GeoLite2-City.mmdb
# Test fixture:    backend/tests/fixtures/GeoIP2-City-Test.mmdb
GEOIP_DATABASE_PATH=/var/lib/GeoIP/GeoLite2-City.mmdb

# Backward-compatible alias (if GEOIP_DATABASE_PATH is unset):
MAXMIND_DB_PATH=/var/lib/GeoIP/GeoLite2-City.mmdb
```

### Automatic Updates via `geoipupdate`
MaxMind publishes updated GeoLite2 databases every Tuesday and Friday. Databases **must** be updated automatically using MaxMind's official `geoipupdate` utility.

#### Step 1: Obtain a Free MaxMind License Key
1. Register for a free account at [maxmind.com](https://www.maxmind.com).
2. Navigate to **Account** -> **Manage License Keys** -> **Generate New License Key**.
3. Record your `AccountID` and `LicenseKey`. **NEVER commit these to Git or paste them into project files.**

#### Step 2: Install `geoipupdate`
- **Debian / Ubuntu**:
  ```bash
  sudo apt-get install geoipupdate
  ```
- **RHEL / Rocky / Fedora**:
  ```bash
  sudo dnf install geoipupdate
  ```
- **macOS (Homebrew)**:
  ```bash
  brew install geoipupdate
  ```

#### Step 3: Configure `/etc/GeoIP.conf`
Create or edit `/etc/GeoIP.conf` with root-only permissions (`chmod 600`):

```ini
# /etc/GeoIP.conf
AccountID YOUR_ACCOUNT_ID_HERE
LicenseKey YOUR_LICENSE_KEY_HERE
EditionIDs GeoLite2-City GeoLite2-Country
DatabaseDirectory /var/lib/GeoIP
```

#### Step 4: Schedule Periodic Updates
Set up a systemd timer or cron job to run twice weekly:

```bash
# /etc/cron.d/geoipupdate (runs Wednesdays and Saturdays at 03:30 UTC)
30 3 * * 3,6 root /usr/bin/geoipupdate
```

The SentinelAuth X reader automatically detects file modification timestamp (`mtime`) changes and reloads the reader thread-safely with zero process downtime.

---

## 2. Supported Alternative: HTTP GeoIP Provider

If an offline MMDB file cannot be provisioned, SentinelAuth X supports HTTP GeoIP services.

### Configuration
```bash
GEOIP_PROVIDER=http
GEOIP_HTTP_URL=https://api.ipgeolocation.io/ipgeo?apiKey={api_key}&ip={ip}
GEOIP_API_KEY=your_actual_provider_api_key_here
GEOIP_HTTP_TIMEOUT_SECONDS=2.5
```

URL template placeholders:
- `{ip}`: Client IPv4 or IPv6 address (URL-encoded).
- `{api_key}`: Provider API key (if needed in URL path or query). If omitted from the URL, `GEOIP_API_KEY` is transmitted securely via `Authorization: Bearer <key>`.

### Error Handling & Outage Resilience
- Network timeouts, HTTP non-200 responses, or corrupt responses fail open gracefully:
  - Resolution state is tagged `provider_unavailable`.
  - Coordinates are set to `None`.
  - The risk engine treats the location as unavailable without penalizing legitimate users or triggering false-positive impossible-travel alerts.

---

## 3. Operational Health Check

Inspect the live GeoIP status at `GET /health`:

```json
{
  "status": "healthy",
  "geoip": {
    "configured": true,
    "provider": "maxmind",
    "maxmindAvailable": true,
    "databasePath": "GeoLite2-City.mmdb",
    "databaseMetadata": {
      "databaseType": "GeoLite2-City",
      "ipVersion": 6,
      "nodeCount": 512390,
      "buildDate": "2026-11-20T12:00:00+00:00"
    },
    "httpProviderConfigured": false
  }
}
```

---

## 4. Security Guarantees & Privacy

1. **Zero Secret Leakage**: API keys, MaxMind license keys, and credentials are never written to logs or error messages.
2. **IP Sanitization**: Warning logs never record raw client IPs or geographical coordinates.
3. **No Null-Island Fabrication**: Coordinates at `(0.0, 0.0)` are strictly rejected as invalid placeholders.
4. **Trusted Reverse Proxies**: Client IP extraction traverses `X-Forwarded-For` right-to-left using strict RFC 7239 CIDR validation.
