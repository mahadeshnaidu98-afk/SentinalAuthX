import React, { useEffect, useRef } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { MapPin, MapPinOff, Shield, AlertTriangle, Info } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { MapLocationMetadata, RiskSeverity } from "@/types/security";

interface AuditLocationMapProps {
  ipAddress: string;
  location?: MapLocationMetadata;
  severity: RiskSeverity;
  enforcedAction?: string;
  isVpn?: boolean;
  isTor?: boolean;
  isSimulated?: boolean;
}

const RESERVED_STATUSES = new Set([
  "private_reserved",
  "invalid",
  "unknown",
  "provider_unavailable",
]);

function isReservedOrTestIp(ip: string): boolean {
  const clean = (ip || "").trim();
  return (
    clean.startsWith("192.0.2.") ||
    clean.startsWith("198.51.100.") ||
    clean.startsWith("203.0.113.") ||
    clean.startsWith("127.") ||
    clean.startsWith("10.") ||
    clean.startsWith("192.168.") ||
    clean === "::1"
  );
}

export const AuditLocationMap: React.FC<AuditLocationMapProps> = ({
  ipAddress,
  location,
  severity,
  enforcedAction,
  isVpn = false,
  isTor = false,
  isSimulated = false,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);

  const lat = location?.latitude;
  const lon = location?.longitude;
  const resStatus = location?.resolutionStatus;

  const isUnavailableByPolicy =
    !isSimulated &&
    (isReservedOrTestIp(ipAddress) || (resStatus ? RESERVED_STATUSES.has(resStatus) : false));

  const hasValidCoords =
    !isUnavailableByPolicy &&
    lat !== null &&
    lat !== undefined &&
    lon !== null &&
    lon !== undefined &&
    Number.isFinite(lat) &&
    Number.isFinite(lon) &&
    !(Math.abs(lat) < 1e-6 && Math.abs(lon) < 1e-6);

  useEffect(() => {
    if (!hasValidCoords || !containerRef.current) return;

    try {
      const map = L.map(containerRef.current, {
        center: [lat as number, lon as number],
        zoom: 7,
        minZoom: 2,
        maxZoom: 14,
      });

      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution:
          '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      }).addTo(map);

      const color =
        severity === "critical"
          ? "#E11D48"
          : severity === "high"
          ? "#EA580C"
          : severity === "medium"
          ? "#D97706"
          : "#16A765";

      const icon = L.divIcon({
        className: "sentinel-audit-marker",
        html: `<div style="width:16px;height:16px;border-radius:9999px;background:${color};border:2px solid #ffffff;box-shadow:0 1px 5px rgba(0,0,0,0.5);"></div>`,
        iconSize: [16, 16],
        iconAnchor: [8, 8],
      });

      L.marker([lat as number, lon as number], { icon })
        .addTo(map)
        .bindPopup(
          `<div style="font-family:monospace;font-size:11px;">
            <strong>Estimated Origin</strong><br/>
            ${location?.city || "Unknown"}, ${location?.country || "Unknown"}<br/>
            IP: ${ipAddress}
          </div>`
        );

      if (location?.accuracyRadius && location.accuracyRadius > 0) {
        L.circle([lat as number, lon as number], {
          radius: location.accuracyRadius * 1000,
          color,
          fillColor: color,
          fillOpacity: 0.12,
          weight: 1,
        }).addTo(map);
      }

      mapRef.current = map;
    } catch {
      // Safe fallback for jsdom test runs
    }

    return () => {
      if (mapRef.current) {
        try {
          mapRef.current.remove();
        } catch {
          // ignore
        }
        mapRef.current = null;
      }
    };
  }, [hasValidCoords, lat, lon, severity, ipAddress, location?.city, location?.country, location?.accuracyRadius]);

  return (
    <div className="space-y-2" data-testid="audit-location-map-section">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
          <MapPin className="h-3.5 w-3.5 text-[#16A765]" />
          Estimated Login Origin &amp; GeoIP Intelligence
        </div>
        <div className="flex flex-wrap gap-1.5">
          {isTor && (
            <Badge variant="outline" className="border-rose-300 bg-rose-50 text-rose-700 text-[10px]">
              TOR EXIT NODE
            </Badge>
          )}
          {isVpn && (
            <Badge variant="outline" className="border-orange-300 bg-orange-50 text-orange-700 text-[10px]">
              VPN / PROXY
            </Badge>
          )}
          {location?.isTestDatabase && (
            <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-800 text-[10px]">
              TEST GEOIP DB
            </Badge>
          )}
          {enforcedAction && (
            <Badge variant="outline" className="text-[10px]">
              <Shield className="h-3 w-3 mr-1 text-[#16A765]" />
              {enforcedAction}
            </Badge>
          )}
        </div>
      </div>

      {hasValidCoords ? (
        <div className="space-y-2">
          <div
            ref={containerRef}
            data-testid="audit-location-map-canvas"
            className="w-full h-[210px] rounded-lg border border-[#E8E8E8] bg-[#F1F5F9] overflow-hidden z-0"
          />
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] p-2.5 text-[11px]">
            <div>
              <span className="text-[#737373]">Est. Coordinates: </span>
              <span className="text-[#171717]">{(lat as number).toFixed(4)}, {(lon as number).toFixed(4)}</span>
            </div>
            <div>
              <span className="text-[#737373]">GeoIP Source: </span>
              <span className="text-[#171717]">{location?.provider || "MaxMind"}</span>
            </div>
            <div>
              <span className="text-[#737373]">Accuracy Radius: </span>
              <span className="text-[#171717]">
                {location?.accuracyRadius != null ? `±${location.accuracyRadius} km` : "Not reported"}
              </span>
            </div>
          </div>
          <div className="text-[10px] text-[#737373] flex items-center gap-1">
            <Info className="h-3 w-3 text-[#16A765] shrink-0" />
            Estimated IP location only — not an exact physical or device GPS location.
          </div>
        </div>
      ) : (
        <div
          data-testid="audit-location-unavailable"
          className="rounded-lg border border-[#E8E8E8] bg-[#FAFAFA] p-4 text-xs text-[#737373] flex items-start gap-2.5"
        >
          {isUnavailableByPolicy ? (
            <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
          ) : (
            <MapPinOff className="h-4 w-4 text-[#737373] shrink-0 mt-0.5" />
          )}
          <div className="space-y-1">
            <div className="font-semibold text-[#171717]">
              {isUnavailableByPolicy
                ? "Geolocation unavailable — reserved/test IP address."
                : location?.message || "Geolocation unavailable — no coordinates resolved for this IP."}
            </div>
            <div className="text-[11px]">
              IP: {ipAddress} • No synthetic coordinates fabricated.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
