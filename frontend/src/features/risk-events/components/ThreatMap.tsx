import React, { useEffect, useMemo, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import "leaflet.markercluster";
import "leaflet.markercluster/dist/MarkerCluster.Default.css";
import {
  Globe,
  RefreshCw,
  ShieldAlert,
  Navigation,
  AlertTriangle,
  Info,
  ExternalLink,
  Layers,
  Loader2,
  MapPinOff,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { RiskBadge } from "@/components/common/RiskBadge";
import { formatTimestamp } from "@/lib/utils";
import type {
  RiskEvent,
  RiskSeverity,
  ImpossibleTravelSegment,
} from "@/types/security";

export interface ThreatMapFilters {
  severity: string;
  country: string;
  threatType: string;
  dateRange: "all" | "24h" | "7d" | "30d";
  includeSimulated: boolean;
}

interface ThreatMapProps {
  events: RiskEvent[];
  impossibleTravelSegments: ImpossibleTravelSegment[];
  geoipStatus?: {
    configured?: boolean;
    provider?: string;
    maxmindAvailable?: boolean;
    databasePath?: string | null;
    databaseMetadata?: {
      databaseType?: string;
      ipVersion?: number;
      nodeCount?: number;
      buildDate?: string;
    } | null;
  };
  isLoading?: boolean;
  error?: string | null;
  filters: ThreatMapFilters;
  onFiltersChange: (next: ThreatMapFilters) => void;
  onRefresh: () => void;
  onOpenAudit: (evt: RiskEvent) => void;
}

const SEVERITY_COLORS: Record<RiskSeverity, string> = {
  critical: "#E11D48",
  high: "#EA580C",
  medium: "#D97706",
  low: "#16A765",
};

const RESERVED_TEST_STATUSES = new Set([
  "private_reserved",
  "invalid",
  "unknown",
  "provider_unavailable",
]);

function hasValidMapCoordinates(evt: RiskEvent): boolean {
  const loc = evt.location;
  if (!loc) return false;
  if (loc.resolutionStatus && RESERVED_TEST_STATUSES.has(loc.resolutionStatus)) {
    return false;
  }
  const lat = loc.latitude;
  const lon = loc.longitude;
  if (lat === null || lat === undefined || lon === null || lon === undefined) return false;
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return false;
  if (Math.abs(lat) < 1e-6 && Math.abs(lon) < 1e-6) return false;
  return lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}

function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.round((seconds % 3600) / 60);
  return `${hrs}h ${mins}m`;
}

export const ThreatMap: React.FC<ThreatMapProps> = ({
  events,
  impossibleTravelSegments,
  geoipStatus,
  isLoading = false,
  error = null,
  filters,
  onFiltersChange,
  onRefresh,
  onOpenAudit,
}) => {
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapInstanceRef = useRef<L.Map | null>(null);
  const clusterLayerRef = useRef<L.LayerGroup | null>(null);
  const routeLayerRef = useRef<L.LayerGroup | null>(null);

  const [selectedEvent, setSelectedEvent] = useState<RiskEvent | null>(null);

  const isTestDatabase = Boolean(
    geoipStatus?.databasePath?.toLowerCase().includes("test") ||
      events.some((e) => e.location?.isTestDatabase)
  );

  // Derive distinct countries for filter dropdown
  const availableCountries = useMemo(() => {
    const set = new Set<string>();
    for (const evt of events) {
      const code = evt.location?.countryCode || evt.location?.country;
      if (code && code !== "Unknown" && code !== "Private") {
        set.add(code);
      }
    }
    return Array.from(set).sort();
  }, [events]);

  // Apply client-side filtering (mirrors backend filters so local/simulated events also filter immediately)
  const filteredEvents = useMemo(() => {
    const now = Date.now();
    const cutoffMs =
      filters.dateRange === "24h"
        ? now - 24 * 3600 * 1000
        : filters.dateRange === "7d"
        ? now - 7 * 24 * 3600 * 1000
        : filters.dateRange === "30d"
        ? now - 30 * 24 * 3600 * 1000
        : null;

    return events.filter((evt) => {
      if (!filters.includeSimulated && evt.isSimulated) return false;
      if (filters.severity !== "all" && evt.severity !== filters.severity) return false;
      if (filters.country !== "all") {
        const code = evt.location?.countryCode || "";
        const country = evt.location?.country || "";
        if (code !== filters.country && country !== filters.country) return false;
      }
      if (filters.threatType !== "all") {
        const fIds = new Set((evt.triggeredFactors || []).map((f) => f.id));
        if (filters.threatType === "tor" && !evt.isTor && !fIds.has("FACTOR-IP-TOR")) return false;
        if (filters.threatType === "vpn" && !evt.isVpn && !fIds.has("FACTOR-IP-VPN")) return false;
        if (
          filters.threatType === "impossible_travel" &&
          !evt.hasImpossibleTravel &&
          !fIds.has("FACTOR-GEO-IMPOSSIBLE-TRAVEL")
        ) {
          return false;
        }
      }
      if (cutoffMs !== null && evt.timestamp) {
        const ts = new Date(evt.timestamp).getTime();
        if (!Number.isNaN(ts) && ts < cutoffMs) return false;
      }
      return true;
    });
  }, [events, filters]);

  const geolocatedEvents = useMemo(
    () => filteredEvents.filter(hasValidMapCoordinates),
    [filteredEvents]
  );

  const nonGeolocatedCount = filteredEvents.length - geolocatedEvents.length;

  const visibleSegments = useMemo(() => {
    const visibleIds = new Set(geolocatedEvents.map((e) => e.id));
    return impossibleTravelSegments.filter(
      (seg) =>
        (filters.includeSimulated || !seg.isSimulated) &&
        (visibleIds.has(seg.fromEventId) || visibleIds.has(seg.toEventId))
    );
  }, [impossibleTravelSegments, geolocatedEvents, filters.includeSimulated]);

  // Initialize Leaflet map once
  useEffect(() => {
    if (!mapContainerRef.current || mapInstanceRef.current) return;

    try {
      const map = L.map(mapContainerRef.current, {
        center: [25, 10],
        zoom: 2,
        minZoom: 2,
        maxZoom: 16,
        worldCopyJump: true,
      });

      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution:
          '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
        maxZoom: 19,
      }).addTo(map);

      const clusterFactory = (L as unknown as { markerClusterGroup?: (opts?: Record<string, unknown>) => L.LayerGroup }).markerClusterGroup;
      const clusterGroup = clusterFactory
        ? clusterFactory({
            chunkedLoading: true,
            maxClusterRadius: 45,
            spiderfyOnMaxZoom: true,
          })
        : L.layerGroup();

      const routeGroup = L.layerGroup();

      clusterGroup.addTo(map);
      routeGroup.addTo(map);

      mapInstanceRef.current = map;
      clusterLayerRef.current = clusterGroup;
      routeLayerRef.current = routeGroup;
    } catch {
      // Graceful fallback for headless/jsdom test environments without canvas layout
    }

    return () => {
      if (mapInstanceRef.current) {
        try {
          mapInstanceRef.current.remove();
        } catch {
          // ignore cleanup errors in test env
        }
        mapInstanceRef.current = null;
        clusterLayerRef.current = null;
        routeLayerRef.current = null;
      }
    };
  }, []);

  // Sync markers and impossible-travel routes whenever filtered data changes
  useEffect(() => {
    const map = mapInstanceRef.current;
    const clusterLayer = clusterLayerRef.current;
    const routeLayer = routeLayerRef.current;
    if (!map || !clusterLayer || !routeLayer) return;

    try {
      clusterLayer.clearLayers();
      routeLayer.clearLayers();

      const bounds: L.LatLngExpression[] = [];

      for (const evt of geolocatedEvents) {
        const lat = evt.location.latitude as number;
        const lon = evt.location.longitude as number;
        const color = SEVERITY_COLORS[evt.severity] || SEVERITY_COLORS.low;
        bounds.push([lat, lon]);

        const icon = L.divIcon({
          className: "sentinel-map-marker",
          html: `<div style="width:14px;height:14px;border-radius:9999px;background:${color};border:2px solid #ffffff;box-shadow:0 1px 4px rgba(0,0,0,0.45);"></div>`,
          iconSize: [14, 14],
          iconAnchor: [7, 7],
        });

        const marker = L.marker([lat, lon], { icon });
        const simLabel = evt.isSimulated ? "SIMULATED" : "GENUINE";
        marker.bindPopup(
          `<div style="font-family:monospace;font-size:11px;min-width:190px;">
            <div style="font-weight:700;margin-bottom:4px;">${evt.userEmail}</div>
            <div>IP: ${evt.ipAddress}</div>
            <div>Est. Origin: ${evt.location.city}, ${evt.location.country}</div>
            <div>Score: <strong>${evt.riskScore}/100</strong> (${evt.severity.toUpperCase()})</div>
            <div>Action: ${evt.enforcedAction || evt.recommendedAction}</div>
            <div style="margin-top:4px;font-size:10px;color:#737373;">${simLabel}</div>
          </div>`
        );

        marker.on("click", () => {
          setSelectedEvent(evt);
        });

        clusterLayer.addLayer(marker);
      }

      // Draw impossible-travel routes connecting same-user events
      for (const seg of visibleSegments) {
        const fromLat = seg.fromLocation.latitude;
        const fromLon = seg.fromLocation.longitude;
        const toLat = seg.toLocation.latitude;
        const toLon = seg.toLocation.longitude;
        if (
          fromLat == null ||
          fromLon == null ||
          toLat == null ||
          toLon == null
        ) {
          continue;
        }

        const polyline = L.polyline(
          [
            [fromLat, fromLon],
            [toLat, toLon],
          ],
          {
            color: seg.isSuspicious ? "#E11D48" : "#64748B",
            weight: seg.isSuspicious ? 2.5 : 1.5,
            dashArray: seg.isSuspicious ? "6, 6" : "3, 4",
            opacity: seg.isSuspicious ? 0.9 : 0.6,
          }
        );

        polyline.bindPopup(
          `<div style="font-family:monospace;font-size:11px;">
            <div style="font-weight:700;color:${seg.isSuspicious ? "#E11D48" : "#171717"};">
              ${seg.isSuspicious ? "IMPOSSIBLE TRAVEL DETECTED" : "User Travel Segment"}
            </div>
            <div>User: ${seg.userEmail}</div>
            <div>Route: ${seg.fromLocation.city} &rarr; ${seg.toLocation.city}</div>
            <div>Distance: ${seg.distanceKm.toLocaleString()} km</div>
            <div>Interval: ${formatDuration(seg.timeDeltaSeconds)}</div>
            <div>Velocity: <strong>${seg.impliedVelocityKmh.toLocaleString()} km/h</strong> (Threshold: ${seg.thresholdKmh} km/h)</div>
          </div>`
        );

        routeLayer.addLayer(polyline);
      }

      if (bounds.length > 0) {
        map.fitBounds(L.latLngBounds(bounds), { padding: [36, 36], maxZoom: 6 });
      }
    } catch {
      // Ignore map rendering exceptions in non-DOM test environments
    }
  }, [geolocatedEvents, visibleSegments]);

  return (
    <div className="space-y-4" data-testid="threat-map-section">
      {/* Test DB & Privacy Notices */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {isTestDatabase && (
          <div
            data-testid="test-geoip-notice"
            className="rounded-lg border border-amber-300 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-900 flex items-start gap-2"
          >
            <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold">MaxMind Test Fixture Active:</span>{" "}
              {geoipStatus?.databasePath || "GeoIP2-City-Test.mmdb"} is a test database.
              Geolocation results are for verification only and are not production-accurate.
              Configure <code className="font-mono text-[11px]">GEOIP_DATABASE_PATH</code> with
              GeoLite2-City.mmdb for production accuracy.
            </div>
          </div>
        )}
        <div
          data-testid="privacy-notice-banner"
          className={`rounded-lg border border-[#E8E8E8] bg-[#FAFAFA] px-3.5 py-2.5 text-xs text-[#525252] flex items-start gap-2 ${
            !isTestDatabase ? "lg:col-span-2" : ""
          }`}
        >
          <Info className="h-4 w-4 text-[#16A765] shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-[#171717]">Location Accuracy &amp; Privacy:</span>{" "}
            IP geolocation provides an approximate regional estimate, not an exact physical or home address.
          </div>
        </div>
      </div>

      {/* Main Threat Map Card */}
      <Card className="border-[#E8E8E8] bg-white shadow-xs">
        <CardHeader className="pb-3 border-b border-[#E8E8E8]">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base font-bold text-[#171717] flex items-center gap-2">
                <Globe className="h-4 w-4 text-[#16A765]" />
                Live IP Geolocation &amp; Threat Intelligence Map
              </CardTitle>
              <CardDescription className="text-xs text-[#737373]">
                {geolocatedEvents.length} geolocated event(s) plotted
                {nonGeolocatedCount > 0 && ` • ${nonGeolocatedCount} excluded (reserved/test or missing coordinates)`}
                {visibleSegments.filter((s) => s.isSuspicious).length > 0 &&
                  ` • ${visibleSegments.filter((s) => s.isSuspicious).length} impossible-travel alert route(s)`}
              </CardDescription>
            </div>
            <button
              type="button"
              onClick={onRefresh}
              disabled={isLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-3 py-1.5 font-mono text-xs font-medium text-[#171717] hover:border-[#16A765] hover:text-[#16A765] transition-colors disabled:opacity-50"
              aria-label="Refresh threat map"
            >
              {isLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#16A765]" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              Refresh Map
            </button>
          </div>

          {/* Map Filter Bar */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5 pt-3">
            <div>
              <label htmlFor="map-filter-severity" className="block text-[10px] font-mono uppercase text-[#737373] mb-1">
                Severity
              </label>
              <select
                id="map-filter-severity"
                value={filters.severity}
                onChange={(e) => onFiltersChange({ ...filters, severity: e.target.value })}
                className="w-full rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2 py-1.5 text-xs font-mono text-[#171717]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div>
              <label htmlFor="map-filter-country" className="block text-[10px] font-mono uppercase text-[#737373] mb-1">
                Country
              </label>
              <select
                id="map-filter-country"
                value={filters.country}
                onChange={(e) => onFiltersChange({ ...filters, country: e.target.value })}
                className="w-full rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2 py-1.5 text-xs font-mono text-[#171717]"
              >
                <option value="all">All Countries</option>
                {availableCountries.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="map-filter-threat" className="block text-[10px] font-mono uppercase text-[#737373] mb-1">
                Threat Type
              </label>
              <select
                id="map-filter-threat"
                value={filters.threatType}
                onChange={(e) => onFiltersChange({ ...filters, threatType: e.target.value })}
                className="w-full rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2 py-1.5 text-xs font-mono text-[#171717]"
              >
                <option value="all">All Threats</option>
                <option value="tor">Tor Exit Node</option>
                <option value="vpn">Commercial VPN / Proxy</option>
                <option value="impossible_travel">Impossible Travel</option>
              </select>
            </div>

            <div>
              <label htmlFor="map-filter-date" className="block text-[10px] font-mono uppercase text-[#737373] mb-1">
                Time Window
              </label>
              <select
                id="map-filter-date"
                value={filters.dateRange}
                onChange={(e) =>
                  onFiltersChange({
                    ...filters,
                    dateRange: e.target.value as ThreatMapFilters["dateRange"],
                  })
                }
                className="w-full rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2 py-1.5 text-xs font-mono text-[#171717]"
              >
                <option value="all">All Time</option>
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
              </select>
            </div>

            <div className="flex items-end pb-1">
              <label className="inline-flex items-center gap-2 text-xs font-mono text-[#171717] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={filters.includeSimulated}
                  onChange={(e) =>
                    onFiltersChange({ ...filters, includeSimulated: e.target.checked })
                  }
                  className="rounded border-[#E8E8E8] text-[#16A765] focus:ring-[#16A765]"
                />
                Include Simulated
              </label>
            </div>
          </div>
        </CardHeader>

        <CardContent className="p-4 space-y-4">
          {error && (
            <div className="rounded-md border border-rose-300 bg-rose-50 p-3 text-xs text-rose-800 font-mono flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-rose-600 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* Severity & Route Legend */}
          <div
            data-testid="threat-map-legend"
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-3 py-2 text-[11px] font-mono"
          >
            <div className="flex flex-wrap items-center gap-4">
              <span className="font-semibold text-[#737373] uppercase flex items-center gap-1">
                <Layers className="h-3.5 w-3.5" /> Legend:
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#171717]">
                <span className="h-2.5 w-2.5 rounded-full bg-rose-600 inline-block" /> Critical (85–100)
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#171717]">
                <span className="h-2.5 w-2.5 rounded-full bg-orange-600 inline-block" /> High (60–84)
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#171717]">
                <span className="h-2.5 w-2.5 rounded-full bg-amber-600 inline-block" /> Medium (30–59)
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#171717]">
                <span className="h-2.5 w-2.5 rounded-full bg-[#16A765] inline-block" /> Low (0–29)
              </span>
            </div>
            <div className="flex items-center gap-1.5 text-rose-700 font-semibold">
              <span className="inline-block w-5 border-t-2 border-dashed border-rose-600" />
              Impossible Travel (&gt;900 km/h)
            </div>
          </div>

          {/* Map Canvas + Selected Marker Details Split */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className={`${selectedEvent ? "lg:col-span-2" : "lg:col-span-3"} relative`}>
              <div
                ref={mapContainerRef}
                data-testid="threat-map-canvas"
                className="w-full h-[420px] rounded-lg border border-[#E8E8E8] bg-[#F1F5F9] overflow-hidden z-0"
              />
              {geolocatedEvents.length === 0 && !isLoading && (
                <div
                  data-testid="threat-map-empty"
                  className="absolute inset-0 z-10 flex flex-col items-center justify-center bg-white/85 backdrop-blur-xs rounded-lg p-6 text-center space-y-2"
                >
                  <MapPinOff className="h-8 w-8 text-[#737373]" />
                  <p className="text-sm font-semibold text-[#171717]">
                    No geolocated events match the current filters
                  </p>
                  <p className="text-xs text-[#737373] max-w-md">
                    Events using reserved/test or private IP addresses (e.g. 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 127.0.0.1) are excluded from map plotting.
                  </p>
                </div>
              )}
            </div>

            {/* Marker Detail Side Panel */}
            {selectedEvent && (
              <div
                data-testid="map-marker-detail-panel"
                className="rounded-lg border border-[#E8E8E8] bg-[#FAFAFA] p-4 space-y-3 text-xs font-mono overflow-y-auto max-h-[420px]"
              >
                <div className="flex items-start justify-between gap-2 border-b border-[#E8E8E8] pb-2">
                  <div>
                    <div className="font-bold text-[#171717] text-sm">{selectedEvent.userEmail}</div>
                    <div className="text-[11px] text-[#737373]">Event ID: {selectedEvent.id}</div>
                  </div>
                  <RiskBadge score={selectedEvent.riskScore} severity={selectedEvent.severity} />
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {selectedEvent.isSimulated ? (
                    <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-800 text-[10px]">
                      SIMULATED
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="border-emerald-300 bg-emerald-50 text-emerald-800 text-[10px]">
                      GENUINE
                    </Badge>
                  )}
                  {selectedEvent.isTor && (
                    <Badge variant="outline" className="border-rose-300 bg-rose-50 text-rose-700 text-[10px]">
                      TOR EXIT
                    </Badge>
                  )}
                  {selectedEvent.isVpn && (
                    <Badge variant="outline" className="border-orange-300 bg-orange-50 text-orange-700 text-[10px]">
                      VPN / PROXY
                    </Badge>
                  )}
                </div>

                <div className="space-y-1.5 text-[11px]">
                  <div><span className="text-[#737373]">IP Address:</span> {selectedEvent.ipAddress}</div>
                  <div><span className="text-[#737373]">Country:</span> {selectedEvent.location.country} ({selectedEvent.location.countryCode || "N/A"})</div>
                  <div><span className="text-[#737373]">Region:</span> {selectedEvent.location.region || "Unavailable"}</div>
                  <div><span className="text-[#737373]">City:</span> {selectedEvent.location.city}</div>
                  <div>
                    <span className="text-[#737373]">Est. Coordinates:</span>{" "}
                    {selectedEvent.location.latitude?.toFixed(4)}, {selectedEvent.location.longitude?.toFixed(4)}
                  </div>
                  <div>
                    <span className="text-[#737373]">Accuracy Radius:</span>{" "}
                    {selectedEvent.location.accuracyRadius != null
                      ? `±${selectedEvent.location.accuracyRadius} km`
                      : "Not reported"}
                  </div>
                  <div>
                    <span className="text-[#737373]">ISP / ASN:</span>{" "}
                    {selectedEvent.location.isp || selectedEvent.location.networkProvider
                      ? `${selectedEvent.location.isp || selectedEvent.location.networkProvider}${selectedEvent.location.asn ? ` (AS${selectedEvent.location.asn})` : ""}`
                      : "Unavailable"}
                  </div>
                  <div>
                    <span className="text-[#737373]">Device:</span>{" "}
                    {selectedEvent.device.browser} / {selectedEvent.device.os} ({selectedEvent.device.deviceType})
                  </div>
                  <div>
                    <span className="text-[#737373]">Recommended Action:</span>{" "}
                    <span className="font-semibold">{selectedEvent.recommendedAction}</span>
                  </div>
                  <div>
                    <span className="text-[#737373]">Enforced Action:</span>{" "}
                    <span className="font-semibold">{selectedEvent.enforcedAction || selectedEvent.recommendedAction}</span>
                  </div>
                  <div>
                    <span className="text-[#737373]">Timestamp:</span>{" "}
                    {formatTimestamp(selectedEvent.timestamp)}
                  </div>
                </div>

                {selectedEvent.triggeredFactors && selectedEvent.triggeredFactors.length > 0 && (
                  <div className="space-y-1 pt-1 border-t border-[#E8E8E8]">
                    <div className="text-[10px] font-bold uppercase text-[#737373]">Triggered Factors:</div>
                    {selectedEvent.triggeredFactors.map((f) => (
                      <div key={f.id} className="text-[10px] text-rose-700">
                        • {f.name} (+{f.impactScore})
                      </div>
                    ))}
                  </div>
                )}

                <div className="pt-2 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenAudit(selectedEvent)}
                    data-testid="map-open-audit-btn"
                    className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-md bg-[#16A765] px-3 py-2 text-xs font-semibold text-white hover:bg-[#128A53] transition-colors"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    Open Audit Details
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedEvent(null)}
                    className="rounded-md border border-[#E8E8E8] bg-white px-2.5 py-2 text-xs text-[#737373] hover:text-[#171717]"
                  >
                    Close
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Impossible Travel Route Breakdown */}
          {visibleSegments.length > 0 && (
            <div className="space-y-2 pt-2 border-t border-[#E8E8E8]" data-testid="impossible-travel-panel">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#737373] flex items-center gap-1.5">
                <Navigation className="h-3.5 w-3.5 text-rose-600" />
                Same-User Travel Sequences ({visibleSegments.length})
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {visibleSegments.map((seg) => (
                  <div
                    key={seg.id}
                    className={`rounded-md border p-3 text-xs font-mono space-y-1 ${
                      seg.isSuspicious
                        ? "border-rose-200 bg-rose-50/50"
                        : "border-[#E8E8E8] bg-[#FAFAFA]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-[#171717]">{seg.userEmail}</span>
                      {seg.isSuspicious ? (
                        <Badge variant="outline" className="border-rose-300 bg-rose-100 text-rose-800 text-[10px]">
                          IMPOSSIBLE TRAVEL
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-[10px]">PLAUSIBLE</Badge>
                      )}
                    </div>
                    <div className="text-[11px] text-[#525252]">
                      {seg.fromLocation.city}, {seg.fromLocation.country} &rarr;{" "}
                      {seg.toLocation.city}, {seg.toLocation.country}
                    </div>
                    <div className="text-[11px] text-[#737373] flex flex-wrap gap-3">
                      <span>Distance: <strong className="text-[#171717]">{seg.distanceKm.toLocaleString()} km</strong></span>
                      <span>Interval: <strong className="text-[#171717]">{formatDuration(seg.timeDeltaSeconds)}</strong></span>
                      <span>
                        Velocity:{" "}
                        <strong className={seg.isSuspicious ? "text-rose-700" : "text-[#171717]"}>
                          {seg.impliedVelocityKmh.toLocaleString()} km/h
                        </strong>
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
