import React, { useState, useEffect } from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RiskBadge } from "@/components/common/RiskBadge";
import { Badge } from "@/components/ui/badge";
import { MOCK_RISK_EVENTS } from "@/mocks/securityFixtures";
import { formatTimestamp } from "@/lib/utils";
import { ShieldAlert, CheckCircle2, Play, Loader2, Cpu, AlertCircle, X, Shield, Activity, FileText, Globe, Table2, LayoutGrid } from "lucide-react";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";
import { useAuth } from "@/features/auth/hooks/useAuth";
import { ThreatMap, type ThreatMapFilters } from "./components/ThreatMap";
import { AuditLocationMap } from "./components/AuditLocationMap";
import type { RiskEvent, RiskSeverity, RiskAction, RiskFactor, ImpossibleTravelSegment, ThreatMapEventsResponse } from "@/types/security";

interface AuditLogItem {
  id: string;
  action: string;
  resourceType: string;
  actorId?: string | null;
  details?: Record<string, unknown>;
  timestamp?: string;
}

interface SecurityAlertItem {
  id: string;
  alertType: string;
  severity: string;
  title: string;
  description: string;
  status?: string;
  isResolved: boolean;
  createdAt?: string;
}

interface RiskEventAuditDetail {
  id: string;
  eventId: string;
  timestamp: string;
  userId?: string | null;
  userEmail: string;
  organizationId?: string | null;
  ipAddress: string;
  location: {
    city?: string;
    country?: string;
    countryCode?: string;
    latitude?: number;
    longitude?: number;
  };
  device: {
    browser?: string;
    os?: string;
    deviceType?: string;
  };
  status: string;
  decision: string;
  riskScore: number;
  severity: RiskSeverity;
  recommendedAction: RiskAction;
  enforcedAction: RiskAction;
  triggeredFactors: RiskFactor[];
  triggeredReasons: string[];
  explanation: string;
  resolved: boolean;
  isSimulated?: boolean;
  auditLogs: AuditLogItem[];
  alerts?: SecurityAlertItem[];
}

interface RiskEvaluateApiResponse {
  riskScore: number;
  severity: RiskSeverity;
  recommendedAction: RiskAction;
  triggeredFactors: RiskFactor[];
  triggeredReasons: string[];
  evaluatedAt: string;
  isDevelopmentEngine?: boolean;
  explanation: string;
  eventId?: string;
  isSimulated?: boolean;
}

export interface SampleScenario {
  id: string;
  name: string;
  description: string;
  demoScenarioId?: "impossible_travel" | "repeated_failures" | "unfamiliar_location";
  payload: {
    ipAddress: string;
    device: { browser: string; os: string; deviceType: string };
    location: { city: string; country: string; latitude?: number; longitude?: number };
    isKnownDevice: boolean;
    isVpnOrTor: boolean;
    failedAttempts: number;
  };
}

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: "low",
    name: "Scenario A: Clean Trusted Device",
    description: "Known enrolled hardware, local subnet IP, 0 failed attempts",
    payload: {
      ipAddress: "192.168.1.100",
      device: { browser: "Chrome 122", os: "Windows 11", deviceType: "desktop" },
      location: { city: "Seoul", country: "KR" },
      isKnownDevice: true,
      isVpnOrTor: false,
      failedAttempts: 0,
    },
  },
  {
    id: "medium",
    name: "Scenario B: New Device + 1 Failure",
    description: "Unenrolled mobile hardware, 1 prior failure in evaluation cycle",
    payload: {
      ipAddress: "192.168.1.105",
      device: { browser: "Mobile Safari", os: "iOS 18", deviceType: "mobile" },
      location: { city: "Tokyo", country: "JP" },
      isKnownDevice: false,
      isVpnOrTor: false,
      failedAttempts: 1,
    },
  },
  {
    id: "high",
    name: "Scenario C: Commercial VPN + Unenrolled Host",
    description: "Originating from flagged VPN subnet (198.51.100.x) with 1 failure",
    payload: {
      ipAddress: "198.51.100.42",
      device: { browser: "Firefox", os: "Linux", deviceType: "desktop" },
      location: { city: "Frankfurt", country: "DE" },
      isKnownDevice: false,
      isVpnOrTor: true,
      failedAttempts: 1,
    },
  },
  {
    id: "critical",
    name: "Scenario D: Anonymized Tor + Geo Anomaly",
    description: "Tor relay (10.99.1.x), anomalous country code, 3 failed attempts",
    payload: {
      ipAddress: "10.99.1.5",
      device: { browser: "Tor Browser", os: "Unknown", deviceType: "desktop" },
      location: { city: "Unknown", country: "KP" },
      isKnownDevice: false,
      isVpnOrTor: true,
      failedAttempts: 3,
    },
  },
  {
    id: "impossible-travel",
    demoScenarioId: "impossible_travel",
    name: "Scenario E: Aegis Impossible Travel (NY → Tokyo)",
    description: "Instant physical displacement across 10,850 km exceeding 900 km/h flight velocity",
    payload: {
      ipAddress: "203.0.113.88",
      device: { browser: "Chrome 124", os: "Windows 11", deviceType: "desktop" },
      location: { city: "Tokyo", country: "JP", latitude: 35.6762, longitude: 139.6503 },
      isKnownDevice: false,
      isVpnOrTor: false,
      failedAttempts: 0,
    },
  },
  {
    id: "repeated-failures",
    demoScenarioId: "repeated_failures",
    name: "Scenario F: Aegis Repeated Brute-Force Failures",
    description: "5 rapid consecutive authentication failures exceeding velocity thresholds",
    payload: {
      ipAddress: "192.168.1.120",
      device: { browser: "Automated Script", os: "Linux", deviceType: "desktop" },
      location: { city: "Frankfurt", country: "DE" },
      isKnownDevice: false,
      isVpnOrTor: false,
      failedAttempts: 5,
    },
  },
  {
    id: "unfamiliar-location",
    demoScenarioId: "unfamiliar_location",
    name: "Scenario G: Aegis Unfamiliar Location",
    description: "First-time authentication attempt originating from unobserved region (Sydney, AU)",
    payload: {
      ipAddress: "192.168.1.130",
      device: { browser: "Edge 123", os: "Windows 11", deviceType: "desktop" },
      location: { city: "Sydney", country: "AU" },
      isKnownDevice: false,
      isVpnOrTor: false,
      failedAttempts: 0,
    },
  },
];

export const RiskEventsPage: React.FC = () => {
  const { user } = useAuth();
  const [events, setEvents] = useState<RiskEvent[]>(MOCK_RISK_EVENTS);
  const [selectedScenarioIndex, setSelectedScenarioIndex] = useState(0);
  const [isEvaluating, setIsEvaluating] = useState(false);
  const [evaluationResult, setEvaluationResult] = useState<RiskEvaluateApiResponse | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);

  // Audit details modal state
  const [auditModalOpen, setAuditModalOpen] = useState(false);
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);
  const [auditEvent, setAuditEvent] = useState<RiskEvent | null>(null);
  const [auditDetail, setAuditDetail] = useState<RiskEventAuditDetail | null>(null);
  const [isAuditLoading, setIsAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  // Threat Map & View Mode state
  const [viewMode, setViewMode] = useState<"table" | "map" | "combined">("combined");
  const [mapSegments, setMapSegments] = useState<ImpossibleTravelSegment[]>([]);
  const [geoipStatus, setGeoipStatus] = useState<ThreatMapEventsResponse["geoipStatus"] | undefined>(undefined);
  const [isMapLoading, setIsMapLoading] = useState(false);
  const [mapError, setMapError] = useState<string | null>(null);
  const [mapFilters, setMapFilters] = useState<ThreatMapFilters>({
    severity: "all",
    country: "all",
    threatType: "all",
    dateRange: "all",
    includeSimulated: true,
  });

  // Close modal on Escape key press
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && auditModalOpen) {
        setAuditModalOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [auditModalOpen]);

  const fetchMapEvents = React.useCallback(async () => {
    setIsMapLoading(true);
    setMapError(null);
    try {
      const params = new URLSearchParams();
      params.set("limit", "100");
      params.set("includeSimulated", String(mapFilters.includeSimulated));
      if (mapFilters.severity !== "all") params.set("severity", mapFilters.severity);
      if (mapFilters.country !== "all") params.set("country", mapFilters.country);
      if (mapFilters.threatType !== "all") params.set("threatType", mapFilters.threatType);

      const data = await apiClient.get<ThreatMapEventsResponse>(
        `${API_ENDPOINTS.RISK_MAP_EVENTS}?${params.toString()}`
      );
      if (data && Array.isArray(data.events)) {
        if (data.events.length > 0) {
          setEvents(data.events);
        }
        setMapSegments(data.impossibleTravelSegments || []);
        setGeoipStatus(data.geoipStatus);
      }
    } catch {
      // Preserve existing events state in unauthenticated/offline demo mode
      setMapError(null);
    } finally {
      setIsMapLoading(false);
    }
  }, [mapFilters.includeSimulated, mapFilters.severity, mapFilters.country, mapFilters.threatType]);

  React.useEffect(() => {
    let isMounted = true;
    apiClient
      .get<{ items: RiskEvent[]; total: number }>(API_ENDPOINTS.RISK_EVENTS)
      .then((data) => {
        if (isMounted && data && Array.isArray(data.items) && data.items.length > 0) {
          setEvents(data.items);
        }
      })
      .catch(() => {});
    fetchMapEvents();
    return () => {
      isMounted = false;
    };
  }, [fetchMapEvents]);

  const handleOpenAudit = async (evt: RiskEvent) => {
    if (isAuditLoading) return;
    setSelectedAuditId(evt.id);
    setAuditEvent(evt);
    setAuditDetail(null);
    setAuditError(null);
    setIsAuditLoading(true);
    setAuditModalOpen(true);

    try {
      const data = await apiClient.get<RiskEventAuditDetail>(
        API_ENDPOINTS.RISK_EVENT_DETAILS(evt.id)
      );
      setAuditDetail(data);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load audit records from backend";
      setAuditError(msg);
    } finally {
      setIsAuditLoading(false);
    }
  };

  const getActionBadgeClass = (action: string) => {
    switch (action) {
      case "ALLOW":
        return "border-[#16A765]/40 bg-[#16A765]/10 text-[#16A765]";
      case "STEP_UP_CHALLENGE":
        return "border-amber-400 bg-amber-50 text-amber-800";
      case "FLAG_FOR_REVIEW":
        return "border-orange-400 bg-orange-50 text-orange-800";
      case "BLOCK":
        return "border-rose-400 bg-rose-50 text-rose-800";
      default:
        return "border-[#E8E8E8] bg-[#FAFAFA] text-[#171717]";
    }
  };

  const handleEvaluateScenario = async () => {
    setIsEvaluating(true);
    setApiError(null);

    const scenario = SAMPLE_SCENARIOS[selectedScenarioIndex] ?? SAMPLE_SCENARIOS[0];
    if (!scenario) return;
    const userEmail = user?.email || "operator@sentinelauth.io";

    try {
      let response: RiskEvaluateApiResponse;

      if (scenario.demoScenarioId) {
        // Exercise Aegis-inspired behavioral simulation endpoint
        response = await apiClient.post<RiskEvaluateApiResponse>(API_ENDPOINTS.DEMO_RUN_SCENARIO, {
          scenarioId: scenario.demoScenarioId,
          userEmail,
        });
      } else {
        // Direct telemetry risk evaluation for Scenarios A-D
        response = await apiClient.post<RiskEvaluateApiResponse>(API_ENDPOINTS.RISK_EVALUATE, {
          userEmail,
          ...scenario.payload,
        });
      }

      setEvaluationResult(response);

      let enforcedAction: RiskAction = response.recommendedAction;
      if (response.recommendedAction === "BLOCK") enforcedAction = "BLOCK";
      else if (response.recommendedAction === "STEP_UP_CHALLENGE") enforcedAction = "STEP_UP_CHALLENGE";
      else if (response.recommendedAction === "FLAG_FOR_REVIEW") enforcedAction = "FLAG_FOR_REVIEW";
      else enforcedAction = "ALLOW";

      // Prepend the new live-evaluated event to the table
      const newEvent: RiskEvent = {
        id: response.eventId || `EVT-LIVE-${Date.now().toString().slice(-4)}`,
        timestamp: response.evaluatedAt,
        userId: user?.id || "usr_dev_operator",
        userEmail,
        ipAddress: scenario.payload.ipAddress,
        location: scenario.payload.location,
        device: scenario.payload.device,
        riskScore: response.riskScore,
        severity: response.severity,
        recommendedAction: response.recommendedAction,
        enforcedAction,
        status: response.recommendedAction === "BLOCK" ? "BLOCKED" : (response.recommendedAction === "STEP_UP_CHALLENGE" ? "CHALLENGED" : (response.recommendedAction === "FLAG_FOR_REVIEW" ? "FLAGGED" : "SUCCESS")),
        triggeredFactors: response.triggeredFactors,
        resolved: response.recommendedAction === "ALLOW",
        isSimulated: response.isSimulated ?? (!!scenario.demoScenarioId),
      };

      setEvents((prev) => [newEvent, ...prev]);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : "Failed to reach risk engine on port 8000");
    } finally {
      setIsEvaluating(false);
    }
  };

  const selectedScenario = SAMPLE_SCENARIOS[selectedScenarioIndex] ?? SAMPLE_SCENARIOS[0];

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Suspicious Risk Events"
        description="Audit stream of anomalous authentication challenges and behavioral triggers."
        badge={
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="border-rose-200 bg-rose-50 text-rose-700 font-mono text-[11px]">
              {events.length} Suspicious Events
            </Badge>
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-800">
              SIMULATED TELEMETRY
            </span>
          </div>
        }
      />

      {/* Interactive Live Risk Evaluation Testing Panel */}
      <Card className="border-[#16A765]/40 bg-white shadow-xs">
        <CardHeader className="border-b border-[#E8E8E8] pb-3 bg-[#FAFAFA]">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#16A765]" />
              <CardTitle className="text-sm font-semibold text-[#171717]">
                Live Risk Assessment Simulator (FastAPI // Port 8000)
              </CardTitle>
            </div>
            <span className="font-mono text-[10px] text-[#737373] bg-white px-2 py-0.5 rounded border border-[#E8E8E8]">
              ENDPOINT: POST {selectedScenario?.demoScenarioId ? API_ENDPOINTS.DEMO_RUN_SCENARIO : API_ENDPOINTS.RISK_EVALUATE}
            </span>
          </div>
          <CardDescription className="text-xs text-[#737373]">
            Select a contextual login telemetry scenario to evaluate against the real-time backend risk-scoring engine.
          </CardDescription>
        </CardHeader>

        <CardContent className="p-4 sm:p-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
            {SAMPLE_SCENARIOS.map((sc, idx) => (
              <button
                key={sc.id}
                type="button"
                onClick={() => setSelectedScenarioIndex(idx)}
                className={`p-3 rounded-md border text-left transition-all ${
                  selectedScenarioIndex === idx
                    ? "border-[#16A765] bg-[#16A765]/5 ring-1 ring-[#16A765]"
                    : "border-[#E8E8E8] bg-white hover:bg-[#FAFAFA]"
                }`}
              >
                <div className="text-xs font-semibold text-[#171717]">{sc.name}</div>
                <div className="text-[11px] text-[#737373] mt-1 line-clamp-2">{sc.description}</div>
              </button>
            ))}
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
            <div className="text-xs text-[#737373] font-mono">
              Target Operator: <span className="text-[#171717] font-semibold">{user?.email || "operator@sentinelauth.io"}</span>
            </div>

            <button
              type="button"
              onClick={handleEvaluateScenario}
              disabled={isEvaluating}
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-[#16A765] px-4 py-2 font-mono text-xs font-bold text-white shadow-xs hover:bg-[#16A765]/90 disabled:opacity-50 transition-colors"
            >
              {isEvaluating ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>EVALUATING VIA FASTAPI...</span>
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 fill-white" />
                  <span>[ EVALUATE TELEMETRY VIA FASTAPI ]</span>
                </>
              )}
            </button>
          </div>

          {/* API Error Notification */}
          {apiError && (
            <div className="flex items-start gap-2 rounded-md border border-rose-300 bg-rose-50 p-3 text-xs text-rose-800 font-mono">
              <AlertCircle className="h-4 w-4 text-rose-600 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold">Backend Communication Failed: </span>
                {apiError} (Ensure FastAPI is active on http://127.0.0.1:8000)
              </div>
            </div>
          )}

          {/* Live Evaluation Result Banner */}
          {evaluationResult && (
            <div
              data-testid="live-evaluation-banner"
              className="rounded-lg border border-[#16A765]/30 bg-[#FAFAFA] p-4 text-xs space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E8E8E8] pb-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-bold text-xs text-[#171717]">LATEST ENGINE DECISION:</span>
                  <RiskBadge score={evaluationResult.riskScore} severity={evaluationResult.severity} />
                  <Badge variant="outline" className="font-mono text-[10px] font-bold">
                    ACTION: {evaluationResult.recommendedAction}
                  </Badge>
                  {(evaluationResult.isSimulated || selectedScenario?.demoScenarioId) && (
                    <span className="inline-flex items-center rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-800">
                      SIMULATED
                    </span>
                  )}
                </div>
                <span className="font-mono text-[10px] text-[#16A765] font-semibold">
                  ✓ FASTAPI EVALUATION NOMINAL
                </span>
              </div>

              <p className="text-xs text-[#171717] font-mono leading-relaxed">
                {evaluationResult.explanation}
              </p>

              {evaluationResult.triggeredFactors.length > 0 && (
                <div className="space-y-1.5">
                  <span className="text-[11px] font-mono font-semibold text-[#737373] uppercase">
                    Triggered Risk Factors ({evaluationResult.triggeredFactors.length}):
                  </span>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {evaluationResult.triggeredFactors.map((factor) => (
                      <div
                        key={factor.id}
                        className="rounded border border-[#E8E8E8] bg-white p-2.5 space-y-1 font-mono text-[11px]"
                      >
                        <div className="flex justify-between items-center text-rose-700 font-semibold">
                          <span className="flex items-center gap-1.5">
                            <ShieldAlert className="h-3 w-3 text-rose-600 shrink-0" />
                            {factor.name}
                          </span>
                          <span className="text-xs">+{factor.impactScore}</span>
                        </div>
                        <p className="text-[#737373] text-[10px] font-sans">{factor.description}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* View Mode Switcher: Events Table | Threat Map | Combined View */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Risk Events View Mode"
          className="inline-flex rounded-lg border border-[#E8E8E8] bg-[#FAFAFA] p-1 gap-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "table"}
            data-testid="view-mode-table"
            onClick={() => setViewMode("table")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-mono font-semibold transition-colors ${
              viewMode === "table"
                ? "bg-white text-[#171717] shadow-xs border border-[#E8E8E8]"
                : "text-[#737373] hover:text-[#171717]"
            }`}
          >
            <Table2 className="h-3.5 w-3.5 text-[#16A765]" />
            Events Table
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "map"}
            data-testid="view-mode-map"
            onClick={() => setViewMode("map")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-mono font-semibold transition-colors ${
              viewMode === "map"
                ? "bg-white text-[#171717] shadow-xs border border-[#E8E8E8]"
                : "text-[#737373] hover:text-[#171717]"
            }`}
          >
            <Globe className="h-3.5 w-3.5 text-[#16A765]" />
            Threat Map
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "combined"}
            data-testid="view-mode-combined"
            onClick={() => setViewMode("combined")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-mono font-semibold transition-colors ${
              viewMode === "combined"
                ? "bg-white text-[#171717] shadow-xs border border-[#E8E8E8]"
                : "text-[#737373] hover:text-[#171717]"
            }`}
          >
            <LayoutGrid className="h-3.5 w-3.5 text-[#16A765]" />
            Combined View
          </button>
        </div>
      </div>

      {/* Interactive Threat Map */}
      {(viewMode === "map" || viewMode === "combined") && (
        <ThreatMap
          events={events}
          impossibleTravelSegments={mapSegments}
          geoipStatus={geoipStatus}
          isLoading={isMapLoading}
          error={mapError}
          filters={mapFilters}
          onFiltersChange={setMapFilters}
          onRefresh={fetchMapEvents}
          onOpenAudit={handleOpenAudit}
        />
      )}

      {/* Main Audit Stream Table */}
      {(viewMode === "table" || viewMode === "combined") && (
      <Card className="border-[#E8E8E8] bg-white shadow-xs overflow-hidden" data-testid="events-table-card">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="bg-[#FAFAFA] border-b border-[#E8E8E8]">
                <TableHead className="font-semibold text-[#171717] text-xs">User &amp; IP</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Location &amp; Device</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Triggered Risk Factors</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Score</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Enforced Action</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Timestamp</TableHead>
                <TableHead className="text-right font-semibold text-[#171717] text-xs">Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.map((evt) => (
                <TableRow key={evt.id} className="hover:bg-[#FAFAFA] border-b border-[#E8E8E8]">
                  <TableCell>
                    <div className="font-medium text-xs text-[#171717] flex items-center gap-1.5">
                      <span>{evt.userEmail}</span>
                      {evt.isSimulated && (
                        <span className="inline-flex items-center rounded-full border border-amber-300 bg-amber-50 px-1.5 py-0.2 font-mono text-[9px] font-semibold text-amber-800">
                          SIM
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-[#737373]">{evt.ipAddress}</div>
                  </TableCell>
                  <TableCell>
                    <div className="text-xs text-[#171717]">{evt.location.city}, {evt.location.country}</div>
                    <div className="text-[11px] text-[#737373]">{evt.device.browser}</div>
                  </TableCell>
                  <TableCell>
                    <div className="space-y-1">
                      {evt.triggeredFactors.length > 0 ? (
                        evt.triggeredFactors.map((f) => (
                          <div key={f.id} className="text-xs font-mono flex items-center gap-1.5 text-rose-700">
                            <ShieldAlert className="h-3 w-3 shrink-0 text-rose-600" />
                            <span>{f.name}</span>
                          </div>
                        ))
                      ) : (
                        <span className="text-xs text-[#737373] italic">None (Baseline Login)</span>
                      )}
                    </div>
                  </TableCell>
                  <TableCell>
                    <RiskBadge score={evt.riskScore} severity={evt.severity} />
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className={`font-mono text-[10px] font-bold ${getActionBadgeClass(evt.enforcedAction || evt.recommendedAction)}`}>
                      {evt.enforcedAction || evt.recommendedAction}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs text-[#737373] whitespace-nowrap">
                    {formatTimestamp(evt.timestamp)}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex items-center justify-end gap-2">
                      {evt.resolved ? (
                        <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#16A765]">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Resolved
                        </span>
                      ) : (
                        <span className={`inline-flex items-center gap-1 text-[11px] font-semibold ${evt.recommendedAction === "BLOCK" ? "text-rose-700" : (evt.recommendedAction === "STEP_UP_CHALLENGE" ? "text-amber-700" : "text-orange-700")}`}>
                          <AlertCircle className="h-3.5 w-3.5" /> {evt.recommendedAction === "BLOCK" ? "Blocked" : (evt.recommendedAction === "STEP_UP_CHALLENGE" ? "Challenged" : "Flagged")}
                        </span>
                      )}
                      <button
                        type="button"
                        data-testid={`audit-btn-${evt.id}`}
                        onClick={() => handleOpenAudit(evt)}
                        disabled={isAuditLoading && selectedAuditId === evt.id}
                        className="rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2.5 py-1 text-xs font-medium text-[#171717] hover:border-[#16A765] hover:text-[#16A765] transition-colors focus:outline-hidden focus:ring-1 focus:ring-[#16A765] disabled:opacity-50"
                        aria-label={`Audit event ${evt.id}`}
                      >
                        {isAuditLoading && selectedAuditId === evt.id ? (
                          <Loader2 className="h-3 w-3 animate-spin inline" />
                        ) : (
                          "Audit"
                        )}
                      </button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      )}

      {/* Audit Detail Modal */}
      {auditModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="audit-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40 backdrop-blur-xs"
        >
          <div
            data-testid="audit-detail-modal"
            className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl border border-[#E8E8E8] bg-white p-6 shadow-2xl text-left font-sans space-y-5"
          >
            {/* Modal Header */}
            <div className="flex items-start justify-between border-b border-[#E8E8E8] pb-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 id="audit-modal-title" className="text-base font-bold text-[#171717] flex items-center gap-1.5 font-mono">
                    <Shield className="h-4 w-4 text-[#16A765]" />
                    Event Audit: {selectedAuditId || auditEvent?.id}
                  </h3>
                  {(auditDetail?.isSimulated ?? auditEvent?.isSimulated) ? (
                    <span className="inline-flex items-center rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-800">
                      SIMULATED TELEMETRY
                    </span>
                  ) : (
                    <span className="inline-flex items-center rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                      GENUINE AUTHENTICATION
                    </span>
                  )}
                </div>
                <p className="text-xs text-[#737373] font-mono">
                  Recorded: {formatTimestamp(auditDetail?.timestamp || auditEvent?.timestamp || new Date().toISOString())}
                </p>
              </div>

              <div className="flex items-center gap-2">
                <RiskBadge
                  score={auditDetail?.riskScore ?? auditEvent?.riskScore ?? 0}
                  severity={auditDetail?.severity ?? auditEvent?.severity ?? "low"}
                />
                <button
                  type="button"
                  onClick={() => setAuditModalOpen(false)}
                  className="rounded p-1 text-[#737373] hover:bg-[#FAFAFA] hover:text-[#171717] transition-colors focus:outline-hidden focus:ring-1 focus:ring-[#16A765]"
                  aria-label="Close modal"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
            </div>

            {/* Loading Indicator */}
            {isAuditLoading && (
              <div className="flex flex-col items-center justify-center p-8 space-y-2 text-[#737373] font-mono text-xs">
                <Loader2 className="h-6 w-6 animate-spin text-[#16A765]" />
                <span>Fetching cryptographically verified audit records...</span>
              </div>
            )}

            {/* Error Banner */}
            {auditError && (
              <div className="rounded-md border border-rose-300 bg-rose-50 p-3 text-xs text-rose-800 font-mono flex items-start gap-2">
                <AlertCircle className="h-4 w-4 text-rose-600 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold">Audit Record Query Notice:</div>
                  <div>{auditError} (Showing local telemetry baseline)</div>
                </div>
              </div>
            )}

            {/* Modal Body Content */}
            {(!isAuditLoading || auditEvent) && (
              <div className="space-y-4 text-xs font-mono">
                {/* 1. Context & User Identity */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <FileText className="h-3.5 w-3.5 text-[#16A765]" />
                    User &amp; Organization Context
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 rounded-lg bg-[#FAFAFA] border border-[#E8E8E8] p-3 text-[11px]">
                    <div>
                      <span className="text-[#737373]">User Identifier: </span>
                      <span className="font-semibold text-[#171717]">
                        {auditDetail?.userEmail || auditEvent?.userEmail || "Unknown"}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#737373]">User UUID: </span>
                      <span className="text-[#171717]">
                        {auditDetail?.userId || auditEvent?.userId || "Unassigned"}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#737373]">Organization ID: </span>
                      <span className="text-[#171717]">
                        {auditDetail?.organizationId || "Primary Tenant"}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#737373]">Session Classification: </span>
                      <span className="font-semibold text-[#171717]">
                        {(auditDetail?.isSimulated ?? auditEvent?.isSimulated) ? "Deterministic Simulation" : "Production Session"}
                      </span>
                    </div>
                  </div>
                </div>

                {/* 2. Source Telemetry & Hardware Fingerprint */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <Cpu className="h-3.5 w-3.5 text-[#16A765]" />
                    Source Telemetry &amp; Hardware
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 rounded-lg bg-[#FAFAFA] border border-[#E8E8E8] p-3 text-[11px]">
                    <div>
                      <span className="text-[#737373]">Client IP Address: </span>
                      <span className="text-[#171717]">{auditDetail?.ipAddress || auditEvent?.ipAddress}</span>
                    </div>
                    <div>
                      <span className="text-[#737373]">Resolved Location: </span>
                      <span className="text-[#171717]">
                        {(auditDetail?.location?.city || auditEvent?.location?.city || "Unknown")}, {(auditDetail?.location?.country || auditEvent?.location?.country || "Unknown")}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#737373]">Browser Engine: </span>
                      <span className="text-[#171717]">
                        {auditDetail?.device?.browser || auditEvent?.device?.browser || "Unknown"}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#737373]">Operating System / Host: </span>
                      <span className="text-[#171717]">
                        {auditDetail?.device?.os || auditEvent?.device?.os || "Unknown"} ({auditDetail?.device?.deviceType || auditEvent?.device?.deviceType || "desktop"})
                      </span>
                    </div>
                  </div>
                </div>

                {/* 2b. Audit Location Map */}
                <AuditLocationMap
                  ipAddress={auditDetail?.ipAddress || auditEvent?.ipAddress || "127.0.0.1"}
                  location={auditDetail?.location || auditEvent?.location}
                  severity={auditDetail?.severity || auditEvent?.severity || "low"}
                  enforcedAction={auditDetail?.enforcedAction || auditDetail?.recommendedAction || auditEvent?.enforcedAction || auditEvent?.recommendedAction}
                  isSimulated={Boolean(auditDetail?.isSimulated ?? auditEvent?.isSimulated)}
                  isTor={Boolean(
                    (auditDetail?.triggeredFactors || auditEvent?.triggeredFactors || []).some(
                      (f) => f.id === "FACTOR-IP-TOR"
                    )
                  )}
                  isVpn={Boolean(
                    (auditDetail?.triggeredFactors || auditEvent?.triggeredFactors || []).some(
                      (f) => f.id === "FACTOR-IP-VPN"
                    )
                  )}
                />

                {/* 3. Risk Assessment & Enforced Security Posture */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <Activity className="h-3.5 w-3.5 text-[#16A765]" />
                    Risk Assessment &amp; Enforcement
                  </div>
                  <div className="rounded-lg bg-[#FAFAFA] border border-[#E8E8E8] p-3 space-y-2 text-[11px]">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E8E8E8] pb-2">
                      <div className="flex items-center gap-2">
                        <span className="text-[#737373]">Enforced Action:</span>
                        <Badge variant="outline" className={`font-mono text-[10px] font-bold ${getActionBadgeClass(auditDetail?.enforcedAction || auditDetail?.recommendedAction || auditEvent?.enforcedAction || auditEvent?.recommendedAction || "ALLOW")}`}>
                          {auditDetail?.enforcedAction || auditDetail?.recommendedAction || auditEvent?.enforcedAction || auditEvent?.recommendedAction}
                        </Badge>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[#737373]">Auth Decision Status:</span>
                        <span className="font-bold text-[#171717]">
                          {auditDetail?.decision || auditDetail?.status || auditEvent?.status || (auditEvent?.resolved ? "SUCCESS" : "CHALLENGED")}
                        </span>
                      </div>
                    </div>
                    <p className="text-[11px] text-[#171717] leading-relaxed">
                      {auditDetail?.explanation || auditEvent?.explanation || "Evaluated by SentinelAuth zero-trust composite risk-scoring engine."}
                    </p>
                  </div>
                </div>

                {/* 4. Triggered Anomaly Risk Factors */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5 text-rose-600" />
                    Triggered Risk Factors ({(auditDetail?.triggeredFactors || auditEvent?.triggeredFactors || []).length})
                  </div>
                  {(auditDetail?.triggeredFactors || auditEvent?.triggeredFactors || []).length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {(auditDetail?.triggeredFactors || auditEvent?.triggeredFactors || []).map((factor) => (
                        <div
                          key={factor.id}
                          className="rounded border border-rose-200 bg-rose-50/50 p-2.5 space-y-1 text-[11px]"
                        >
                          <div className="flex justify-between items-center text-rose-800 font-semibold">
                            <span>{factor.name}</span>
                            <span>+{factor.impactScore}</span>
                          </div>
                          <p className="text-rose-900/80 text-[10px] font-sans">{factor.description}</p>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-xs text-[#737373] italic bg-[#FAFAFA] p-2.5 rounded border border-[#E8E8E8]">
                      No anomalous risk factors triggered. Baseline access criteria satisfied.
                    </div>
                  )}
                </div>

                {/* 5. Immutable Associated Audit Logs */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <FileText className="h-3.5 w-3.5 text-[#16A765]" />
                    Associated Immutable Audit Logs ({auditDetail?.auditLogs ? auditDetail.auditLogs.length : 0})
                  </div>
                  {auditDetail?.auditLogs && auditDetail.auditLogs.length > 0 ? (
                    <div className="space-y-1.5">
                      {auditDetail.auditLogs.map((log) => (
                        <div
                          key={log.id}
                          className="rounded border border-[#E8E8E8] bg-[#FAFAFA] p-2.5 text-[11px] flex flex-col sm:flex-row sm:items-center justify-between gap-1"
                        >
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className="font-mono text-[10px] font-bold bg-white">
                              {log.action}
                            </Badge>
                            <span className="text-[#171717]">{log.resourceType} ({log.id.slice(0, 8)}...)</span>
                          </div>
                          <span className="text-[#737373] text-[10px]">
                            {log.timestamp ? formatTimestamp(log.timestamp) : "Recorded"}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-xs text-[#737373] italic bg-[#FAFAFA] p-2.5 rounded border border-[#E8E8E8]">
                      No audit-log records found for this event.
                    </div>
                  )}
                </div>

                {/* 6. Security Alerts */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-[#737373] uppercase tracking-wider flex items-center gap-1.5">
                    <AlertCircle className="h-3.5 w-3.5 text-rose-600" />
                    Associated Security Alerts ({auditDetail?.alerts ? auditDetail.alerts.length : 0})
                  </div>
                  {auditDetail?.alerts && auditDetail.alerts.length > 0 ? (
                    <div className="space-y-1.5">
                      {auditDetail.alerts.map((alt) => (
                        <div
                          key={alt.id}
                          className="rounded border border-rose-200 bg-rose-50/40 p-2.5 text-[11px] flex flex-col sm:flex-row sm:items-center justify-between gap-1"
                        >
                          <div>
                            <span className="font-bold text-rose-800">{alt.title}</span>
                            <p className="text-[#737373] text-[10px] font-sans">{alt.description}</p>
                          </div>
                          <Badge variant="outline" className="border-rose-300 text-rose-700 font-mono text-[9px] uppercase self-start sm:self-center">
                            {alt.severity}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-xs text-[#737373] italic bg-[#FAFAFA] p-2.5 rounded border border-[#E8E8E8]">
                      No security alerts triggered for this event.
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Modal Footer */}
            <div className="flex justify-end pt-3 border-t border-[#E8E8E8]">
              <button
                type="button"
                onClick={() => setAuditModalOpen(false)}
                className="rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-4 py-2 font-mono text-xs font-semibold text-[#171717] hover:bg-[#E8E8E8] transition-colors focus:outline-hidden focus:ring-1 focus:ring-[#16A765]"
              >
                Close Audit Trail
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
