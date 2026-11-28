import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  Users,
  AlertTriangle,
  ShieldBan,
  CheckCircle2,
  TrendingUp,
  Activity,
  ArrowUpRight,
  Database,
  ExternalLink,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { RiskBadge } from "@/components/common/RiskBadge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { MOCK_DASHBOARD_METRICS, MOCK_RISK_EVENTS } from "@/mocks/securityFixtures";
import { formatTimestamp } from "@/lib/utils";
import type { RiskEvent } from "@/types/security";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";

export const DashboardOverview: React.FC = () => {
  const [metrics, setMetrics] = useState(MOCK_DASHBOARD_METRICS);
  const [events, setEvents] = useState<RiskEvent[]>(MOCK_RISK_EVENTS);
  const [selectedEvent, setSelectedEvent] = useState<RiskEvent | null>(null);
  const [backendHealth, setBackendHealth] = useState<{ status: string; service: string } | null>(null);
  const [isPersisted, setIsPersisted] = useState(false);

  useEffect(() => {
    let isMounted = true;

    // Probe backend health
    apiClient
      .get<{ status: string; service: string }>(API_ENDPOINTS.HEALTH)
      .then((data) => {
        if (isMounted) setBackendHealth(data);
      })
      .catch(() => {
        if (isMounted) setBackendHealth(null);
      });

    // Fetch real/persisted activity metrics
    apiClient
      .get<{
        totalLogins: number;
        highRiskLogins: number;
        blockedLogins: number;
        activePolicies: number;
        averageRiskScore: number;
        riskDistribution: { low: number; medium: number; high: number; critical: number };
        recentTrend: Array<{ date: string; total: number; flagged: number; blocked?: number }>;
      }>(API_ENDPOINTS.LOGIN_METRICS)
      .then((data) => {
        if (isMounted && data && typeof data.totalLogins === "number") {
          setMetrics((prev) => ({
            ...prev,
            totalLogins: data.totalLogins,
            highRiskLogins: data.highRiskLogins,
            blockedLogins: data.blockedLogins,
            activePolicies: data.activePolicies,
            averageRiskScore: data.averageRiskScore,
            riskDistribution: data.riskDistribution || prev.riskDistribution,
            recentTrend: data.recentTrend?.length
              ? data.recentTrend.map((t) => ({
                  date: t.date,
                  total: t.total,
                  flagged: t.flagged,
                  blocked: t.blocked ?? 0,
                }))
              : prev.recentTrend,
          }));
        }
      })
      .catch(() => {});

    // Fetch real/persisted security events
    apiClient
      .get<{ items: RiskEvent[]; total: number; isDevelopmentFixtures?: boolean }>(API_ENDPOINTS.RISK_EVENTS)
      .then((data) => {
        if (isMounted && data && Array.isArray(data.items) && data.items.length > 0) {
          setEvents(data.items);
          if (data.isDevelopmentFixtures === false) {
            setIsPersisted(true);
          }
        }
      })
      .catch(() => {});

    return () => {
      isMounted = false;
    };
  }, []);

  // Authentication Success Rate Calculation
  const successRate =
    metrics.totalLogins > 0
      ? (((metrics.totalLogins - metrics.blockedLogins) / metrics.totalLogins) * 100).toFixed(1)
      : "100.0";

  // Risk distribution colors: Low (green), Medium (amber), High (orange-red), Critical (red)
  const distributionData = [
    { name: "Low Risk", value: metrics.riskDistribution.low, color: "#16A765" },
    { name: "Medium Risk", value: metrics.riskDistribution.medium, color: "#F59E0B" },
    { name: "High Risk", value: metrics.riskDistribution.high, color: "#F97316" },
    { name: "Critical", value: metrics.riskDistribution.critical, color: "#EF4444" },
  ];

  return (
    <div className="space-y-6 text-left">
      {/* 9.4 Header with Clear Demo Telemetry Disclosure */}
      <PageHeader
        title="Security Console Overview"
        description="Continuous authentication posture, adaptive risk distribution, and zero-trust policy decisions."
        badge={
          <div className="flex flex-wrap items-center gap-2">
            {backendHealth?.status === "healthy" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-800">
                <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
                <span>RISK ENGINE: ONLINE (PORT 8000)</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-slate-600">
                <span className="h-2 w-2 rounded-full bg-slate-400" />
                <span>RISK ENGINE: STANDBY</span>
              </span>
            )}
            {isPersisted ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-800">
                <Database className="h-3 w-3 text-emerald-600" />
                <span>POSTGRESQL PERSISTED</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-amber-800">
                <Database className="h-3 w-3 text-amber-600" />
                <span>DEMO FIXTURES ACTIVE</span>
              </span>
            )}
          </div>
        }
        actions={
          <div className="flex items-center gap-2">
            <Link to="/dashboard/policies">
              <button
                type="button"
                className="inline-flex items-center gap-1.5 rounded-md bg-[#16A765] px-3 py-1.5 text-xs font-semibold text-white shadow-xs hover:bg-[#16A765]/90 transition-colors"
              >
                Manage Policies
              </button>
            </Link>
          </div>
        }
      />

      {/* 9.4 Summary Cards: Total, High-Risk, Blocked, Success Rate */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {/* Total Login Attempts */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-[#737373]">
              Total Login Attempts
            </CardTitle>
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#FAFAFA] text-[#171717]">
              <Users className="h-4 w-4" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono text-[#171717]">
              {metrics.totalLogins.toLocaleString()}
            </div>
            <p className="text-xs text-[#737373] mt-1 flex items-center gap-1">
              <TrendingUp className="h-3 w-3 text-[#16A765]" />
              <span className="text-[#16A765] font-semibold">+12.4%</span> evaluated vs last cycle
            </p>
          </CardContent>
        </Card>

        {/* High-Risk Attempts */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-[#737373]">
              High-Risk Attempts
            </CardTitle>
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-amber-50 text-amber-600">
              <AlertTriangle className="h-4 w-4" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono text-amber-600">
              {metrics.highRiskLogins}
            </div>
            <p className="text-xs text-[#737373] mt-1">
              Triggered WebAuthn / Step-Up MFA
            </p>
          </CardContent>
        </Card>

        {/* Blocked Attempts */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-[#737373]">
              Blocked Attempts
            </CardTitle>
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-rose-50 text-rose-600">
              <ShieldBan className="h-4 w-4" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono text-rose-600">
              {metrics.blockedLogins}
            </div>
            <p className="text-xs text-[#737373] mt-1">
              Zero-Trust automatic gateway drops
            </p>
          </CardContent>
        </Card>

        {/* Authentication Success Rate */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-[#737373]">
              Auth Success Rate
            </CardTitle>
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-emerald-50 text-emerald-600">
              <CheckCircle2 className="h-4 w-4" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono text-[#16A765]">
              {successRate}%
            </div>
            <p className="text-xs text-[#737373] mt-1">
              Legitimate user baseline nominal
            </p>
          </CardContent>
        </Card>
      </div>

      {/* 9.4 Charts Section: Login Activity Trends & Risk Distribution */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Login Activity Trends (AreaChart) */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs lg:col-span-2">
          <CardHeader className="border-b border-[#E8E8E8] pb-4">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-sm font-semibold text-[#171717]">
                  Login Activity &amp; Anomaly Trends
                </CardTitle>
                <CardDescription className="text-xs text-[#737373]">
                  7-day sliding window of evaluated authentications vs flagged challenges
                </CardDescription>
              </div>
              <Activity className="h-4 w-4 text-[#737373]" />
            </div>
          </CardHeader>
          <CardContent className="pt-4">
            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={metrics.recentTrend} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="totalLoginsFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#16A765" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#16A765" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="flaggedLoginsFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#EF4444" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="date" stroke="#737373" fontSize={11} tickLine={false} />
                  <YAxis stroke="#737373" fontSize={11} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#FFFFFF",
                      borderColor: "#E8E8E8",
                      borderRadius: "0.375rem",
                      boxShadow: "0 4px 6px -1px rgba(0, 0, 0, 0.1)",
                      fontSize: "12px",
                      color: "#171717",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="total"
                    stroke="#16A765"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#totalLoginsFill)"
                    name="Total Logins"
                  />
                  <Area
                    type="monotone"
                    dataKey="flagged"
                    stroke="#EF4444"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#flaggedLoginsFill)"
                    name="Flagged Anomalies"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>

        {/* Risk Distribution (Pie/Donut Chart) */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="border-b border-[#E8E8E8] pb-4">
            <CardTitle className="text-sm font-semibold text-[#171717]">
              Risk Band Distribution
            </CardTitle>
            <CardDescription className="text-xs text-[#737373]">
              Evaluated sessions by heuristic score band
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-4 flex flex-col items-center">
            <div className="h-[150px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={distributionData}
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={68}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {distributionData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#FFFFFF",
                      borderColor: "#E8E8E8",
                      borderRadius: "0.375rem",
                      fontSize: "12px",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="grid grid-cols-2 gap-2 w-full pt-3 text-[11px] font-mono border-t border-[#E8E8E8]">
              {distributionData.map((d) => (
                <div key={d.name} className="flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: d.color }} />
                  <span className="text-[#737373] truncate">{d.name}:</span>
                  <span className="font-semibold text-[#171717] ml-auto">{d.value.toLocaleString()}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 9.4 Recent Security Events Table */}
      <Card className="border-[#E8E8E8] bg-white shadow-xs overflow-hidden">
        <CardHeader className="flex flex-row items-center justify-between border-b border-[#E8E8E8] py-4">
          <div>
            <CardTitle className="text-sm font-semibold text-[#171717]">
              Recent Security Events
            </CardTitle>
            <CardDescription className="text-xs text-[#737373]">
              Flagged authentication events requiring SOC audit or adaptive policy challenge
            </CardDescription>
          </div>
          <Link
            to="/dashboard/risk-events"
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#16A765] hover:underline"
          >
            <span>View All Events</span>
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="bg-[#FAFAFA] border-b border-[#E8E8E8]">
                <TableHead className="font-semibold text-[#171717] text-xs">Event ID</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Timestamp</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Account Reference</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Risk Score</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Severity</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Decision</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs text-right">Details Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.map((evt) => (
                <TableRow key={evt.id} className="hover:bg-[#FAFAFA] border-b border-[#E8E8E8]">
                  <TableCell className="font-mono text-xs font-bold text-[#171717]">
                    {evt.id}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-[#737373] whitespace-nowrap">
                    {formatTimestamp(evt.timestamp)}
                  </TableCell>
                  <TableCell>
                    <div className="font-medium text-xs text-[#171717]">{evt.userEmail}</div>
                    <div className="font-mono text-[11px] text-[#737373]">{evt.ipAddress} • {evt.location.city}</div>
                  </TableCell>
                  <TableCell>
                    <RiskBadge score={evt.riskScore} severity={evt.severity} />
                  </TableCell>
                  <TableCell>
                    <span className="font-mono text-xs uppercase font-semibold text-[#737373]">
                      {evt.severity}
                    </span>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {evt.recommendedAction}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-right">
                    <button
                      type="button"
                      onClick={() => setSelectedEvent(evt)}
                      className="inline-flex items-center gap-1 rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2 py-1 text-xs font-medium text-[#171717] hover:border-[#16A765] hover:text-[#16A765] transition-colors"
                    >
                      <span>Details</span>
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Details Dialog Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-xl border border-[#E8E8E8] bg-white p-6 shadow-xl text-left">
            <div className="flex items-start justify-between border-b border-[#E8E8E8] pb-3">
              <div>
                <h3 className="text-base font-bold text-[#171717]">
                  Event Audit: {selectedEvent.id}
                </h3>
                <p className="text-xs text-[#737373]">
                  {selectedEvent.userEmail} • {formatTimestamp(selectedEvent.timestamp)}
                </p>
              </div>
              <RiskBadge score={selectedEvent.riskScore} severity={selectedEvent.severity} />
            </div>

            <div className="my-4 space-y-3 text-xs">
              <div>
                <div className="text-[11px] font-semibold text-[#737373] uppercase">Location &amp; Hardware</div>
                <div className="mt-1 rounded bg-[#FAFAFA] p-2 font-mono text-[#171717]">
                  IP: {selectedEvent.ipAddress} ({selectedEvent.location.city}, {selectedEvent.location.country})<br />
                  Client: {selectedEvent.device.browser} on {selectedEvent.device.os}
                </div>
              </div>

              <div>
                <div className="text-[11px] font-semibold text-[#737373] uppercase">Triggered Anomaly Factors</div>
                <div className="mt-1 space-y-1">
                  {selectedEvent.triggeredFactors.length > 0 ? (
                    selectedEvent.triggeredFactors.map((factor) => (
                      <div key={factor.id} className="rounded border border-amber-200 bg-amber-50 p-2 text-amber-900">
                        <div className="font-semibold">{factor.name} (+{factor.impactScore} risk)</div>
                        <div className="text-[11px] text-amber-800">{factor.description}</div>
                      </div>
                    ))
                  ) : (
                    <div className="text-[#737373] italic">No active anomaly flags triggered.</div>
                  )}
                </div>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-[#E8E8E8]">
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-4 py-1.5 text-xs font-semibold text-[#171717] hover:bg-[#F1F1F1]"
              >
                Close Audit
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
