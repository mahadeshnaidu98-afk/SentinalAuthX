/**
 * SentinelAuth X FastAPI Endpoint Route Constants
 * All routes are relative to VITE_API_BASE_URL.
 */
export const API_ENDPOINTS = {
  // Health & System
  HEALTH: "/api/v1/health",
  VERSION: "/api/v1/version",

  // Active Gatekeeper & Step-Up MFA
  AUTH_GATE: "/api/v1/auth/gate",
  AUTH_CHALLENGE_VERIFY: "/api/v1/auth/challenge/verify",
  AUTH_SESSION_REVOKE: "/api/v1/auth/session/revoke",

  // Risk Engine & Telemetry
  RISK_EVALUATE: "/api/v1/risk/evaluate",
  RISK_EVENTS: "/api/v1/risk/events",
  RISK_EVENT_DETAILS: (id: string) => `/api/v1/risk/events/${id}`,
  RISK_EVENT_LOCATION: (id: string) => `/api/v1/risk/events/${id}/location`,
  RISK_MAP_EVENTS: "/api/v1/risk/map/events",
  RISK_MAP_IMPOSSIBLE_TRAVEL: "/api/v1/risk/map/impossible-travel",
  RISK_GEOIP_LOOKUP: (ip: string) => `/api/v1/risk/geoip/${encodeURIComponent(ip)}`,
  TELEMETRY_LOGIN: "/api/v1/telemetry/login",
  TELEMETRY_FAILED_LOGIN: "/api/v1/telemetry/failed-login",
  DEMO_RUN_SCENARIO: "/api/v1/demo/scenarios/run",

  // Login Activity & Audit Logs
  LOGIN_ACTIVITY: "/api/v1/activity/logins",
  LOGIN_METRICS: "/api/v1/activity/metrics",

  // Device Trust
  TRUSTED_DEVICES: "/api/v1/devices",
  REVOKE_DEVICE: (id: string) => `/api/v1/devices/${id}/revoke`,

  // Policy Engine
  POLICIES: "/api/v1/policies",
  POLICY_DETAILS: (id: string) => `/api/v1/policies/${id}`,
  TOGGLE_POLICY: (id: string) => `/api/v1/policies/${id}/toggle`,

  // Alerts & Audit
  ALERTS: "/api/v1/alerts",
  RESOLVE_ALERT: (id: string) => `/api/v1/alerts/${id}/resolve`,
  AUDIT_LOGS: "/api/v1/audit-logs",

  // Integrations
  INTEGRATIONS: "/api/v1/integrations",
} as const;
