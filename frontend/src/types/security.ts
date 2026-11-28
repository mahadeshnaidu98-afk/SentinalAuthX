export type RiskSeverity = "low" | "medium" | "high" | "critical";

export type RiskAction = "ALLOW" | "STEP_UP_CHALLENGE" | "FLAG_FOR_REVIEW" | "BLOCK";

export interface RiskFactor {
  id: string;
  name: string;
  description: string;
  impactScore: number; // e.g. +25
  category: "GEO_ANOMALY" | "DEVICE_FINGERPRINT" | "IP_REPUTATION" | "BEHAVIORAL" | "VELOCITY";
}

export interface MapLocationMetadata {
  city?: string;
  country?: string;
  countryCode?: string | null;
  region?: string | null;
  timezone?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  accuracyRadius?: number | null;
  isp?: string | null;
  asn?: number | null;
  networkProvider?: string | null;
  resolutionStatus?: string | null;
  provider?: string | null;
  isTestDatabase?: boolean | null;
  message?: string | null;
}

export interface RiskEvent {
  id: string;
  timestamp: string;
  userId: string;
  userEmail: string;
  ipAddress: string;
  location: MapLocationMetadata;
  device: {
    browser: string;
    os: string;
    deviceType: string;
  };
  riskScore: number; // 0 - 100
  severity: RiskSeverity;
  recommendedAction: RiskAction;
  enforcedAction?: RiskAction;
  status?: string;
  explanation?: string;
  triggeredFactors: RiskFactor[];
  resolved: boolean;
  isSimulated?: boolean;
  isVpn?: boolean;
  isTor?: boolean;
  hasImpossibleTravel?: boolean;
}

export interface LoginActivity {
  id: string;
  timestamp: string;
  userEmail: string;
  ipAddress: string;
  location: string;
  device: string;
  status: "SUCCESS" | "FAILED" | "CHALLENGED" | "BLOCKED";
  riskScore: number;
}

export interface TrustedDevice {
  id: string;
  deviceName: string;
  browser: string;
  os: string;
  lastUsedAt: string;
  ipAddress: string;
  isCurrentDevice: boolean;
  trustedSince: string;
}

export interface SecurityPolicy {
  id: string;
  name: string;
  description: string;
  isEnabled: boolean;
  thresholdScore: number;
  action: RiskAction;
  enforcementMode: "MONITOR" | "ENFORCE";
  updatedAt: string;
}

export interface DashboardMetrics {
  totalLogins: number;
  highRiskLogins: number;
  blockedLogins: number;
  activePolicies: number;
  averageRiskScore: number;
  riskDistribution: {
    low: number;
    medium: number;
    high: number;
    critical: number;
  };
  recentTrend: {
    date: string;
    total: number;
    flagged: number;
    blocked: number;
  }[];
}

export interface ImpossibleTravelSegment {
  id: string;
  userId?: string | null;
  userEmail: string;
  fromEventId: string;
  toEventId: string;
  fromLocation: MapLocationMetadata;
  toLocation: MapLocationMetadata;
  fromIp: string;
  toIp: string;
  fromTimestamp: string;
  toTimestamp: string;
  distanceKm: number;
  timeDeltaSeconds: number;
  impliedVelocityKmh: number;
  isSuspicious: boolean;
  thresholdKmh: number;
  isSimulated?: boolean;
}

export interface ThreatMapEventsResponse {
  events: (RiskEvent & { eventId: string; organizationId?: string | null; status?: string })[];
  impossibleTravelSegments: ImpossibleTravelSegment[];
  totalCount: number;
  limit: number;
  offset: number;
  geoipStatus: {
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
  privacyNotice: string;
}

export interface IPIntelligenceResponse {
  ipAddress: string;
  ipVersion?: number | null;
  ipCategory: string;
  eligible: boolean;
  resolutionStatus: string;
  message?: string | null;
  country: string;
  countryCode?: string | null;
  region?: string | null;
  city: string;
  latitude?: number | null;
  longitude?: number | null;
  timezone?: string | null;
  accuracyRadius?: number | null;
  isp?: string | null;
  asn?: number | null;
  networkProvider?: string | null;
  isVpn: boolean;
  isTor: boolean;
  provider?: string | null;
  databaseType?: string | null;
  isTestDatabase: boolean;
  privacyNotice: string;
}
