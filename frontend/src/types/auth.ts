import type { User as SupabaseUser, Session as SupabaseSession } from "@supabase/supabase-js";

export type AuthUser = SupabaseUser;
export type AuthSession = SupabaseSession;

export type AuthFlowStatus =
  | "INITIAL"
  | "AUTHENTICATING"
  | "RISK_EVALUATION_PENDING"
  | "CHALLENGE_REQUIRED"
  | "AUTHENTICATED"
  | "ACCESS_BLOCKED"
  | "AUTHENTICATION_ERROR";

export interface StepUpChallengeData {
  challengeId: string;
  challengeType: string;
  expiresAt: string;
  totpUri?: string;
  qrSecret?: string;
  riskScore: number;
  severity: string;
  recommendedAction: string;
  eventId: string;
  explanation?: string;
}

export interface GateDecisionData {
  status: "APPROVED" | "CHALLENGE_REQUIRED" | "BLOCKED";
  code: string;
  grant?: string;
  grantId?: string;
  expiresAt?: string;
  challengeId?: string;
  challengeType?: string;
  totpUri?: string;
  qrSecret?: string;
  riskScore: number;
  severity: string;
  recommendedAction: string;
  eventId: string;
  explanation: string;
}

export interface SignInResult {
  user: AuthUser | null;
  session: AuthSession | null;
  flowStatus: AuthFlowStatus;
  grant?: string | null;
  gateDecision?: GateDecisionData | null;
  challenge?: StepUpChallengeData | null;
}

export interface AuthState {
  user: AuthUser | null;
  session: AuthSession | null;
  isLoading: boolean;
  isConfigured: boolean;
  error: string | null;
  flowStatus: AuthFlowStatus;
  challenge: StepUpChallengeData | null;
  gateDecision: GateDecisionData | null;
  grant: string | null;
}

export interface SignInCredentials {
  email: string;
  password: string;
}

export interface SignUpCredentials {
  email: string;
  password: string;
  fullName?: string;
}

export interface PasswordResetRequest {
  email: string;
}

export interface UpdatePasswordRequest {
  password: string;
}

export interface AuthResponse<T = unknown> {
  data: T | null;
  error: {
    message: string;
    status?: number;
  } | null;
}
