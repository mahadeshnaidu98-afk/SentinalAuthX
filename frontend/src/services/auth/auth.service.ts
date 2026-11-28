import { supabase, isSupabaseConfigured } from "@/lib/supabase";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";
import type {
  SignInCredentials,
  SignUpCredentials,
  PasswordResetRequest,
  UpdatePasswordRequest,
  AuthResponse,
  AuthSession,
  AuthUser,
  SignInResult,
} from "@/types/auth";

function getClientDeviceContext() {
  if (typeof navigator === "undefined") {
    return { browser: "Unknown", os: "Unknown", deviceType: "desktop" };
  }
  const ua = navigator.userAgent;
  const isMobile = /Mobile|Android|iPhone|iPad/i.test(ua);
  const browser = ua.includes("Chrome") && !ua.includes("Edg")
    ? "Chrome"
    : ua.includes("Safari") && !ua.includes("Chrome")
    ? "Safari"
    : ua.includes("Firefox")
    ? "Firefox"
    : ua.includes("Edg")
    ? "Edge"
    : "Browser";
  const os = ua.includes("Win")
    ? "Windows"
    : ua.includes("Mac")
    ? "macOS"
    : ua.includes("Linux")
    ? "Linux"
    : ua.includes("Android")
    ? "Android"
    : ua.includes("iPhone")
    ? "iOS"
    : "Unknown";
  return {
    browser,
    os,
    deviceType: isMobile ? "mobile" : "desktop",
  };
}

/**
 * Authentication service boundary interfacing with Supabase Auth.
 * Handles credential exchange, session retrieval, and auth lifecycle.
 */
export const authService = {
  /**
   * Retrieves the current Supabase session.
   */
  async getSession(): Promise<AuthResponse<AuthSession>> {
    if (!isSupabaseConfigured()) {
      return {
        data: null,
        error: {
          message: "Supabase credentials are not configured in .env. Please define VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY.",
          status: 503,
        },
      };
    }

    try {
      const { data, error } = await supabase.auth.getSession();
      if (error) {
        return { data: null, error: { message: error.message, status: error.status } };
      }
      return { data: data.session, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : "Failed to retrieve session" },
      };
    }
  },

  /**
   * Authenticates user using email and password, actively gated by SentinelAuth X.
   */
  async signIn(credentials: SignInCredentials): Promise<AuthResponse<SignInResult>> {
    if (!isSupabaseConfigured()) {
      return {
        data: null,
        error: {
          message: "Supabase credentials are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in .env before signing in.",
          status: 503,
        },
      };
    }

    try {
      const { data, error } = await supabase.auth.signInWithPassword({
        email: credentials.email,
        password: credentials.password,
      });

      if (error) {
        // Non-blocking telemetry for failed login; never logs password or credentials
        apiClient
          .post(
            API_ENDPOINTS.TELEMETRY_FAILED_LOGIN,
            {
              email: credentials.email,
              errorReason: error.message,
              device: getClientDeviceContext(),
            },
            { skipAuth: true }
          )
          .catch(() => {});

        return { data: null, error: { message: error.message, status: error.status } };
      }

      if (!data.user || !data.session) {
        return { data: null, error: { message: "No session returned after authentication" } };
      }

      // Active Gatekeeper Evaluation: Quarantine session until security gate evaluates attempt
      try {
        const gateRes = await apiClient.post<any>(API_ENDPOINTS.TELEMETRY_LOGIN, {
          email: credentials.email,
          device: getClientDeviceContext(),
        });

        const isApproved =
          gateRes?.status === "SUCCESS" ||
          gateRes?.status === "APPROVED" ||
          gateRes?.recommendedAction === "ALLOW" ||
          gateRes?.recommendedAction === "FLAG_FOR_REVIEW";

        const isChallenge =
          gateRes?.status === "CHALLENGED" ||
          gateRes?.status === "CHALLENGE_REQUIRED" ||
          gateRes?.recommendedAction === "STEP_UP_CHALLENGE";

        const isBlocked =
          gateRes?.status === "BLOCKED" ||
          gateRes?.recommendedAction === "BLOCK";

        // 1. Blocked Access
        if (isBlocked) {
          await supabase.auth.signOut().catch(() => {});
          apiClient.clearAuthGrant();
          return {
            data: {
              user: null,
              session: null,
              flowStatus: "ACCESS_BLOCKED",
              grant: null,
              gateDecision: gateRes,
              challenge: null,
            },
            error: {
              message: "Authentication blocked by SentinelAuth zero-trust security policy.",
              status: 403,
            },
          };
        }

        // 2. Step-Up Challenge Required
        if (isChallenge) {
          return {
            data: {
              user: data.user,
              session: data.session,
              flowStatus: "CHALLENGE_REQUIRED",
              grant: null,
              gateDecision: gateRes,
              challenge: {
                challengeId: gateRes.challengeId || gateRes.eventId || "challenge-required",
                challengeType: gateRes.challengeType || "TOTP",
                expiresAt: gateRes.expiresAt || new Date(Date.now() + 300000).toISOString(),
                totpUri: gateRes.totpUri,
                qrSecret: gateRes.qrSecret,
                riskScore: gateRes.riskScore ?? 45,
                severity: gateRes.severity || "medium",
                recommendedAction: "STEP_UP_CHALLENGE",
                eventId: gateRes.eventId,
                explanation: gateRes.explanation,
              },
            },
            error: null,
          };
        }

        // 3. Approved Access
        if (isApproved) {
          if (gateRes?.grant) {
            apiClient.setAuthGrant(gateRes.grant);
          }
          return {
            data: {
              user: data.user,
              session: data.session,
              flowStatus: "AUTHENTICATED",
              grant: gateRes?.grant || null,
              gateDecision: gateRes,
              challenge: null,
            },
            error: null,
          };
        }

        // Fallback Block
        await supabase.auth.signOut().catch(() => {});
        apiClient.clearAuthGrant();
        return {
          data: {
            user: null,
            session: null,
            flowStatus: "ACCESS_BLOCKED",
            grant: null,
            gateDecision: gateRes,
            challenge: null,
          },
          error: {
            message: "Authentication blocked by SentinelAuth zero-trust security policy.",
            status: 403,
          },
        };
      } catch (gateErr: any) {
        const status = gateErr?.status || (gateErr?.response?.status ?? 500);
        const details = gateErr?.details || {};

        if (status === 403 && (details?.code === "ACCESS_BLOCKED" || details?.status === "BLOCKED")) {
          await supabase.auth.signOut().catch(() => {});
          apiClient.clearAuthGrant();
          return {
            data: {
              user: null,
              session: null,
              flowStatus: "ACCESS_BLOCKED",
              grant: null,
              gateDecision: details,
              challenge: null,
            },
            error: {
              message: "Authentication blocked by SentinelAuth zero-trust security policy.",
              status: 403,
            },
          };
        }

        // Fail-closed: if SentinelAuth security service is unavailable, do not silently grant access!
        await supabase.auth.signOut().catch(() => {});
        apiClient.clearAuthGrant();
        return {
          data: {
            user: null,
            session: null,
            flowStatus: "AUTHENTICATION_ERROR",
            grant: null,
            gateDecision: null,
            challenge: null,
          },
          error: {
            message: gateErr?.message || "SentinelAuth security service unavailable. Access safely restricted.",
            status: status || 503,
          },
        };
      }
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : "Authentication error" },
      };
    }
  },

  /**
   * Verifies an MFA / TOTP step-up authentication challenge.
   */
  async verifyChallenge(challengeId: string, code: string): Promise<AuthResponse<{ grant: string; flowStatus: "AUTHENTICATED" }>> {
    try {
      const res = await apiClient.post<{
        status: string;
        code: string;
        grant?: string;
        grantId?: string;
        expiresAt?: string;
        message: string;
      }>(API_ENDPOINTS.AUTH_CHALLENGE_VERIFY, { challengeId, code });

      if (res.status === "APPROVED" && res.grant) {
        apiClient.setAuthGrant(res.grant);
        return {
          data: {
            grant: res.grant,
            flowStatus: "AUTHENTICATED",
          },
          error: null,
        };
      }

      return {
        data: null,
        error: {
          message: res.message || "Challenge verification failed.",
          status: 400,
        },
      };
    } catch (err: any) {
      return {
        data: null,
        error: {
          message: err?.message || "Verification code invalid or expired.",
          status: err?.status || 400,
        },
      };
    }
  },

  /**
   * Registers a new account with email and password.
   */
  async signUp(credentials: SignUpCredentials): Promise<AuthResponse<{ user: AuthUser | null; session: AuthSession | null }>> {
    if (!isSupabaseConfigured()) {
      return {
        data: null,
        error: {
          message: "Supabase credentials are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in .env before creating an account.",
          status: 503,
        },
      };
    }

    try {
      const { data, error } = await supabase.auth.signUp({
        email: credentials.email,
        password: credentials.password,
        options: {
          data: {
            full_name: credentials.fullName,
          },
        },
      });

      if (error) {
        return { data: null, error: { message: error.message, status: error.status } };
      }

      return { data: { user: data.user, session: data.session }, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : "Registration error" },
      };
    }
  },

  /**
   * Discards the active session, revokes server grants, and signs out the user.
   */
  async signOut(): Promise<AuthResponse<void>> {
    if (!isSupabaseConfigured()) {
      apiClient.clearAuthGrant();
      return { data: null, error: null };
    }

    try {
      // 1. Terminate server-side grant if active
      await apiClient.post(API_ENDPOINTS.AUTH_SESSION_REVOKE, {}).catch(() => {});
    } catch {
      // Ignore network errors during revoke
    } finally {
      // 2. Clear client session grant
      apiClient.clearAuthGrant();
      try {
        await supabase.auth.signOut();
      } catch {
        // Ignore signout errors
      }
    }

    return { data: undefined, error: null };
  },

  /**
   * Initiates password recovery email.
   */
  async resetPassword(request: PasswordResetRequest): Promise<AuthResponse<void>> {
    if (!isSupabaseConfigured()) {
      return {
        data: null,
        error: {
          message: "Supabase credentials are missing. Configure .env to enable password recovery.",
          status: 503,
        },
      };
    }

    try {
      const { error } = await supabase.auth.resetPasswordForEmail(request.email, {
        redirectTo: `${window.location.origin}/auth/callback?type=recovery`,
      });

      if (error) {
        return { data: null, error: { message: error.message, status: error.status } };
      }
      return { data: undefined, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : "Password recovery failed" },
      };
    }
  },

  /**
   * Updates user password (used after password reset callback).
   */
  async updatePassword(request: UpdatePasswordRequest): Promise<AuthResponse<void>> {
    if (!isSupabaseConfigured()) {
      return {
        data: null,
        error: {
          message: "Supabase credentials are missing.",
          status: 503,
        },
      };
    }

    try {
      const { error } = await supabase.auth.updateUser({
        password: request.password,
      });

      if (error) {
        return { data: null, error: { message: error.message, status: error.status } };
      }
      return { data: undefined, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : "Failed to update password" },
      };
    }
  },
};
