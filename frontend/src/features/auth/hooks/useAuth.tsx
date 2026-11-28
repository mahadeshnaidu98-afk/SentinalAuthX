import React, { createContext, useContext, useEffect, useState } from "react";
import { supabase, isSupabaseConfigured } from "@/lib/supabase";
import { apiClient } from "@/services/api/client";
import { authService } from "@/services/auth/auth.service";
import type {
  AuthUser,
  AuthSession,
  AuthFlowStatus,
  StepUpChallengeData,
  GateDecisionData,
  SignInCredentials,
  SignUpCredentials,
  PasswordResetRequest,
  UpdatePasswordRequest,
  AuthResponse,
  SignInResult,
} from "@/types/auth";

export interface AuthContextValue {
  user: AuthUser | null;
  session: AuthSession | null;
  flowStatus: AuthFlowStatus;
  challenge: StepUpChallengeData | null;
  gateDecision: GateDecisionData | null;
  grant: string | null;
  isLoading: boolean;
  isConfigured: boolean;
  error: string | null;
  signIn: (credentials: SignInCredentials) => Promise<AuthResponse<SignInResult>>;
  signUp: (credentials: SignUpCredentials) => Promise<AuthResponse<{ user: AuthUser | null; session: AuthSession | null }>>;
  signOut: () => Promise<void>;
  verifyChallenge: (code: string) => Promise<boolean>;
  acknowledgeBlocked: () => Promise<void>;
  resetPassword: (request: PasswordResetRequest) => Promise<AuthResponse<void>>;
  updatePassword: (request: UpdatePasswordRequest) => Promise<AuthResponse<void>>;
  clearError: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [session, setSession] = useState<AuthSession | null>(null);
  const [flowStatus, setFlowStatus] = useState<AuthFlowStatus>("INITIAL");
  const [challenge, setChallenge] = useState<StepUpChallengeData | null>(null);
  const [gateDecision, setGateDecision] = useState<GateDecisionData | null>(null);
  const [grant, setGrant] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const configured = isSupabaseConfigured();

  useEffect(() => {
    if (!configured) {
      setIsLoading(false);
      return;
    }

    let isMounted = true;

    // 1. Initial Session Retrieval & Gate Verification
    const initAuth = async () => {
      try {
        const { data, error: sessionError } = await supabase.auth.getSession();
        if (sessionError) {
          if (isMounted) {
            setError(sessionError.message);
            setFlowStatus("INITIAL");
          }
        } else if (isMounted && data.session) {
          setSession(data.session);
          setUser(data.session.user ?? null);
          const existingGrant = apiClient.getAuthGrant();
          if (existingGrant) {
            setGrant(existingGrant);
            setFlowStatus("AUTHENTICATED");
          } else {
            // Quarantine session: requires gate verification
            setFlowStatus("RISK_EVALUATION_PENDING");
          }
        } else if (isMounted) {
          setFlowStatus("INITIAL");
        }
      } catch (err) {
        if (isMounted) {
          setError(err instanceof Error ? err.message : "Failed to read auth session");
          setFlowStatus("AUTHENTICATION_ERROR");
        }
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    initAuth();

    // 2. Real-time Auth State Subscription
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, currentSession) => {
      if (!isMounted) return;
      if (event === "SIGNED_OUT" || !currentSession) {
        setUser(null);
        setSession(null);
        setGrant(null);
        setChallenge(null);
        apiClient.clearAuthGrant();
        setFlowStatus("INITIAL");
      }
      setIsLoading(false);
    });

    return () => {
      isMounted = false;
      subscription.unsubscribe();
    };
  }, [configured]);

  const signIn = async (credentials: SignInCredentials) => {
    setError(null);
    setIsLoading(true);
    setFlowStatus("AUTHENTICATING");
    try {
      const res = await authService.signIn(credentials);
      if (res.error) {
        if (res.data?.flowStatus === "ACCESS_BLOCKED") {
          setFlowStatus("ACCESS_BLOCKED");
          setGateDecision(res.data.gateDecision ?? null);
          setUser(null);
          setSession(null);
          setGrant(null);
        } else {
          setFlowStatus("AUTHENTICATION_ERROR");
          setError(res.error.message);
        }
      } else if (res.data) {
        setUser(res.data.user);
        setSession(res.data.session);
        setFlowStatus(res.data.flowStatus);
        setGrant(res.data.grant ?? null);
        setGateDecision(res.data.gateDecision ?? null);
        setChallenge(res.data.challenge ?? null);
      }
      return res;
    } finally {
      setIsLoading(false);
    }
  };

  const verifyChallenge = async (code: string): Promise<boolean> => {
    if (!challenge) {
      setError("No active step-up challenge found.");
      return false;
    }

    setError(null);
    setIsLoading(true);
    try {
      const res = await authService.verifyChallenge(challenge.challengeId, code);
      if (res.error) {
        setError(res.error.message);
        return false;
      }
      if (res.data?.grant) {
        setGrant(res.data.grant);
        setChallenge(null);
        setFlowStatus("AUTHENTICATED");
        return true;
      }
      return false;
    } finally {
      setIsLoading(false);
    }
  };

  const acknowledgeBlocked = async () => {
    await signOut();
    setFlowStatus("INITIAL");
    setGateDecision(null);
  };

  const signUp = async (credentials: SignUpCredentials) => {
    setError(null);
    setIsLoading(true);
    try {
      const res = await authService.signUp(credentials);
      if (res.error) {
        setError(res.error.message);
      } else if (res.data) {
        if (res.data.user) setUser(res.data.user);
        if (res.data.session) setSession(res.data.session);
      }
      return res;
    } finally {
      setIsLoading(false);
    }
  };

  const signOut = async () => {
    setError(null);
    try {
      await authService.signOut();
      setUser(null);
      setSession(null);
      setGrant(null);
      setChallenge(null);
      setGateDecision(null);
      setFlowStatus("INITIAL");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign out error");
    }
  };

  const resetPassword = async (request: PasswordResetRequest) => {
    setError(null);
    return authService.resetPassword(request);
  };

  const updatePassword = async (request: UpdatePasswordRequest) => {
    setError(null);
    return authService.updatePassword(request);
  };

  const clearError = () => setError(null);

  const value: AuthContextValue = {
    user,
    session,
    flowStatus,
    challenge,
    gateDecision,
    grant,
    isLoading,
    isConfigured: configured,
    error,
    signIn,
    signUp,
    signOut,
    verifyChallenge,
    acknowledgeBlocked,
    resetPassword,
    updatePassword,
    clearError,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = (): AuthContextValue => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
};
