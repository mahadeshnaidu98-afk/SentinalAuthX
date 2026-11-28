import { describe, it, expect, vi, beforeEach } from "vitest";
import { authService } from "@/services/auth/auth.service";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";
import { supabase } from "@/lib/supabase";
import * as envModule from "@/lib/env";

describe("Aegis-Inspired Telemetry Integration (services/auth/auth.service.ts)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(envModule, "isSupabaseConfigured").mockReturnValue(true);
  });

  it("submits telemetry on successful signIn without exposing password", async () => {
    const mockUser = { id: "usr_alice", email: "alice@sentinelauth.io" };
    const mockSession = { access_token: "mock-jwt-token", user: mockUser };

    vi.spyOn(supabase.auth, "signInWithPassword").mockResolvedValueOnce({
      data: { user: mockUser as any, session: mockSession as any },
      error: null,
    });

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce({
      eventId: "EVT-TEST-001",
      status: "SUCCESS",
      riskScore: 10,
    });

    const result = await authService.signIn({
      email: "alice@sentinelauth.io",
      password: "SuperSecretPassword123!",
    });

    expect(result.data).toBeDefined();
    expect(result.error).toBeNull();

    // Verify telemetry was posted to TELEMETRY_LOGIN
    expect(postSpy).toHaveBeenCalledWith(
      API_ENDPOINTS.TELEMETRY_LOGIN,
      expect.objectContaining({
        email: "alice@sentinelauth.io",
        device: expect.any(Object),
      })
    );

    // CRITICAL SECURITY ASSERTION: Password must NEVER be sent in telemetry payload
    const callArgs = postSpy.mock.calls[0]![1] as any;
    expect(callArgs.password).toBeUndefined();
    expect(JSON.stringify(callArgs)).not.toContain("SuperSecretPassword123!");
  });

  it("submits telemetry on failed signIn without exposing password", async () => {
    vi.spyOn(supabase.auth, "signInWithPassword").mockResolvedValueOnce({
      data: { user: null, session: null },
      error: { message: "Invalid login credentials", status: 400 } as any,
    });

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce({
      eventId: "EVT-FAILED-001",
      status: "FAILED",
      riskScore: 70,
    });

    const result = await authService.signIn({
      email: "attacker@sentinelauth.io",
      password: "WrongPasswordAttempt!",
    });

    expect(result.data).toBeNull();
    expect(result.error).toBeDefined();
    expect(result.error?.message).toBe("Invalid login credentials");

    // Verify telemetry was posted to TELEMETRY_FAILED_LOGIN
    expect(postSpy).toHaveBeenCalledWith(
      API_ENDPOINTS.TELEMETRY_FAILED_LOGIN,
      expect.objectContaining({
        email: "attacker@sentinelauth.io",
        errorReason: "Invalid login credentials",
        device: expect.any(Object),
      }),
      { skipAuth: true }
    );

    // CRITICAL SECURITY ASSERTION: Password must NEVER be sent in failed telemetry
    const callArgs = postSpy.mock.calls[0]![1] as any;
    expect(callArgs.password).toBeUndefined();
    expect(JSON.stringify(callArgs)).not.toContain("WrongPasswordAttempt!");
  });
});

