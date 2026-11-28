import { describe, it, expect, vi } from "vitest";
import { authService } from "@/services/auth/auth.service";
import * as envModule from "@/lib/env";

describe("Auth Service Boundary (services/auth/auth.service.ts)", () => {
  it("returns actionable error when Supabase credentials are missing on signIn", async () => {
    vi.spyOn(envModule, "isSupabaseConfigured").mockReturnValue(false);

    const result = await authService.signIn({
      email: "test@sentinelauth.io",
      password: "Password123!",
    });

    expect(result.data).toBeNull();
    expect(result.error).toBeDefined();
    expect(result.error?.message).toContain("Supabase credentials are missing");
    expect(result.error?.status).toBe(503);
  });

  it("returns actionable error when Supabase credentials are missing on getSession", async () => {
    vi.spyOn(envModule, "isSupabaseConfigured").mockReturnValue(false);

    const result = await authService.getSession();

    expect(result.data).toBeNull();
    expect(result.error).toBeDefined();
    expect(result.error?.message).toContain("Supabase credentials are not configured");
  });

  it("returns actionable error when Supabase credentials are missing on signUp", async () => {
    vi.spyOn(envModule, "isSupabaseConfigured").mockReturnValue(false);

    const result = await authService.signUp({
      email: "newuser@sentinelauth.io",
      password: "Password123!",
      fullName: "Test User",
    });

    expect(result.data).toBeNull();
    expect(result.error).toBeDefined();
    expect(result.error?.message).toContain("Supabase credentials are missing");
  });
});
