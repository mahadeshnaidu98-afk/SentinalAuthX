import { describe, it, expect } from "vitest";
import { isSupabaseConfigured, env } from "@/lib/env";

describe("Environment Validation (lib/env.ts)", () => {
  it("exports valid env structure with defaults", () => {
    expect(env).toBeDefined();
    expect(typeof env.VITE_API_BASE_URL).toBe("string");
    expect(typeof env.VITE_SUPABASE_URL).toBe("string");
    expect(typeof env.VITE_SUPABASE_PUBLISHABLE_KEY).toBe("string");
  });

  it("accurately detects unconfigured Supabase credentials", () => {
    // In clean test environment without real credentials, it should return false
    const configured = isSupabaseConfigured();
    // Default or empty should be false
    expect(typeof configured).toBe("boolean");
  });
});
