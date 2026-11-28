import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { ApiClient } from "@/services/api/client";
import { ApiError } from "@/types/api";

describe("API Client (services/api/client.ts)", () => {
  let client: ApiClient;
  const mockBaseUrl = "http://localhost:8000";

  beforeEach(() => {
    client = new ApiClient(mockBaseUrl);
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("successfully performs GET request and returns typed JSON", async () => {
    const mockData = { status: "healthy", version: "1.0.0" };
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => mockData,
    });

    const result = await client.get<{ status: string; version: string }>("/api/v1/health", { skipAuth: true });
    expect(result).toEqual(mockData);
    expect(global.fetch).toHaveBeenCalledWith(
      "http://localhost:8000/api/v1/health",
      expect.objectContaining({ method: "GET" })
    );
  });

  it("throws typed ApiError on HTTP 404 response with backend details", async () => {
    const errorPayload = { detail: "Security policy rule not found" };
    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 404,
      statusText: "Not Found",
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => errorPayload,
    });

    await expect(client.get("/api/v1/policies/999", { skipAuth: true })).rejects.toThrow(ApiError);

    try {
      await client.get("/api/v1/policies/999", { skipAuth: true });
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(404);
      expect(apiErr.message).toBe("Security policy rule not found");
      expect(apiErr.details).toEqual(errorPayload);
    }
  });

  it("handles network connection failure gracefully", async () => {
    global.fetch = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));

    await expect(client.get("/api/v1/risk/evaluate", { skipAuth: true })).rejects.toThrow(ApiError);

    try {
      await client.get("/api/v1/risk/evaluate", { skipAuth: true });
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.isNetworkError).toBe(true);
      expect(apiErr.message).toContain("Network connection failure");
    }
  });
});
