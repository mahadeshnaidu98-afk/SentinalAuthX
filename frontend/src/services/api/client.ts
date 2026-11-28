import { env } from "@/lib/env";
import { supabase, isSupabaseConfigured } from "@/lib/supabase";
import { ApiError, type RequestOptions, type HttpMethod } from "@/types/api";

const DEFAULT_TIMEOUT_MS = 15000;

/**
 * Retrieves the current user's Supabase JWT access token directly from the Supabase session.
 * Never stores or duplicates tokens into custom local storage.
 */
async function getAccessToken(): Promise<string | null> {
  if (!isSupabaseConfigured()) {
    return null;
  }
  try {
    const { data } = await supabase.auth.getSession();
    return data.session?.access_token ?? null;
  } catch {
    return null;
  }
}

/**
 * Centralized HTTP client configured for the SentinelAuth X FastAPI backend.
 */
class ApiClient {
  private baseUrl: string;

  constructor(baseUrl?: string) {
    this.baseUrl = (baseUrl !== undefined ? baseUrl : (env.VITE_API_BASE_URL || "")).replace(/\/+$/, "");
  }

  public setBaseUrl(url: string) {
    this.baseUrl = url.replace(/\/+$/, "");
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  private async request<T>(
    endpoint: string,
    method: HttpMethod,
    options: RequestOptions = {}
  ): Promise<T> {
    const { params, data, timeoutMs = DEFAULT_TIMEOUT_MS, skipAuth = false, headers = {}, ...customConfig } = options;

    // Construct URL with query parameters (supports both absolute URLs and relative Vite proxy paths)
    const normalizedEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
    let url: URL;
    if (this.baseUrl && (this.baseUrl.startsWith("http://") || this.baseUrl.startsWith("https://"))) {
      url = new URL(`${this.baseUrl}${normalizedEndpoint}`);
    } else if (typeof window !== "undefined" && window.location?.origin) {
      const fullPath = this.baseUrl ? `${this.baseUrl}${normalizedEndpoint}` : normalizedEndpoint;
      url = new URL(fullPath, window.location.origin);
    } else {
      const defaultHost = "http://localhost:8000";
      const fullPath = this.baseUrl ? `${this.baseUrl}${normalizedEndpoint}` : normalizedEndpoint;
      url = new URL(fullPath, defaultHost);
    }

    if (params) {
      Object.entries(params).forEach(([key, val]) => {
        if (val !== undefined && val !== null) {
          url.searchParams.append(key, String(val));
        }
      });
    }

    // Prepare headers
    const requestHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...(headers as Record<string, string>),
    };

    // Attach Bearer token from Supabase session if authenticated
    if (!skipAuth) {
      const token = await getAccessToken();
      if (token) {
        requestHeaders["Authorization"] = `Bearer ${token}`;
      }
      const grant = this.getAuthGrant();
      if (grant && !requestHeaders["X-Sentinel-Grant"]) {
        requestHeaders["X-Sentinel-Grant"] = grant;
      }
    }

    // Timeout handling with AbortController
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url.toString(), {
        method,
        headers: requestHeaders,
        body: data !== undefined ? JSON.stringify(data) : undefined,
        signal: controller.signal,
        ...customConfig,
      });

      clearTimeout(timeoutId);

      // Handle 204 No Content
      if (response.status === 204) {
        return undefined as unknown as T;
      }

      const contentType = response.headers.get("content-type");
      const isJson = contentType && contentType.includes("application/json");
      const responseBody = isJson ? await response.json() : await response.text();

      if (!response.ok) {
        const errorMessage =
          (isJson && responseBody?.detail) ||
          (isJson && responseBody?.message) ||
          response.statusText ||
          `HTTP Error ${response.status}`;

        throw new ApiError(typeof errorMessage === "string" ? errorMessage : JSON.stringify(errorMessage), {
          status: response.status,
          details: isJson ? responseBody : undefined,
        });
      }

      return responseBody as T;
    } catch (error: unknown) {
      clearTimeout(timeoutId);

      if (error instanceof ApiError) {
        throw error;
      }

      if (error instanceof DOMException && error.name === "AbortError") {
        throw new ApiError(`Request timeout after ${timeoutMs}ms`, {
          status: 408,
          isTimeout: true,
        });
      }

      const isNetwork = error instanceof TypeError;
      const message = error instanceof Error ? error.message : "Network request failed";

      throw new ApiError(isNetwork ? `Network connection failure: unable to reach API at ${this.baseUrl}` : message, {
        isNetworkError: isNetwork,
      });
    }
  }

  public get<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, "GET", options);
  }

  public post<T>(endpoint: string, data?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, "POST", { ...options, data });
  }

  public put<T>(endpoint: string, data?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, "PUT", { ...options, data });
  }

  public patch<T>(endpoint: string, data?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, "PATCH", { ...options, data });
  }

  public delete<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, "DELETE", options);
  }

  private inMemoryGrant: string | null = null;

  public setAuthGrant(grant: string | null): void {
    this.inMemoryGrant = grant;
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        if (grant) {
          window.sessionStorage.setItem("sentinel_auth_grant", grant);
        } else {
          window.sessionStorage.removeItem("sentinel_auth_grant");
        }
      }
    } catch {
      // Ignore sessionStorage access errors in tests or restricted contexts
    }
  }

  public getAuthGrant(): string | null {
    if (this.inMemoryGrant) {
      return this.inMemoryGrant;
    }
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        return window.sessionStorage.getItem("sentinel_auth_grant");
      }
    } catch {
      // Ignore
    }
    return null;
  }

  public clearAuthGrant(): void {
    this.inMemoryGrant = null;
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        window.sessionStorage.removeItem("sentinel_auth_grant");
      }
    } catch {
      // Ignore
    }
  }
}

export const apiClient = new ApiClient();
export { ApiClient };
