import { createClient, SupabaseClient } from "@supabase/supabase-js";
import { env, isSupabaseConfigured } from "./env";

/**
 * Initialized Supabase client instance.
 * If credentials are missing or unconfigured, an inert client is returned to
 * prevent the application from crashing on bundle evaluation, while allowing
 * UI components and Auth providers to detect the unconfigured state gracefully.
 */
let clientInstance: SupabaseClient | null = null;

export function getSupabase(): SupabaseClient {
  if (clientInstance) {
    return clientInstance;
  }

  if (isSupabaseConfigured()) {
    clientInstance = createClient(
      env.VITE_SUPABASE_URL,
      env.VITE_SUPABASE_PUBLISHABLE_KEY,
      {
        auth: {
          persistSession: true,
          autoRefreshToken: true,
          detectSessionInUrl: true,
          storage: typeof window !== "undefined" ? window.localStorage : undefined,
        },
      }
    );
  } else {
    // Inert fallback client to prevent catastrophic app boot failure
    clientInstance = createClient(
      "https://placeholder-project.supabase.co",
      "placeholder-anon-key",
      {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
          detectSessionInUrl: false,
        },
      }
    );
  }

  return clientInstance;
}

export const supabase = getSupabase();
export { isSupabaseConfigured };
