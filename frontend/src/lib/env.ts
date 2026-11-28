import { z } from "zod";

/**
 * Frontend environment variables schema.
 * All client-side accessible variables must be prefixed with VITE_.
 */
const envSchema = z.object({
  VITE_SUPABASE_URL: z
    .string()
    .optional()
    .default("")
    .refine(
      (val) => !val || val.startsWith("http://") || val.startsWith("https://"),
      { message: "VITE_SUPABASE_URL must be a valid HTTP/HTTPS URL" }
    ),
  VITE_SUPABASE_PUBLISHABLE_KEY: z.string().optional().default(""),
  VITE_API_BASE_URL: z
    .string()
    .optional()
    .default("")
    .refine(
      (val) => !val || val.startsWith("http://") || val.startsWith("https://") || val.startsWith("/"),
      { message: "VITE_API_BASE_URL must be a valid HTTP/HTTPS URL or path prefix" }
    ),
});

export type FrontendEnv = z.infer<typeof envSchema>;

// Parse raw import.meta.env
const rawEnv = {
  VITE_SUPABASE_URL: import.meta.env.VITE_SUPABASE_URL ?? "",
  VITE_SUPABASE_PUBLISHABLE_KEY: import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ?? "",
  VITE_API_BASE_URL: import.meta.env.VITE_API_BASE_URL ?? "",
};

const parsed = envSchema.safeParse(rawEnv);

export const env: FrontendEnv = parsed.success
  ? parsed.data
  : {
      VITE_SUPABASE_URL: "",
      VITE_SUPABASE_PUBLISHABLE_KEY: "",
      VITE_API_BASE_URL: "",
    };

export const envErrors: string[] = parsed.success
  ? []
  : parsed.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`);

/**
 * Checks whether Supabase is configured with real credentials rather than placeholders or empty strings.
 */
export function isSupabaseConfigured(): boolean {
  const url = env.VITE_SUPABASE_URL?.trim();
  const key = env.VITE_SUPABASE_PUBLISHABLE_KEY?.trim();

  if (!url || !key) return false;
  if (url.includes("your-project.supabase.co") || key.includes("your-anon-publishable-key")) {
    return false;
  }
  return true;
}
