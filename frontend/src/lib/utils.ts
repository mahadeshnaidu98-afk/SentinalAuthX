import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

/**
 * Merges CSS classes with Tailwind conflict resolution.
 */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

/**
 * Returns severity classification based on numeric risk score (0-100).
 */
export function getRiskSeverity(score: number): "low" | "medium" | "high" | "critical" {
  if (score >= 85) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

/**
 * Returns color classes for risk badges and indicators.
 */
export function getRiskBadgeClasses(severity: "low" | "medium" | "high" | "critical"): string {
  switch (severity) {
    case "critical":
      return "bg-rose-500/15 text-rose-400 border-rose-500/30";
    case "high":
      return "bg-rose-500/10 text-rose-300 border-rose-500/20";
    case "medium":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "low":
    default:
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  }
}

/**
 * Formats a Date or ISO timestamp into readable UTC string.
 */
export function formatTimestamp(isoString: string): string {
  try {
    const date = new Date(isoString);
    return new Intl.DateTimeFormat("en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(date);
  } catch {
    return isoString;
  }
}
