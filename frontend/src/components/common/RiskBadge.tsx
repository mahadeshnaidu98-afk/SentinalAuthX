import React from "react";
import { Badge } from "@/components/ui/badge";
import { getRiskSeverity, cn } from "@/lib/utils";
import type { RiskSeverity } from "@/types/security";

interface RiskBadgeProps {
  score?: number;
  severity?: RiskSeverity;
  showScore?: boolean;
  className?: string;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({
  score,
  severity,
  showScore = true,
  className,
}) => {
  const activeSeverity: RiskSeverity =
    severity || (score !== undefined ? getRiskSeverity(score) : "low");

  const badgeConfig: Record<
    RiskSeverity,
    { label: string; variant: "success" | "warning" | "danger" }
  > = {
    low: { label: "LOW RISK", variant: "success" },
    medium: { label: "ELEVATED", variant: "warning" },
    high: { label: "HIGH RISK", variant: "danger" },
    critical: { label: "CRITICAL", variant: "danger" },
  };

  const config = badgeConfig[activeSeverity];

  return (
    <Badge
      variant={config.variant}
      className={cn("gap-1.5 font-mono uppercase tracking-wider text-[11px] font-semibold py-0.5", className)}
    >
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full shrink-0",
          activeSeverity === "low" && "bg-[#16A765]",
          activeSeverity === "medium" && "bg-[#F59E0B]",
          activeSeverity === "high" && "bg-[#F97316]",
          activeSeverity === "critical" && "bg-[#EF4444] animate-pulse"
        )}
      />
      <span>{config.label}</span>
      {showScore && score !== undefined && (
        <span className="opacity-75 font-mono font-bold">({score})</span>
      )}
    </Badge>
  );
};
