import React from "react";
import { Shield } from "lucide-react";
import { cn } from "@/lib/utils";

interface LogoProps {
  className?: string;
  iconOnly?: boolean;
  size?: "sm" | "md" | "lg";
  variant?: "cyber" | "console";
}

export const Logo: React.FC<LogoProps> = ({
  className,
  iconOnly = false,
  size = "md",
  variant = "console",
}) => {
  const iconSizes = {
    sm: "h-4 w-4",
    md: "h-5 w-5",
    lg: "h-7 w-7",
  };

  const textSizes = {
    sm: "text-sm",
    md: "text-base",
    lg: "text-xl",
  };

  const isCyber = variant === "cyber";

  return (
    <div className={cn("flex items-center gap-2.5 font-bold tracking-tight select-none", className)}>
      <div
        className={cn(
          "relative flex items-center justify-center rounded-lg p-1.5 shadow-sm ring-1",
          isCyber
            ? "bg-[#0C1410] text-[#39FF88] ring-[#16C96A]/30 shadow-[#39FF88]/10"
            : "bg-[#16A765]/10 text-[#16A765] ring-[#16A765]/20"
        )}
      >
        <Shield className={cn(iconSizes[size])} />
        <span
          className={cn(
            "absolute -top-0.5 -right-0.5 h-1.5 w-1.5 rounded-full ring-1",
            isCyber
              ? "bg-[#39FF88] ring-[#050807] animate-pulse"
              : "bg-[#16A765] ring-white"
          )}
        />
      </div>
      {!iconOnly && (
        <span
          className={cn(
            "font-semibold flex items-center tracking-tight",
            isCyber ? "text-[#F4F7F5]" : "text-[#171717]",
            textSizes[size]
          )}
        >
          Sentinel
          <span className={isCyber ? "text-[#39FF88] font-bold" : "text-[#16A765] font-bold"}>
            Auth
          </span>
          <span
            className={cn(
              "ml-1 text-[10px] font-mono font-bold px-1.5 py-0.2 rounded border",
              isCyber
                ? "bg-[#16C96A]/10 text-[#39FF88] border-[#39FF88]/30"
                : "bg-[#F1F1F1] text-[#171717] border-[#E8E8E8]"
            )}
          >
            X
          </span>
        </span>
      )}
    </div>
  );
};
