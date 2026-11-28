import React from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface ErrorStateProps {
  title?: string;
  message: string;
  onRetry?: () => void;
  className?: string;
  actionText?: string;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  title = "Telemetry & Policy Sync Error",
  message,
  onRetry,
  className,
  actionText = "Retry Request",
}) => {
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-col items-center justify-center rounded-xl border border-destructive/30 bg-destructive/5 p-8 text-center text-card-foreground shadow-sm",
        className
      )}
    >
      <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-full bg-destructive/10 text-destructive">
        <AlertTriangle className="h-6 w-6" />
      </div>
      <h3 className="text-base font-semibold text-foreground">{title}</h3>
      <p className="mt-1.5 max-w-md text-sm text-muted-foreground">{message}</p>
      {onRetry && (
        <Button
          variant="outline"
          size="sm"
          onClick={onRetry}
          className="mt-5 gap-2 border-border/80 hover:bg-muted"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          {actionText}
        </Button>
      )}
    </div>
  );
};
