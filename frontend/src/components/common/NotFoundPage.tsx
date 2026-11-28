import React from "react";
import { Link } from "react-router-dom";
import { ShieldX, ArrowLeft } from "lucide-react";
import { Button } from "@/components/ui/button";

export const NotFoundPage: React.FC = () => {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center p-6 text-center">
      <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl bg-destructive/10 text-destructive ring-1 ring-destructive/20">
        <ShieldX className="h-8 w-8" />
      </div>
      <h1 className="text-2xl font-bold tracking-tight text-foreground sm:text-3xl">
        404 — Access Route Not Found
      </h1>
      <p className="mt-2 max-w-md text-sm text-muted-foreground">
        The requested endpoint or security interface does not exist or has been relocated by access policy.
      </p>
      <div className="mt-6 flex gap-3">
        <Link to="/">
          <Button variant="outline" size="sm" className="gap-2">
            <ArrowLeft className="h-4 w-4" />
            Return Home
          </Button>
        </Link>
        <Link to="/dashboard">
          <Button variant="security" size="sm">
            Security Overview
          </Button>
        </Link>
      </div>
    </div>
  );
};
