import React from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Server, Database, Webhook, Shield } from "lucide-react";
import { env, isSupabaseConfigured } from "@/lib/env";

export const IntegrationsPage: React.FC = () => {
  const supabaseReady = isSupabaseConfigured();

  const integrations = [
    {
      id: "fastapi-backend",
      name: "FastAPI Risk Evaluation Engine",
      description: "High-performance Python microservice calculating dynamic risk scores and evaluating policies.",
      status: "CONFIGURED_ENDPOINT",
      endpoint: env.VITE_API_BASE_URL || "/api (Vite Proxy)",
      icon: Server,
      badgeVariant: "success" as const,
    },
    {
      id: "supabase-auth",
      name: "Supabase Identity Provider",
      description: "Manages cryptographic user identity, JWT rotation, and Row Level Security policies.",
      status: supabaseReady ? "CONFIGURED" : "PENDING_SETUP",
      endpoint: supabaseReady ? env.VITE_SUPABASE_URL : "Missing credentials in .env",
      icon: Database,
      badgeVariant: supabaseReady ? ("success" as const) : ("warning" as const),
    },
    {
      id: "siem-export",
      name: "SIEM & SOC Webhook Pipeline",
      description: "Real-time CEF / JSON telemetry export to Splunk, Datadog, or Elasticsearch.",
      status: "STANDBY",
      endpoint: "Webhook endpoint not configured",
      icon: Webhook,
      badgeVariant: "secondary" as const,
    },
    {
      id: "webauthn-fido2",
      name: "WebAuthn / FIDO2 Biometrics",
      description: "Hardware-bound Passkey and FIDO2 MFA authenticator gate for step-up challenges.",
      status: "AVAILABLE",
      endpoint: "Native Web Authentication API",
      icon: Shield,
      badgeVariant: "success" as const,
    },
  ];

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Application & Service Integrations"
        description="External endpoints, identity providers, and telemetry connectors."
        badge={
          <Badge variant="outline" className="border-sky-200 bg-sky-50 text-sky-700 font-mono text-[11px]">
            Decoupled Architecture
          </Badge>
        }
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {integrations.map((item) => {
          const Icon = item.icon;
          return (
            <Card key={item.id} className="border-[#E8E8E8] bg-white shadow-xs">
              <CardHeader className="flex flex-row items-start justify-between pb-3 border-b border-[#E8E8E8]">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[#FAFAFA] border border-[#E8E8E8] text-[#16A765]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <div>
                    <CardTitle className="text-sm font-semibold text-[#171717]">{item.name}</CardTitle>
                    <CardDescription className="text-xs text-[#737373]">
                      {item.description}
                    </CardDescription>
                  </div>
                </div>
                <Badge variant={item.badgeVariant} className="font-mono text-[10px]">
                  {item.status}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-3 pt-3 text-xs">
                <div className="font-mono text-[#737373] flex items-center justify-between">
                  <span>Target Endpoint:</span>
                  <span className="truncate max-w-[220px] text-[#171717] font-semibold">
                    {item.endpoint}
                  </span>
                </div>
                <div className="flex justify-end pt-1 border-t border-[#E8E8E8]">
                  <button
                    type="button"
                    className="rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2.5 py-1 text-xs font-medium text-[#171717] hover:border-[#16A765] hover:text-[#16A765] transition-colors"
                  >
                    Inspect Connector
                  </button>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
};
