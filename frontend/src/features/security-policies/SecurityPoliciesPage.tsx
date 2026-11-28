import React, { useState, useEffect } from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Plus, Sliders, Check, X, ShieldCheck } from "lucide-react";
import { MOCK_POLICIES } from "@/mocks/securityFixtures";
import type { SecurityPolicy, RiskAction } from "@/types/security";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";

export const SecurityPoliciesPage: React.FC = () => {
  const [policies, setPolicies] = useState<SecurityPolicy[]>(MOCK_POLICIES);
  const [isLiveBackend, setIsLiveBackend] = useState(false);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // New policy form state
  const [policyName, setPolicyName] = useState("");
  const [policyDesc, setPolicyDesc] = useState("");
  const [enforcementMode, setEnforcementMode] = useState<"ENFORCE" | "MONITOR">("ENFORCE");
  const [policyAction, setPolicyAction] = useState<RiskAction>("BLOCK");
  const [thresholdScore, setThresholdScore] = useState(80);

  useEffect(() => {
    let isMounted = true;
    apiClient
      .get<SecurityPolicy[]>(API_ENDPOINTS.POLICIES)
      .then((data) => {
        if (isMounted && Array.isArray(data) && data.length > 0) {
          setPolicies(data);
          setIsLiveBackend(true);
        }
      })
      .catch(() => {
        // Keeps mock fixtures fallback on connection failure
      });

    return () => {
      isMounted = false;
    };
  }, []);

  const handleTogglePolicy = async (policy: SecurityPolicy) => {
    const updatedState = !policy.isEnabled;
    try {
      if (isLiveBackend) {
        await apiClient.patch(API_ENDPOINTS.TOGGLE_POLICY(policy.id), {
          isEnabled: updatedState,
        });
      }
      setPolicies((prev) =>
        prev.map((p) => (p.id === policy.id ? { ...p, isEnabled: updatedState } : p))
      );
    } catch (err) {
      console.error("Failed to toggle policy:", err);
    }
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyName.trim()) return;

    setIsSubmitting(true);
    try {
      const payload = {
        name: policyName.trim(),
        description: policyDesc.trim() || undefined,
        enforcementMode: enforcementMode,
        configuration: {
          challenge_threshold: thresholdScore,
          auto_block_threshold: thresholdScore,
        },
        isEnabled: true,
      };

      if (isLiveBackend) {
        const created = await apiClient.post<SecurityPolicy>(API_ENDPOINTS.POLICIES, payload);
        setPolicies((prev) => [created, ...prev]);
      } else {
        const newPolicy: SecurityPolicy = {
          id: `POL-${Date.now().toString().slice(-4)}`,
          name: policyName.trim(),
          description: policyDesc.trim(),
          isEnabled: true,
          thresholdScore: thresholdScore,
          action: policyAction,
          enforcementMode: enforcementMode,
          updatedAt: new Date().toISOString(),
        };
        setPolicies((prev) => [newPolicy, ...prev]);
      }

      setShowCreateModal(false);
      setPolicyName("");
      setPolicyDesc("");
    } catch (err) {
      console.error("Failed to create policy:", err);
    } finally {
      setIsSubmitting(false);
    }
  };

  const activeCount = policies.filter((p) => p.isEnabled).length;

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Security & Access Policies"
        description="Configure dynamic risk thresholds, step-up MFA gates, and automated enforcement behavior."
        badge={
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="border-emerald-200 bg-emerald-50 text-emerald-700 font-mono text-[11px]">
              {activeCount} Policies Enforcing
            </Badge>
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                isLiveBackend
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800"
                  : "border-amber-300 bg-amber-50 text-amber-800"
              }`}
            >
              {isLiveBackend ? "POSTGRESQL PERSISTED" : "DEFAULT TEMPLATES"}
            </span>
          </div>
        }
        actions={
          <button
            type="button"
            onClick={() => setShowCreateModal(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#16A765] px-3 py-1.5 text-xs font-semibold text-white shadow-xs hover:bg-[#16A765]/90 transition-colors"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Risk Policy</span>
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4">
        {policies.map((policy) => (
          <Card key={policy.id} className="border-[#E8E8E8] bg-white shadow-xs">
            <CardHeader className="flex flex-row items-start justify-between pb-3 border-b border-[#E8E8E8]">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-sm font-semibold text-[#171717]">{policy.name}</CardTitle>
                  <Badge
                    variant={policy.enforcementMode === "ENFORCE" ? "danger" : "warning"}
                    className="font-mono text-[10px]"
                  >
                    {policy.enforcementMode}
                  </Badge>
                </div>
                <CardDescription className="text-xs text-[#737373]">
                  {policy.description}
                </CardDescription>
              </div>
              <button
                type="button"
                onClick={() => handleTogglePolicy(policy)}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-0.5 font-mono text-[10px] font-semibold transition-colors ${
                  policy.isEnabled
                    ? "bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-100"
                    : "bg-neutral-100 text-neutral-500 border border-neutral-200 hover:bg-neutral-200"
                }`}
              >
                {policy.isEnabled ? "ENABLED" : "DISABLED"}
              </button>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center justify-between gap-4 pt-3 text-xs">
              <div className="flex items-center gap-6 font-mono text-[#737373]">
                <span>
                  Threshold Score:{" "}
                  <strong className="text-[#171717] text-sm font-semibold">&gt;= {policy.thresholdScore}</strong>
                </span>
                <span>
                  Action:{" "}
                  <strong className="text-[#171717] uppercase">{policy.action}</strong>
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleTogglePolicy(policy)}
                  className="inline-flex items-center gap-1.5 rounded border border-[#E8E8E8] bg-[#FAFAFA] px-2.5 py-1 text-xs font-medium text-[#171717] hover:border-[#16A765] hover:text-[#16A765] transition-colors"
                >
                  <Sliders className="h-3.5 w-3.5" />
                  <span>{policy.isEnabled ? "Pause Policy" : "Activate Policy"}</span>
                </button>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Create New Policy Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-xs p-4">
          <div className="w-full max-w-lg rounded-xl border border-[#E8E8E8] bg-white p-6 shadow-xl">
            <div className="flex items-center justify-between border-b border-[#E8E8E8] pb-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-[#16A765]" />
                <h3 className="text-base font-semibold text-[#171717]">Create Security Policy</h3>
              </div>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="rounded p-1 text-neutral-400 hover:text-neutral-600"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleCreatePolicy} className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-semibold text-neutral-700">Policy Name</label>
                <input
                  type="text"
                  required
                  placeholder="e.g., Geolocation Hard Lockdown"
                  value={policyName}
                  onChange={(e) => setPolicyName(e.target.value)}
                  className="mt-1 w-full rounded-md border border-neutral-300 px-3 py-2 text-xs focus:border-[#16A765] focus:outline-hidden"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-neutral-700">Description</label>
                <textarea
                  placeholder="Briefly describe the security objective of this policy..."
                  value={policyDesc}
                  onChange={(e) => setPolicyDesc(e.target.value)}
                  rows={2}
                  className="mt-1 w-full rounded-md border border-neutral-300 px-3 py-2 text-xs focus:border-[#16A765] focus:outline-hidden"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-neutral-700">Enforcement Mode</label>
                  <select
                    value={enforcementMode}
                    onChange={(e) => setEnforcementMode(e.target.value as "ENFORCE" | "MONITOR")}
                    className="mt-1 w-full rounded-md border border-neutral-300 bg-white px-3 py-2 text-xs focus:border-[#16A765] focus:outline-hidden"
                  >
                    <option value="ENFORCE">ENFORCE (Strict Gate)</option>
                    <option value="MONITOR">MONITOR (Telemetry Only)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-neutral-700">Triggered Action</label>
                  <select
                    value={policyAction}
                    onChange={(e) => setPolicyAction(e.target.value as RiskAction)}
                    className="mt-1 w-full rounded-md border border-neutral-300 bg-white px-3 py-2 text-xs focus:border-[#16A765] focus:outline-hidden"
                  >
                    <option value="BLOCK">BLOCK</option>
                    <option value="STEP_UP_CHALLENGE">STEP_UP_CHALLENGE</option>
                    <option value="FLAG_FOR_REVIEW">FLAG_FOR_REVIEW</option>
                  </select>
                </div>
              </div>

              <div>
                <div className="flex justify-between">
                  <label className="block text-xs font-semibold text-neutral-700">Risk Score Threshold</label>
                  <span className="font-mono text-xs font-bold text-[#16A765]">&gt;= {thresholdScore}</span>
                </div>
                <input
                  type="range"
                  min="10"
                  max="95"
                  step="5"
                  value={thresholdScore}
                  onChange={(e) => setThresholdScore(Number(e.target.value))}
                  className="mt-2 w-full accent-[#16A765]"
                />
              </div>

              <div className="mt-6 flex justify-end gap-2 border-t border-[#E8E8E8] pt-4">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="rounded-md border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-700 hover:bg-neutral-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#16A765] px-4 py-1.5 text-xs font-semibold text-white shadow-xs hover:bg-[#16A765]/90 disabled:opacity-50"
                >
                  <Check className="h-3.5 w-3.5" />
                  <span>{isSubmitting ? "Creating..." : "Save Policy"}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
