import React, { useState } from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/features/auth/hooks/useAuth";
import { KeyRound, CheckCircle2, AlertCircle, Loader2 } from "lucide-react";

export const SettingsPage: React.FC = () => {
  const { user, updatePassword } = useAuth();
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);

  const handlePasswordUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);

    if (newPassword.length < 8) {
      setFeedback({ type: "error", message: "Password must be at least 8 characters long." });
      return;
    }
    if (newPassword !== confirmPassword) {
      setFeedback({ type: "error", message: "Passwords do not match." });
      return;
    }

    setIsSubmitting(true);
    const res = await updatePassword({ password: newPassword });
    setIsSubmitting(false);

    if (res.error) {
      setFeedback({ type: "error", message: res.error.message });
    } else {
      setFeedback({ type: "success", message: "Password updated successfully." });
      setNewPassword("");
      setConfirmPassword("");
    }
  };

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Settings & Credentials"
        description="Operator profile details, credential rotation, and cluster configurations."
      />

      <div className="grid grid-cols-1 gap-6 max-w-2xl">
        {/* Identity Profile Card */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="border-b border-[#E8E8E8] pb-3">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-sm font-semibold text-[#171717]">Identity Profile</CardTitle>
                <CardDescription className="text-xs text-[#737373]">
                  Active cryptographic identity context managed via Supabase.
                </CardDescription>
              </div>
              <Badge variant="outline" className="font-mono text-[11px]">
                {user ? "AUTHENTICATED" : "DEMO CONTEXT"}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-4 pt-4 text-xs font-mono">
            <div>
              <span className="text-[#737373] block text-[11px] mb-1">Operator Account:</span>
              <div className="p-2.5 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] text-[#171717] font-semibold">
                {user?.email || "operator@sentinelauth.io"}
              </div>
            </div>
            <div>
              <span className="text-[#737373] block text-[11px] mb-1">Subject UID:</span>
              <div className="p-2.5 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] text-[#737373]">
                {user?.id || "usr_unauthenticated_mock"}
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Password Credential Rotation */}
        <Card className="border-[#E8E8E8] bg-white shadow-xs">
          <CardHeader className="border-b border-[#E8E8E8] pb-3">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#16A765]" />
              <CardTitle className="text-sm font-semibold text-[#171717]">Rotate Password Credential</CardTitle>
            </div>
            <CardDescription className="text-xs text-[#737373]">
              Update your cryptographic login password via Supabase Auth.
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-4">
            {feedback && (
              <div
                className={`mb-4 flex items-center gap-2 rounded-md p-3 text-xs border ${
                  feedback.type === "success"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                    : "border-rose-200 bg-rose-50 text-rose-700"
                }`}
              >
                {feedback.type === "success" ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                ) : (
                  <AlertCircle className="h-4 w-4 shrink-0" />
                )}
                <span>{feedback.message}</span>
              </div>
            )}

            <form onSubmit={handlePasswordUpdate} className="space-y-4">
              <div className="space-y-1.5 text-left">
                <label htmlFor="settings-new-pass" className="block text-xs font-mono text-[#737373] uppercase">
                  New Password
                </label>
                <input
                  id="settings-new-pass"
                  type="password"
                  placeholder="••••••••••••"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full rounded-md border border-[#E8E8E8] bg-[#FAFAFA] p-2 text-sm text-[#171717] focus:border-[#16A765] focus:bg-white focus:outline-none"
                />
              </div>

              <div className="space-y-1.5 text-left">
                <label htmlFor="settings-confirm-pass" className="block text-xs font-mono text-[#737373] uppercase">
                  Confirm New Password
                </label>
                <input
                  id="settings-confirm-pass"
                  type="password"
                  placeholder="••••••••••••"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full rounded-md border border-[#E8E8E8] bg-[#FAFAFA] p-2 text-sm text-[#171717] focus:border-[#16A765] focus:bg-white focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#16A765] px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-[#16A765]/90 transition-colors disabled:opacity-50"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    <span>Updating Credential...</span>
                  </>
                ) : (
                  <span>Update Password</span>
                )}
              </button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
