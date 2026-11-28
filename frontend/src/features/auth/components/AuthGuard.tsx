import React, { useState } from "react";
import { Navigate, useLocation, Link } from "react-router-dom";
import { useAuth } from "../hooks/useAuth";
import { LoadingState } from "@/components/common/LoadingState";
import { Card, CardContent, CardHeader, CardTitle, CardDescription, CardFooter } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  KeyRound,
  ExternalLink,
  ArrowLeft,
  Eye,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Clock,
  AlertTriangle,
  RefreshCw,
  LogOut,
} from "lucide-react";

interface AuthGuardProps {
  children: React.ReactNode;
}

export const AuthGuard: React.FC<AuthGuardProps> = ({ children }) => {
  const {
    session,
    isLoading,
    isConfigured,
    flowStatus,
    challenge,
    error,
    verifyChallenge,
    acknowledgeBlocked,
    signOut,
  } = useAuth();
  const location = useLocation();
  const [allowDemoPreview, setAllowDemoPreview] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [isVerifying, setIsVerifying] = useState(false);
  const [challengeError, setChallengeError] = useState<string | null>(null);

  // 1. Loading State
  if (isLoading) {
    return (
      <LoadingState
        fullPage
        message="Authenticating session tokens..."
        description="Verifying Supabase cryptographic signature & zero-trust posture"
      />
    );
  }

  // 2. Unconfigured State (Supabase credentials missing in .env)
  if (!isConfigured && !allowDemoPreview) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center p-4">
        <Card className="w-full max-w-lg border-amber-500/40 bg-card/95 shadow-2xl backdrop-blur-md">
          <CardHeader className="text-center">
            <div className="mx-auto mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30">
              <KeyRound className="h-7 w-7" />
            </div>
            <CardTitle className="text-xl font-bold text-foreground">
              Supabase Credentials Required
            </CardTitle>
            <CardDescription className="text-xs text-muted-foreground">
              Live cryptographic session verification requires a configured Supabase project.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs text-muted-foreground">
            <p className="leading-relaxed">
              To authenticate operators and enforce risk policies, copy{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground font-semibold">.env.example</code> to{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground font-semibold">.env</code> in the <code className="font-mono">frontend/</code> directory and populate:
            </p>
            <pre className="rounded-lg border border-border/80 bg-black/60 p-3 font-mono text-[11px] text-amber-300 overflow-x-auto">
{`VITE_SUPABASE_URL=https://your-project.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=your-anon-publishable-key
VITE_API_BASE_URL=http://localhost:8000`}
            </pre>
            <p className="text-[11px] text-muted-foreground">
              SentinelAuth X will never simulate fake authenticated access without valid provider tokens.
            </p>
          </CardContent>
          <CardFooter className="flex flex-col sm:flex-row items-center justify-between gap-3 border-t border-border/60 pt-4">
            <div className="flex items-center gap-2">
              <Link to="/">
                <Button variant="ghost" size="sm" className="gap-2 text-xs">
                  <ArrowLeft className="h-3.5 w-3.5" /> Home
                </Button>
              </Link>
              <a
                href="https://supabase.com/docs/guides/auth"
                target="_blank"
                rel="noreferrer"
              >
                <Button variant="outline" size="sm" className="gap-1.5 text-xs border-amber-500/30 text-amber-300">
                  Docs
                  <ExternalLink className="h-3.5 w-3.5" />
                </Button>
              </a>
            </div>

            <Button
              variant="outline"
              size="sm"
              onClick={() => setAllowDemoPreview(true)}
              className="gap-1.5 text-xs border-emerald-500/40 text-emerald-400 hover:bg-emerald-500/10"
            >
              <Eye className="h-3.5 w-3.5" />
              <span>Explore Demo Console</span>
            </Button>
          </CardFooter>
        </Card>
      </div>
    );
  }

  // 3. Explicit Demo Preview opt-in bypasses enforcement
  if (allowDemoPreview) {
    return <>{children}</>;
  }

  // 4. SCREEN B: ACCESS BLOCKED (Active Enforcement)
  if (flowStatus === "ACCESS_BLOCKED") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-black p-4 text-[#F4F7F5]">
        <div className="relative w-full max-w-lg border border-rose-500/60 bg-[#0d0204] p-6 shadow-[0_0_35px_rgba(244,63,94,0.25)] text-left font-mono">
          <div className="pointer-events-none absolute -top-[2px] -left-[2px] h-3 w-3 border-t-2 border-l-2 border-rose-500" />
          <div className="pointer-events-none absolute -top-[2px] -right-[2px] h-3 w-3 border-t-2 border-r-2 border-rose-500" />
          <div className="pointer-events-none absolute -bottom-[2px] -left-[2px] h-3 w-3 border-b-2 border-l-2 border-rose-500" />
          <div className="pointer-events-none absolute -bottom-[2px] -right-[2px] h-3 w-3 border-b-2 border-r-2 border-rose-500" />

          <div className="flex items-center gap-3 border-b border-rose-500/30 pb-4">
            <div className="flex h-12 w-12 items-center justify-center rounded bg-rose-500/20 text-rose-400 ring-1 ring-rose-500/40">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-rose-400">
                SENTINELAUTH X :: SECURITY GATEKEEPER
              </div>
              <h2 className="text-xl font-black uppercase text-white">ACCESS BLOCKED</h2>
            </div>
          </div>

          <div className="my-5 space-y-3 text-xs text-[#9AA8A0] leading-relaxed">
            <p>
              Your session authentication was terminated by SentinelAuth zero-trust access policy.
              The security core identified critical threat risk factors or policy violations in this attempt.
            </p>
            <div className="rounded border border-rose-500/30 bg-rose-950/30 p-3 text-rose-300 font-mono text-[11px]">
              <span className="font-bold text-rose-400">ENFORCEMENT STATUS:</span> SESSION REVOKED &amp; QUARANTINED
            </div>
            <p className="text-[11px] text-muted-foreground">
              A security incident alert has been submitted to your organization security administrators.
            </p>
          </div>

          <div className="flex items-center justify-between border-t border-rose-500/30 pt-4">
            <Link to="/">
              <Button variant="ghost" size="sm" className="gap-2 text-xs font-mono text-muted-foreground">
                <ArrowLeft className="h-3.5 w-3.5" /> Return Home
              </Button>
            </Link>
            <Button
              onClick={() => acknowledgeBlocked()}
              className="gap-2 border border-rose-500 bg-rose-600/80 hover:bg-rose-600 text-white font-mono text-xs"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Acknowledge &amp; Return to Login</span>
            </Button>
          </div>
        </div>
      </div>
    );
  }

  // 5. SCREEN C: ADDITIONAL VERIFICATION (Step-Up MFA Challenge)
  if (flowStatus === "CHALLENGE_REQUIRED" && challenge) {
    const handleVerify = async (e: React.FormEvent) => {
      e.preventDefault();
      if (!totpCode || totpCode.trim().length !== 6) {
        setChallengeError("Please enter a valid 6-digit TOTP code.");
        return;
      }
      setChallengeError(null);
      setIsVerifying(true);
      try {
        const success = await verifyChallenge(totpCode.trim());
        if (!success) {
          setChallengeError(error || "Invalid verification code. Please check your authenticator application.");
        }
      } finally {
        setIsVerifying(false);
      }
    };

    return (
      <div className="flex min-h-screen items-center justify-center bg-black p-4 text-[#F4F7F5]">
        <div className="relative w-full max-w-md border border-[#39FF88]/60 bg-[#020503] p-6 shadow-[0_0_35px_rgba(57,255,136,0.15)] text-left font-mono">
          <div className="pointer-events-none absolute -top-[2px] -left-[2px] h-3 w-3 border-t-2 border-l-2 border-[#39FF88]" />
          <div className="pointer-events-none absolute -top-[2px] -right-[2px] h-3 w-3 border-t-2 border-r-2 border-[#39FF88]" />
          <div className="pointer-events-none absolute -bottom-[2px] -left-[2px] h-3 w-3 border-b-2 border-l-2 border-[#39FF88]" />
          <div className="pointer-events-none absolute -bottom-[2px] -right-[2px] h-3 w-3 border-b-2 border-r-2 border-[#39FF88]" />

          <div className="flex items-center gap-3 border-b border-[#16C96A]/30 pb-4">
            <div className="flex h-12 w-12 items-center justify-center rounded bg-[#16C96A]/15 text-[#39FF88] ring-1 ring-[#16C96A]/40">
              <Lock className="h-6 w-6" />
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-[#39FF88]">
                ADAPTIVE ACCESS SECURITY
              </div>
              <h2 className="text-xl font-black uppercase text-white">STEP-UP MFA CHALLENGE</h2>
            </div>
          </div>

          <div className="my-4 space-y-3 text-xs text-[#9AA8A0] leading-relaxed">
            <p>
              An adaptive security policy challenge has been triggered for this login attempt.
              Enter the 6-digit TOTP code generated by your registered authenticator application.
            </p>

            {challenge.qrSecret && (
              <div className="rounded border border-[#16C96A]/40 bg-black/60 p-2.5 text-[11px] text-zinc-300">
                <span className="text-[#39FF88] font-bold">MFA SECRET KEY:</span>{" "}
                <code className="text-amber-300 font-mono font-bold select-all tracking-wider">
                  {challenge.qrSecret}
                </code>
              </div>
            )}

            {challengeError && (
              <div className="flex items-center gap-2 rounded border border-rose-500/40 bg-rose-500/10 p-2 text-xs text-rose-300">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                <p>{challengeError}</p>
              </div>
            )}

            <form onSubmit={handleVerify} className="space-y-4 pt-2">
              <div className="space-y-1.5">
                <label htmlFor="totp-input" className="block text-[11px] uppercase tracking-wider text-[#9AA8A0]">
                  6-DIGIT VERIFICATION CODE
                </label>
                <input
                  id="totp-input"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/[^0-9]/g, ""))}
                  placeholder="000000"
                  autoFocus
                  className="w-full bg-black border border-[#16C96A]/60 px-4 py-2.5 text-center text-xl tracking-[0.4em] text-[#39FF88] placeholder-[#64736A] focus:outline-none focus:border-[#39FF88] font-mono"
                />
              </div>

              <Button
                type="submit"
                disabled={isVerifying || totpCode.length !== 6}
                className="w-full border border-[#16C96A] bg-[#16C96A]/20 hover:bg-[#16C96A]/30 text-[#39FF88] font-mono text-xs py-2.5"
              >
                {isVerifying ? (
                  <span className="inline-flex items-center gap-2">
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" /> VERIFYING CHALLENGE...
                  </span>
                ) : (
                  <span>[ VERIFY &amp; ACCESS DASHBOARD ]</span>
                )}
              </Button>
            </form>
          </div>

          <div className="flex items-center justify-between border-t border-[#16C96A]/30 pt-3 text-[11px] text-[#64736A]">
            <span className="inline-flex items-center gap-1.5">
              <Clock className="h-3 w-3 text-amber-400" /> Single-Use Token
            </span>
            <button
              type="button"
              onClick={() => signOut()}
              className="text-rose-400 hover:underline"
            >
              Cancel Login
            </button>
          </div>
        </div>
      </div>
    );
  }

  // 6. SCREEN A: AUTHENTICATION PENDING (Evaluating Posture)
  if (flowStatus === "RISK_EVALUATION_PENDING") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-black p-4 text-[#F4F7F5]">
        <div className="relative w-full max-w-md border border-cyan-500/50 bg-[#020508] p-6 shadow-[0_0_35px_rgba(6,182,212,0.15)] text-center font-mono space-y-4">
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30 animate-pulse">
            <ShieldCheck className="h-7 w-7" />
          </div>
          <h2 className="text-xl font-bold uppercase text-white">EVALUATING ACCESS GATE</h2>
          <p className="text-xs text-[#9AA8A0] leading-relaxed">
            SentinelAuth X Security Core is analyzing login telemetry, hardware signatures, and geographical velocity...
          </p>
          <div className="pt-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => signOut()}
              className="text-xs font-mono text-muted-foreground border-border/60 hover:text-white"
            >
              Abort Authentication
            </Button>
          </div>
        </div>
      </div>
    );
  }

  // 7. SCREEN E: SECURITY SERVICE UNAVAILABLE (Fail-Closed)
  if (flowStatus === "AUTHENTICATION_ERROR") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-black p-4 text-[#F4F7F5]">
        <div className="relative w-full max-w-md border border-amber-500/60 bg-[#080502] p-6 shadow-[0_0_35px_rgba(245,158,11,0.15)] text-left font-mono space-y-4">
          <div className="flex items-center gap-3 border-b border-amber-500/30 pb-3">
            <AlertTriangle className="h-6 w-6 text-amber-400 shrink-0" />
            <h2 className="text-lg font-bold text-white uppercase">SECURITY GATE UNAVAILABLE</h2>
          </div>
          <p className="text-xs text-[#9AA8A0] leading-relaxed">
            {error || "Unable to contact the SentinelAuth security evaluation service. Fail-closed zero-trust policy prevents unverified session access."}
          </p>
          <div className="flex justify-end pt-2">
            <Link to="/login">
              <Button
                variant="outline"
                size="sm"
                onClick={() => signOut()}
                className="text-xs font-mono border-amber-500/40 text-amber-300 hover:bg-amber-500/10"
              >
                Return to Login
              </Button>
            </Link>
          </div>
        </div>
      </div>
    );
  }

  // 8. Unauthenticated State: Redirect to login with back-reference
  if (isConfigured && (!session || flowStatus !== "AUTHENTICATED")) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  // 9. SCREEN D: AUTHENTICATION SUCCESS (Approved Grant Active)
  return <>{children}</>;
};
