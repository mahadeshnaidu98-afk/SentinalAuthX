import React, { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Link, useNavigate, useLocation } from "react-router-dom";
import { AlertCircle, Loader2 } from "lucide-react";
import { signInSchema, type SignInFormValues } from "../schemas/auth.schema";
import { useAuth } from "../hooks/useAuth";
import { PasswordInput } from "./PasswordInput";
import { SecurityAndroidVisual } from "./SecurityAndroidVisual";
import { ConfigNotice } from "@/components/feedback/ConfigNotice";
import { MatrixBackground } from "@/features/landing/MatrixBackground";

export const SignInForm: React.FC = () => {
  const { signIn, isConfigured } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [authError, setAuthError] = useState<string | null>(null);

  const from = (location.state as { from?: { pathname: string } })?.from?.pathname || "/dashboard";

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<SignInFormValues>({
    resolver: zodResolver(signInSchema),
    defaultValues: {
      email: "",
      password: "",
    },
  });

  const onSubmit = async (values: SignInFormValues) => {
    setAuthError(null);
    const res = await signIn(values);
    if (res.error) {
      if (res.data?.flowStatus === "ACCESS_BLOCKED") {
        setAuthError("Authentication blocked by SentinelAuth zero-trust security policy. Session terminated.");
      } else {
        setAuthError(res.error.message);
      }
    } else {
      navigate(from, { replace: true });
    }
  };

  return (
    <div className="relative min-h-screen w-full flex flex-col justify-between bg-black text-[#F4F7F5] p-3 sm:p-5 lg:p-6 overflow-x-hidden select-none">
      {/* Subtle Digital Rain Background */}
      <div className="pointer-events-none absolute inset-0 opacity-30">
        <MatrixBackground />
      </div>

      {/* Top Utility Controls: ← [ BACK TO TERMINAL ] and ● AUTH GATEWAY // NODE 01 */}
      <header className="relative z-10 w-full max-w-7xl mx-auto flex items-center justify-between py-2 px-3 sm:px-6 font-mono text-xs">
        <Link
          to="/"
          className="group inline-flex items-center gap-1.5 rounded border border-[#16C96A]/60 bg-black/90 px-3 py-1 text-[#39FF88] shadow-[0_0_12px_rgba(57,255,136,0.15)] transition-all hover:bg-[#16C96A]/15 hover:border-[#39FF88]"
        >
          <span>← [ BACK TO TERMINAL ]</span>
        </Link>

        <div className="flex items-center gap-2 rounded border border-[#16C96A]/60 bg-black/90 px-3 py-1 text-[#39FF88] shadow-[0_0_12px_rgba(57,255,136,0.15)] font-mono">
          <span className="h-2 w-2 rounded-full bg-[#39FF88] animate-pulse shadow-[0_0_8px_#39FF88]" />
          <span className="tracking-wider">AUTH GATEWAY // NODE 01</span>
        </div>
      </header>

      {/* Centered Two-Panel Composition with Generous Negative Space (850-890px wide on desktop) */}
      <main className="relative z-10 mx-auto my-auto flex w-full max-w-[880px] flex-1 items-center justify-center py-4 px-3 sm:px-4">
        <div className="grid w-full grid-cols-1 lg:grid-cols-2 items-stretch gap-4 sm:gap-5">
          {/* Left Panel: 3D Security Android with Tilt Interaction and Scanning Beam */}
          <div className="w-full flex h-full">
            <SecurityAndroidVisual />
          </div>

          {/* Right Panel: Compact Authentication Form */}
          <div className="w-full flex h-full">
            <div className="relative flex flex-col justify-between w-full border border-[#16C96A] bg-[#020503] p-5 sm:p-6 shadow-[0_0_25px_rgba(22,201,106,0.15)] text-left">
              {/* Outer Corner HUD Ticks */}
              <div className="pointer-events-none absolute -top-[2px] -left-[2px] h-3 w-3 border-t-2 border-l-2 border-[#39FF88]" />
              <div className="pointer-events-none absolute -top-[2px] -right-[2px] h-3 w-3 border-t-2 border-r-2 border-[#39FF88]" />
              <div className="pointer-events-none absolute -bottom-[2px] -left-[2px] h-3 w-3 border-b-2 border-l-2 border-[#39FF88]" />
              <div className="pointer-events-none absolute -bottom-[2px] -right-[2px] h-3 w-3 border-b-2 border-r-2 border-[#39FF88]" />

              <div className="space-y-4">
                {/* Form Header */}
                <div className="space-y-1 font-mono">
                  <div className="text-[11px] tracking-wider uppercase font-semibold">
                    <span className="text-white font-bold">SENTINELAUTH X</span>{" "}
                    <span className="text-[#39FF88]">:: SYSTEM ACCESS PROTOCOL</span>
                  </div>
                  <h1 className="text-2xl font-black tracking-tight text-white font-mono uppercase">
                    ENTER CREDENTIALS
                  </h1>
                  <p className="text-xs text-[#9AA8A0] font-mono leading-relaxed">
                    Session authentication governed by SentinelAuth X Security Core
                  </p>
                </div>

                {/* Non-Disruptive Compact Supabase Configuration Diagnostic Notice */}
                {!isConfigured && <ConfigNotice />}

                {/* Error Banner */}
                {authError && (
                  <div className="flex items-start gap-2.5 rounded border border-rose-500/40 bg-rose-500/10 p-2 text-xs text-rose-300">
                    <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
                    <p className="font-mono leading-relaxed">{authError}</p>
                  </div>
                )}

                {/* Form Fields */}
                <form onSubmit={handleSubmit(onSubmit)} className="space-y-3.5">
                  {/* SECURITY IDENTIFIER (EMAIL) */}
                  <div className="space-y-1.5 text-left">
                    <label
                      htmlFor="login-email"
                      className="block text-[11px] font-mono uppercase tracking-wider text-[#9AA8A0]"
                    >
                      SECURITY IDENTIFIER (EMAIL)
                    </label>
                    <div className="relative flex items-center border border-[#16C96A]/50 bg-black transition-all duration-200 focus-within:border-[#39FF88] focus-within:shadow-[0_0_12px_rgba(57,255,136,0.25)]">
                      <input
                        id="login-email"
                        type="email"
                        placeholder="agent.test@sentinelauth.io"
                        autoComplete="email"
                        className="w-full bg-black px-3 py-2 text-sm text-[#F4F7F5] placeholder-[#64736A] focus:outline-none font-mono"
                        {...register("email")}
                      />
                    </div>
                    {errors.email && (
                      <p className="text-xs font-mono text-rose-400 mt-1">{errors.email.message}</p>
                    )}
                  </div>

                  {/* AUTHENTICATION KEY (PASSWORD) */}
                  <div className="space-y-1.5 text-left">
                    <div className="flex items-center justify-between">
                      <label
                        htmlFor="login-password"
                        className="block text-[11px] font-mono uppercase tracking-wider text-[#9AA8A0]"
                      >
                        AUTHENTICATION KEY (PASSWORD)
                      </label>
                      <Link
                        to="/forgot-password"
                        className="text-[11px] font-mono text-[#39FF88] hover:underline"
                      >
                        [RECOVER]
                      </Link>
                    </div>
                    <PasswordInput
                      id="login-password"
                      placeholder="••••••••••••"
                      autoComplete="current-password"
                      error={errors.password?.message}
                      {...register("password")}
                    />
                  </div>

                  {/* Primary CTA Button: [ AUTHENTICATE SESSION ] */}
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="group relative mt-1 flex w-full items-center justify-center overflow-hidden border border-[#16C96A] bg-[#00180B]/90 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-[#39FF88] shadow-[0_0_15px_rgba(57,255,136,0.15)] transition-all duration-300 hover:bg-[#16C96A]/20 hover:border-[#39FF88] hover:shadow-[0_0_25px_rgba(57,255,136,0.4)] focus:outline-none focus:ring-1 focus:ring-[#39FF88] disabled:pointer-events-none disabled:opacity-50"
                  >
                    {isSubmitting ? (
                      <span className="flex items-center gap-2">
                        <Loader2 className="h-4 w-4 animate-spin" />
                        <span>VERIFYING CRYPTOGRAPHIC SESSION...</span>
                      </span>
                    ) : (
                      <span>[ AUTHENTICATE SESSION ]</span>
                    )}
                  </button>
                </form>
              </div>

              {/* Bottom Registration Row: UNREGISTERED OPERATOR? [ PROVISION IDENTITY ] */}
              <div className="mt-4 border-t border-[#16C96A]/20 pt-3 flex items-center justify-between font-mono text-[11px] text-[#9AA8A0]">
                <span>UNREGISTERED OPERATOR?</span>
                <Link
                  to="/signup"
                  className="text-[#39FF88] hover:underline font-semibold"
                >
                  [ PROVISION IDENTITY ]
                </Link>
              </div>
            </div>
          </div>
        </div>
      </main>

      {/* Login Page Minimal Footer */}
      <footer className="relative z-10 mx-auto w-full max-w-5xl py-2 text-center font-mono text-[10px] text-[#64736A]">
        SENTINELAUTH X // ZERO-TRUST ACCESS CONTROL // UNIT 01 // NOMINAL
      </footer>
    </div>
  );
};

export default SignInForm;
