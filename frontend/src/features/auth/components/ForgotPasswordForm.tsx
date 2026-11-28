import React, { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Link } from "react-router-dom";
import { KeyRound, Mail, AlertCircle, CheckCircle2, Loader2, ArrowLeft } from "lucide-react";
import { forgotPasswordSchema, type ForgotPasswordFormValues } from "../schemas/auth.schema";
import { useAuth } from "../hooks/useAuth";

export const ForgotPasswordForm: React.FC = () => {
  const { resetPassword } = useAuth();
  const [authError, setAuthError] = useState<string | null>(null);
  const [isSuccess, setIsSuccess] = useState<boolean>(false);
  const [targetEmail, setTargetEmail] = useState<string>("");

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<ForgotPasswordFormValues>({
    resolver: zodResolver(forgotPasswordSchema),
    defaultValues: { email: "" },
  });

  const onSubmit = async (values: ForgotPasswordFormValues) => {
    setAuthError(null);
    const res = await resetPassword(values);
    if (res.error) {
      setAuthError(res.error.message);
    } else {
      setTargetEmail(values.email);
      setIsSuccess(true);
    }
  };

  if (isSuccess) {
    return (
      <div className="flex min-h-screen w-full items-center justify-center p-4 bg-[#050807] text-[#F4F7F5]">
        <div className="w-full max-w-md rounded-xl border border-[#16C96A]/30 bg-[#0C1410] p-8 text-center shadow-2xl">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#16C96A]/15 text-[#39FF88] ring-1 ring-[#39FF88]/30">
            <CheckCircle2 className="h-7 w-7" />
          </div>
          <h2 className="text-xl font-bold font-mono">RECOVERY TOKEN DISPATCHED</h2>
          <p className="mt-2 text-xs text-[#9AA8A0]">
            Password recovery link has been sent to:
          </p>
          <p className="mt-2 font-mono text-sm font-semibold text-[#39FF88]">{targetEmail}</p>
          <p className="mt-4 text-xs text-[#64736A] leading-relaxed">
            Follow the link in your email to re-establish your cryptographic credentials.
          </p>
          <div className="mt-6 border-t border-[#16C96A]/20 pt-4">
            <Link
              to="/login"
              className="inline-flex items-center gap-2 rounded-md border border-[#39FF88] bg-[#16C96A]/15 px-6 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-[#39FF88] hover:bg-[#39FF88] hover:text-[#050807] transition-colors"
            >
              Return to Login
            </Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen w-full flex-col justify-between bg-[#050807] text-[#F4F7F5] p-4 sm:p-6 lg:p-8">
      <header className="mx-auto flex w-full max-w-6xl items-center justify-between pb-6 border-b border-[#16C96A]/20 font-mono text-xs">
        <Link
          to="/login"
          className="group inline-flex items-center gap-2 text-[#9AA8A0] transition-colors hover:text-[#39FF88]"
        >
          <ArrowLeft className="h-4 w-4 transition-transform group-hover:-translate-x-1" />
          <span>← BACK TO LOGIN</span>
        </Link>
        <span className="text-[#39FF88]">CREDENTIAL RECOVERY</span>
      </header>

      <main className="mx-auto my-auto flex w-full max-w-md flex-1 items-center justify-center py-8">
        <div className="w-full rounded-xl border border-[#16C96A]/25 bg-[#0C1410] p-6 sm:p-8 shadow-[0_0_40px_rgba(0,0,0,0.85)]">
          <div className="mb-6 space-y-1.5 text-left font-mono">
            <div className="inline-flex items-center gap-1.5 text-xs text-[#39FF88] uppercase tracking-wider">
              <KeyRound className="h-4 w-4 text-[#39FF88]" />
              <span>SENTINELAUTH X // CREDENTIAL RECOVERY</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-[#F4F7F5] font-sans">
              RESET PASSWORD
            </h1>
            <p className="text-xs text-[#9AA8A0] font-sans">
              Enter your registered work email to receive an out-of-band recovery token
            </p>
          </div>

          {authError && (
            <div className="mb-5 flex items-start gap-2.5 rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
              <p className="font-mono leading-relaxed">{authError}</p>
            </div>
          )}

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            <div className="space-y-1.5 text-left">
              <label htmlFor="reset-email" className="block text-xs font-mono uppercase tracking-wider text-[#9AA8A0]">
                Registered Work Email
              </label>
              <div className="relative flex items-center rounded-md border border-[#16C96A]/25 bg-[#050807] focus-within:border-[#39FF88]">
                <div className="pl-3 pr-2 text-[#64736A]">
                  <Mail className="h-4 w-4" />
                </div>
                <input
                  id="reset-email"
                  type="email"
                  placeholder="operator@sentinelauth.io"
                  autoComplete="email"
                  className="w-full bg-transparent py-2.5 text-sm text-[#F4F7F5] placeholder-[#64736A] focus:outline-none font-mono"
                  {...register("email")}
                />
              </div>
              {errors.email && (
                <p className="text-xs font-mono text-rose-400 mt-1">{errors.email.message}</p>
              )}
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="group relative mt-2 flex w-full items-center justify-center overflow-hidden rounded-md border border-[#39FF88] bg-[#16C96A]/15 py-3 font-mono text-xs font-bold uppercase tracking-wider text-[#39FF88] shadow-[0_0_20px_rgba(57,255,136,0.15)] transition-all duration-300 hover:bg-[#39FF88] hover:text-[#050807] hover:shadow-[0_0_25px_rgba(57,255,136,0.4)] focus:outline-none focus:ring-2 focus:ring-[#39FF88] disabled:pointer-events-none disabled:opacity-50"
            >
              {isSubmitting ? (
                <span className="flex items-center gap-2">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>DISPATCHING RECOVERY TOKEN...</span>
                </span>
              ) : (
                <span>[ SEND RESET LINK ]</span>
              )}
            </button>
          </form>

          <div className="mt-6 border-t border-[#16C96A]/20 pt-4 text-center font-mono text-xs text-[#9AA8A0]">
            <Link to="/login" className="text-[#39FF88] hover:underline flex items-center justify-center gap-1.5">
              <ArrowLeft className="h-3.5 w-3.5" /> Back to Sign In
            </Link>
          </div>
        </div>
      </main>

      <footer className="mx-auto w-full max-w-6xl pt-4 text-center font-mono text-[11px] text-[#64736A]">
        SENTINELAUTH X // RECOVERY PROTOCOL
      </footer>
    </div>
  );
};
