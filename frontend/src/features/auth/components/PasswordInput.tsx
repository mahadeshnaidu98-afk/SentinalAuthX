import React, { useState, forwardRef, useEffect, useRef } from "react";
import { Lock, Eye, EyeOff } from "lucide-react";

export interface PasswordInputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "type"> {
  error?: string;
  label?: string;
}

/**
 * Enhanced Password Input with Soft Pink Selection Highlight (Ref: Frame 0-168)
 * Displays a soft pink highlight pill behind entered masking characters as the user types.
 * Masked characters remain strictly hidden, with full support for paste, autofill,
 * password managers, and explicit visibility toggle.
 */
export const PasswordInput = forwardRef<HTMLInputElement, PasswordInputProps>(
  ({ className = "", error, onFocus, onBlur, onChange, value, defaultValue, ...props }, ref) => {
    const [isFocused, setIsFocused] = useState(false);
    const [showPassword, setShowPassword] = useState(false);
    const [charLength, setCharLength] = useState(() => {
      if (typeof value === "string") return value.length;
      if (typeof defaultValue === "string") return defaultValue.length;
      return 0;
    });

    const localInputRef = useRef<HTMLInputElement | null>(null);

    // Sync input ref with forwarded ref
    const setRefs = (element: HTMLInputElement | null) => {
      localInputRef.current = element;
      if (typeof ref === "function") {
        ref(element);
      } else if (ref) {
        (ref as React.MutableRefObject<HTMLInputElement | null>).current = element;
      }
    };

    useEffect(() => {
      if (typeof value === "string") {
        setCharLength(value.length);
      }
    }, [value]);

    const handleFocus = (e: React.FocusEvent<HTMLInputElement>) => {
      setIsFocused(true);
      onFocus?.(e);
    };

    const handleBlur = (e: React.FocusEvent<HTMLInputElement>) => {
      setIsFocused(false);
      onBlur?.(e);
    };

    const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
      setCharLength(e.target.value.length);
      onChange?.(e);
    };

    // Calculate width of the pink highlight pill based on character count
    // Each monospace character is approx 9.2px with tracking-wider
    const pillWidth = charLength > 0 ? Math.max(charLength * 9.5 + 10, 16) : 0;

    return (
      <div className="space-y-1.5 text-left">
        <div
          className={`relative flex items-center rounded-md border bg-[#050807] transition-all duration-300 overflow-hidden ${
            error
              ? "border-rose-500/80 shadow-[0_0_10px_rgba(244,63,94,0.2)]"
              : isFocused
              ? "border-[#39FF88] shadow-[0_0_14px_rgba(57,255,136,0.25)] ring-1 ring-[#39FF88]/40"
              : "border-[#16C96A]/30 hover:border-[#16C96A]/60"
          } ${className}`}
        >
          {/* Left Icon */}
          <div className="relative z-10 pl-3 pr-2 text-muted-foreground flex items-center">
            <Lock
              className={`h-4 w-4 transition-colors duration-200 ${
                isFocused ? "text-[#39FF88]" : "text-[#64736A]"
              }`}
            />
          </div>

          {/* Reference Image 1: Soft Pink Selection Highlight Pill behind entered characters */}
          {charLength > 0 && (
            <div
              aria-hidden="true"
              style={{
                width: `${pillWidth}px`,
                left: "2.35rem", // starts exactly where text begins after the lock icon
              }}
              className={`pointer-events-none absolute h-6 rounded-md transition-all duration-150 ease-out z-0 ${
                isFocused
                  ? "bg-[#F472B6]/30 border border-[#F472B6]/60 shadow-[0_0_10px_rgba(244,114,182,0.35)]"
                  : "bg-[#F472B6]/15 border border-[#F472B6]/30 opacity-70"
              }`}
            />
          )}

          {/* Password Input */}
          <input
            {...props}
            ref={setRefs}
            type={showPassword ? "text" : "password"}
            onFocus={handleFocus}
            onBlur={handleBlur}
            onChange={handleChange}
            className="relative z-10 w-full bg-transparent py-2.5 text-sm text-[#F4F7F5] placeholder-[#64736A] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 font-mono tracking-wider selection:bg-[#39FF88]/30"
          />

          {/* Right Action Icons: Terminal Indicator + Visibility Toggle */}
          <div className="relative z-10 flex items-center gap-1.5 pr-2.5">
            {/* Terminal indicator dot */}
            <span
              className={`h-1.5 w-1.5 rounded-full transition-colors duration-300 ${
                isFocused ? "bg-[#39FF88] shadow-[0_0_6px_#39FF88]" : "bg-[#16C96A]/30"
              }`}
              title={isFocused ? "Terminal Input Active" : "Input Idle"}
            />

            {/* Explicit Password Visibility Toggle */}
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              tabIndex={0}
              aria-label={showPassword ? "Hide password" : "Show password"}
              className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-mono text-[#39FF88] hover:text-white transition-colors focus:outline-none focus:ring-1 focus:ring-[#39FF88]"
            >
              {showPassword ? (
                <>
                  <EyeOff className="h-3.5 w-3.5" />
                  <span className="text-[10px] hidden sm:inline">[HIDE]</span>
                </>
              ) : (
                <>
                  <Eye className="h-3.5 w-3.5" />
                  <span className="text-[10px] hidden sm:inline">[SHOW]</span>
                </>
              )}
            </button>
          </div>
        </div>
        {error && (
          <p className="text-xs font-mono text-rose-400 mt-1">{error}</p>
        )}
      </div>
    );
  }
);

PasswordInput.displayName = "PasswordInput";
