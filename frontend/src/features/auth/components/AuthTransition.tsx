import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

interface AuthTransitionProps {
  isActive: boolean;
  onFinished?: () => void;
  targetPath?: string;
}

/**
 * Cinematic Landing-to-Login Transition Overlay
 * Plays the progressive terminal reveal of 'SENTINELAUTH X' with neon-green glow,
 * activation pulse, and smooth navigation to /login.
 */
export const AuthTransition: React.FC<AuthTransitionProps> = ({
  isActive,
  onFinished,
  targetPath = "/login",
}) => {
  const navigate = useNavigate();
  const [typedChars, setTypedChars] = useState(0);
  const [isActivating, setIsActivating] = useState(false);
  const [isFadingOut, setIsFadingOut] = useState(false);

  const fullText = "SENTINELAUTH X";

  useEffect(() => {
    if (!isActive) {
      setTypedChars(0);
      setIsActivating(false);
      setIsFadingOut(false);
      return;
    }

    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion) {
      navigate(targetPath);
      onFinished?.();
      return;
    }

    // Step 2 & 3: Progressive character reveal
    const charInterval = setInterval(() => {
      setTypedChars((prev) => {
        if (prev < fullText.length) {
          return prev + 1;
        } else {
          clearInterval(charInterval);
          // Step 4: Activation pulse
          setIsActivating(true);

          setTimeout(() => {
            // Fade out terminal text
            setIsFadingOut(true);

            setTimeout(() => {
              // Step 5: Navigate to target and cleanup
              navigate(targetPath, { state: { transitioned: true } });
              onFinished?.();
            }, 300);
          }, 450);

          return prev;
        }
      });
    }, 55);

    return () => {
      clearInterval(charInterval);
    };
  }, [isActive, navigate, onFinished, targetPath]);

  if (!isActive) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Accessing Security Gateway"
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#050807]/95 backdrop-blur-md transition-opacity duration-300 ${
        isFadingOut ? "opacity-0" : "opacity-100"
      }`}
    >
      {/* Decorative cyber grid lines */}
      <div className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,#16C96A0D_1px,transparent_1px),linear-gradient(to_bottom,#16C96A0D_1px,transparent_1px)] bg-[size:4rem_4rem]" />

      <div className="relative z-10 flex flex-col items-center text-center">
        {/* Terminal status label */}
        <div className="mb-4 text-[11px] font-mono tracking-widest text-[#16C96A] uppercase flex items-center gap-2">
          <span className="h-1.5 w-1.5 rounded-full bg-[#39FF88] animate-pulse" />
          <span>SECURITY GATEWAY // HANDSHAKE INITIALIZED</span>
        </div>

        {/* Revealed text */}
        <div className="flex items-center justify-center font-mono text-3xl font-black tracking-wider sm:text-5xl md:text-6xl select-none">
          <span
            className={`transition-all duration-300 ${
              isActivating
                ? "text-[#39FF88] drop-shadow-[0_0_35px_#39FF88]"
                : "text-[#F4F7F5] drop-shadow-[0_0_15px_rgba(57,255,136,0.4)]"
            }`}
          >
            {fullText.slice(0, typedChars)}
          </span>
          {typedChars < fullText.length && (
            <span className="ml-1 inline-block h-8 w-1 bg-[#39FF88] shadow-[0_0_12px_#39FF88] sm:h-12 animate-cursor-blink" />
          )}
        </div>

        <div className="mt-6 font-mono text-xs text-[#64736A] tracking-wider">
          ESTABLISHING ZERO-TRUST IDENTITY CONTEXT...
        </div>
      </div>
    </div>
  );
};
