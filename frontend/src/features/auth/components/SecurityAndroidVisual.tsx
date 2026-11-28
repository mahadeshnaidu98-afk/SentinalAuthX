import React, { useState, useRef, useEffect, useCallback } from "react";

/**
 * SecurityAndroidVisual Component
 * Features:
 * 1. 3D Card-Tilt Interaction: Responds to pointer movement with realistic perspective tilt (rotateX, rotateY),
 *    dynamic lighting sheen, dynamic depth shadow, and internal parallax depth.
 * 2. Properly Framed 3D Security Android: Fully visible head, neck, chest armor, and articulated shoulders.
 * 3. Continuous Scanning Beam: Neon-green laser beam traversing the viewport vertically with subtle glow.
 * 4. Corner HUD ticks and technical telemetry status labels.
 */
export const SecurityAndroidVisual: React.FC = () => {
  const cardRef = useRef<HTMLDivElement | null>(null);
  const [tilt, setTilt] = useState({
    rotateX: 0,
    rotateY: 0,
    parallaxX: 0,
    parallaxY: 0,
    glareX: 50,
    glareY: 50,
    isHovered: false,
  });

  const [canTilt, setCanTilt] = useState(false);

  useEffect(() => {
    // Only enable pointer-driven tilt on devices with hover/fine pointers and if user hasn't requested reduced motion
    const hoverFine = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    setCanTilt(hoverFine && !reducedMotion);
  }, []);

  const handlePointerMove = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (!canTilt || !cardRef.current) return;

      const rect = cardRef.current.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;

      // Calculate normalized position from -1 to 1
      const normX = (x / rect.width) * 2 - 1;
      const normY = (y / rect.height) * 2 - 1;
      const clampedX = Math.max(-1, Math.min(1, normX));
      const clampedY = Math.max(-1, Math.min(1, normY));

      // Calculate tilt angles (max ~5 degrees as requested)
      const rotateX = -clampedY * 5.2;
      const rotateY = clampedX * 5.2;

      // Internal image parallax (approx 5-7px)
      const parallaxX = clampedX * 6;
      const parallaxY = clampedY * 6;

      // Dynamic sheen position (0% - 100%)
      const glareX = (clampedX + 1) * 50;
      const glareY = (clampedY + 1) * 50;

      setTilt({
        rotateX,
        rotateY,
        parallaxX,
        parallaxY,
        glareX,
        glareY,
        isHovered: true,
      });
    },
    [canTilt]
  );

  const handlePointerLeave = useCallback(() => {
    setTilt({
      rotateX: 0,
      rotateY: 0,
      parallaxX: 0,
      parallaxY: 0,
      glareX: 50,
      glareY: 50,
      isHovered: false,
    });
  }, []);

  return (
    <div className="relative h-full w-full select-none [perspective:1100px]">
      {/* 3D Card Container */}
      <div
        ref={cardRef}
        onPointerMove={handlePointerMove}
        onPointerLeave={handlePointerLeave}
        style={{
          transform: canTilt
            ? `rotateX(${tilt.rotateX}deg) rotateY(${tilt.rotateY}deg) ${
                tilt.isHovered ? "scale3d(1.02, 1.02, 1.02)" : "scale3d(1, 1, 1)"
              }`
            : "none",
          transformStyle: "preserve-3d",
          boxShadow:
            tilt.isHovered && canTilt
              ? `${-tilt.rotateY * 2.5}px ${tilt.rotateX * 2.5}px 35px rgba(0, 0, 0, 0.9), 0 0 25px rgba(22, 201, 106, 0.28)`
              : "0 0 25px rgba(22, 201, 106, 0.15)",
          transition: tilt.isHovered
            ? "transform 80ms ease-out, box-shadow 150ms ease-out"
            : "transform 450ms cubic-bezier(0.16, 1, 0.3, 1), box-shadow 450ms ease-out",
        }}
        className="relative flex h-full w-full flex-col justify-between overflow-hidden border border-[#16C96A] bg-[#020503] p-4 text-left will-change-transform"
      >
        {/* Dynamic Light Sheen / Specular Highlight (shifts with pointer) */}
        {canTilt && tilt.isHovered && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 z-30 opacity-70 transition-opacity duration-300"
            style={{
              background: `radial-gradient(circle at ${tilt.glareX}% ${tilt.glareY}%, rgba(57, 255, 136, 0.18) 0%, transparent 60%)`,
            }}
          />
        )}

        {/* Outer Corner HUD Ticks */}
        <div className="pointer-events-none absolute -top-[2px] -left-[2px] h-3 w-3 border-t-2 border-l-2 border-[#39FF88]" />
        <div className="pointer-events-none absolute -top-[2px] -right-[2px] h-3 w-3 border-t-2 border-r-2 border-[#39FF88]" />
        <div className="pointer-events-none absolute -bottom-[2px] -left-[2px] h-3 w-3 border-b-2 border-l-2 border-[#39FF88]" />
        <div className="pointer-events-none absolute -bottom-[2px] -right-[2px] h-3 w-3 border-b-2 border-r-2 border-[#39FF88]" />

        {/* Top Header Label */}
        <div className="flex w-full items-center justify-between pb-2 font-mono text-[11px] tracking-wider">
          <div className="flex items-center gap-2 text-[#39FF88] font-bold">
            <span className="h-2 w-2 rounded-full bg-[#39FF88] animate-pulse shadow-[0_0_8px_#39FF88]" />
            <span>ACTIVE_DEFENSE</span>
          </div>
          <div className="text-[#39FF88] font-mono text-[10px] tracking-widest font-semibold">
            UNIT // 01-MKIV
          </div>
        </div>

        {/* Center 3D Security Android Robot Frame */}
        <div className="relative my-auto flex w-full flex-1 items-center justify-center overflow-hidden border border-[#16C96A]/60 bg-black p-2 min-h-[280px]">
          {/* Continuous Horizontal Neon-Green Scanning Beam */}
          <div
            className="pointer-events-none absolute inset-x-0 h-12 bg-gradient-to-b from-transparent via-[#39FF88]/20 to-transparent shadow-[0_0_20px_rgba(57,255,136,0.65)] animate-beam-scan z-20"
            aria-hidden="true"
          >
            <div className="h-[1.5px] w-full bg-[#39FF88] shadow-[0_0_12px_#39FF88]" />
          </div>

          {/* Subtle scanline overlay */}
          <div
            className="pointer-events-none absolute inset-0 bg-[linear-gradient(rgba(18,16,16,0)_50%,rgba(0,0,0,0.35)_50%)] bg-[length:100%_4px] opacity-35 z-10"
            aria-hidden="true"
          />

          {/* Fully Visible, Properly Contained 3D Security Android Image with Subtle Parallax */}
          <img
            src="/security-android.png"
            alt="Sentinel MK-IV Security Android"
            style={{
              transform: canTilt
                ? `translate3d(${tilt.parallaxX}px, ${tilt.parallaxY}px, 0)`
                : "none",
              transition: tilt.isHovered
                ? "transform 80ms ease-out"
                : "transform 450ms cubic-bezier(0.16, 1, 0.3, 1)",
            }}
            className="w-full h-full max-h-[300px] object-contain object-center drop-shadow-[0_0_20px_rgba(57,255,136,0.25)] select-none pointer-events-none will-change-transform"
          />
        </div>

        {/* Bottom Status Labels */}
        <div className="pt-2.5 font-mono text-center">
          <div className="text-[10px] font-bold tracking-wider text-[#39FF88]">
            SENTINEL MK-IV // DEFENSE SURVEILLANCE NOMINAL
          </div>
          <div className="mt-1 flex items-center justify-between px-1 text-[9px] tracking-widest text-[#16C96A]/85 font-medium">
            <span>VISOR: MATRIX_SYNC</span>
            <span>SHIELD: 99.98%</span>
            <span>NEURAL: ARMED</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SecurityAndroidVisual;
