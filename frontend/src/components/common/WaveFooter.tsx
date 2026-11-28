import React, { useState, useRef, useCallback } from "react";
import { Link } from "react-router-dom";
import { Mountain, Github, Twitter, Globe } from "lucide-react";

interface WaveFooterProps {
  className?: string;
}

export const WaveFooter: React.FC<WaveFooterProps> = ({ className }) => {
  const mountainRef = useRef<HTMLDivElement>(null);
  const [cursorPos, setCursorPos] = useState<{
    x: number;
    y: number;
    elevation: number;
    visible: boolean;
  }>({
    x: 0,
    y: 0,
    elevation: 2410,
    visible: false,
  });

  const handleMouseMove = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    if (!mountainRef.current) return;
    const rect = mountainRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    // Only activate if inside mountain area and hover is supported
    if (x >= 0 && x <= rect.width && y >= 0 && y <= rect.height) {
      // Dynamic realistic elevation calculation based on coordinates
      const relY = Math.max(0, Math.min(1, y / rect.height));
      const relX = Math.max(0, Math.min(1, x / rect.width));
      const baseElev = 1820;
      const verticalElev = (1 - relY) * 980;
      const ridgeVariation = Math.sin(relX * Math.PI * 4) * 110;
      const computedElev = Math.round(baseElev + verticalElev + ridgeVariation);

      setCursorPos({
        x,
        y,
        elevation: computedElev,
        visible: true,
      });
    }
  }, []);

  const handleMouseLeave = useCallback(() => {
    setCursorPos((prev) => ({ ...prev, visible: false }));
  }, []);

  return (
    <footer
      className={`relative w-full overflow-hidden bg-[#EDF3F8] text-[#1E293B] ${
        className || ""
      }`}
    >
      {/* Upper Content Section */}
      <div className="relative z-10 px-6 pt-16 pb-10 sm:px-10 lg:px-16 max-w-7xl mx-auto">
        <div className="grid grid-cols-1 gap-12 lg:grid-cols-12 lg:gap-8">
          {/* Left Column: Brand & Info */}
          <div className="space-y-4 lg:col-span-5">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#0F243D] text-[#EDF3F8] shadow-sm">
                <Mountain className="h-4.5 w-4.5" />
              </div>
              <span className="font-sans text-xl font-bold tracking-tight text-[#0F243D]">
                SentinelAuth X
              </span>
            </div>

            <p className="text-sm leading-relaxed text-[#475569] max-w-sm">
              Autonomous adaptive authentication and risk-based access governance
              designed for modern zero-trust enterprise infrastructure.
            </p>

            {/* Social / External Links */}
            <div className="flex items-center gap-4 pt-2 text-[#64748B]">
              <a
                href="https://github.com"
                target="_blank"
                rel="noreferrer"
                aria-label="GitHub Repository"
                className="transition-colors duration-200 hover:text-[#0F243D]"
              >
                <Github className="h-4 w-4" />
              </a>
              <a
                href="https://twitter.com"
                target="_blank"
                rel="noreferrer"
                aria-label="Twitter / X"
                className="transition-colors duration-200 hover:text-[#0F243D]"
              >
                <Twitter className="h-4 w-4" />
              </a>
              <Link
                to="/dashboard"
                aria-label="Global Security Intelligence"
                className="transition-colors duration-200 hover:text-[#0F243D]"
              >
                <Globe className="h-4 w-4" />
              </Link>
            </div>
          </div>

          {/* Right Columns: Navigation Groups */}
          <div className="grid grid-cols-3 gap-6 sm:gap-10 lg:col-span-7">
            {/* Column 1: PRODUCT */}
            <div className="space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                PRODUCT
              </h4>
              <ul className="space-y-2 text-sm text-[#334155]">
                <li>
                  <Link
                    to="/"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Overview
                  </Link>
                </li>
                <li>
                  <Link
                    to="/dashboard/policies"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Security Policies
                  </Link>
                </li>
                <li>
                  <Link
                    to="/dashboard/integrations"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Integrations
                  </Link>
                </li>
              </ul>
            </div>

            {/* Column 2: RESOURCES */}
            <div className="space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                RESOURCES
              </h4>
              <ul className="space-y-2 text-sm text-[#334155]">
                <li>
                  <Link
                    to="/dashboard"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Documentation
                  </Link>
                </li>
                <li>
                  <Link
                    to="/dashboard/risk-events"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Security
                  </Link>
                </li>
                <li>
                  <Link
                    to="/dashboard/settings"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Support
                  </Link>
                </li>
              </ul>
            </div>

            {/* Column 3: COMPANY */}
            <div className="space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                COMPANY
              </h4>
              <ul className="space-y-2 text-sm text-[#334155]">
                <li>
                  <Link
                    to="/dashboard"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    About
                  </Link>
                </li>
                <li>
                  <Link
                    to="/dashboard"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Privacy
                  </Link>
                </li>
                <li>
                  <a
                    href="mailto:security@sentinelauth.io"
                    className="transition-colors duration-150 hover:text-[#0F243D] hover:underline"
                  >
                    Contact
                  </a>
                </li>
              </ul>
            </div>
          </div>
        </div>

        {/* Bottom Information Row */}
        <div className="mt-12 flex flex-col items-start justify-between gap-4 border-t border-[#CBD5E1]/70 pt-6 text-xs text-[#64748B] sm:flex-row sm:items-center">
          <div>© 2026 SentinelAuth X, Inc. All rights reserved.</div>
          <div className="flex items-center gap-3 font-mono text-[11px] text-[#475569]">
            <span className="inline-block h-2 w-2 rounded-full bg-[#16A765]" />
            <span>AUTONOMOUS CYBER DEFENSE SUITE // ZERO-TRUST VERIFIED</span>
          </div>
        </div>
      </div>

      {/* Layered Textured Mountain-Wave Landscape */}
      <div
        ref={mountainRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        className="relative h-60 w-full overflow-hidden select-none sm:h-72 md:h-80 lg:h-96 cursor-crosshair"
      >
        {/* Grain & Noise Texture Filter */}
        <svg className="absolute w-0 h-0" aria-hidden="true">
          <defs>
            <filter id="mountain-grain" x="0%" y="0%" width="100%" height="100%">
              <feTurbulence
                type="fractalNoise"
                baseFrequency="0.75"
                numOctaves="3"
                result="noise"
              />
              <feColorMatrix
                type="matrix"
                values="0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 0.12 0"
                result="coloredNoise"
              />
              <feComposite
                operator="in"
                in="coloredNoise"
                in2="SourceGraphic"
                result="grain"
              />
              <feBlend mode="multiply" in="SourceGraphic" in2="grain" />
            </filter>

            {/* Gradient definitions for smooth mountain natural depth */}
            <linearGradient id="layer1-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#C6DDF2" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#9ABEDF" stopOpacity="0.95" />
            </linearGradient>

            <linearGradient id="layer2-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#6794BF" />
              <stop offset="100%" stopColor="#4A77A3" />
            </linearGradient>

            <linearGradient id="layer3-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2E5C8A" />
              <stop offset="100%" stopColor="#1E4369" />
            </linearGradient>

            <linearGradient id="layer4-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#142F4F" />
              <stop offset="100%" stopColor="#0B1A2C" />
            </linearGradient>
          </defs>
        </svg>

        {/* Layer 1: Background distant pale icy-blue peaks */}
        <div
          className="absolute inset-x-0 -bottom-2 w-[220%] h-full opacity-70 animate-wave-drift-1"
          style={{ filter: "url(#mountain-grain)" }}
        >
          <svg
            className="w-full h-full"
            viewBox="0 0 2880 400"
            preserveAspectRatio="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <path
              fill="url(#layer1-grad)"
              d="M0,170 C240,110 460,220 720,130 C980,40 1200,190 1440,110 C1680,30 1900,180 2160,100 C2420,20 2640,170 2880,120 L2880,400 L0,400 Z"
            />
          </svg>
        </div>

        {/* Layer 2: Mid-distance steel-blue mountain ridges */}
        <div
          className="absolute inset-x-0 -bottom-2 w-[210%] h-full opacity-85 animate-wave-drift-2"
          style={{ filter: "url(#mountain-grain)" }}
        >
          <svg
            className="w-full h-full"
            viewBox="0 0 2880 400"
            preserveAspectRatio="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <path
              fill="url(#layer2-grad)"
              d="M0,230 C220,160 440,270 700,200 C960,130 1180,240 1440,170 C1700,100 1920,220 2180,150 C2440,80 2660,200 2880,160 L2880,400 L0,400 Z"
            />
          </svg>
        </div>

        {/* Layer 3: Deep intermediate royal-navy mountains */}
        <div
          className="absolute inset-x-0 -bottom-2 w-[200%] h-full opacity-95 animate-wave-drift-3"
          style={{ filter: "url(#mountain-grain)" }}
        >
          <svg
            className="w-full h-full"
            viewBox="0 0 2880 400"
            preserveAspectRatio="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <path
              fill="url(#layer3-grad)"
              d="M0,280 C320,210 580,310 880,240 C1180,170 1340,280 1620,220 C1900,160 2120,270 2400,210 C2680,150 2790,260 2880,230 L2880,400 L0,400 Z"
            />
          </svg>
        </div>

        {/* Layer 4: Foreground prominent deep navy silhouettes */}
        <div
          className="absolute inset-x-0 -bottom-1 w-full h-[65%]"
          style={{ filter: "url(#mountain-grain)" }}
        >
          <svg
            className="w-full h-full"
            viewBox="0 0 1440 300"
            preserveAspectRatio="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <path
              fill="url(#layer4-grad)"
              d="M0,130 C200,90 380,180 580,110 C780,40 960,150 1160,80 C1320,20 1390,90 1440,70 L1440,300 L0,300 Z"
            />
          </svg>
        </div>

        {/* Interactive Elevation Cursor Indicator (Hidden on touch devices) */}
        {cursorPos.visible && (
          <div
            className="pointer-events-none absolute hidden md:block z-30 transition-transform duration-75 ease-out"
            style={{
              left: `${cursorPos.x}px`,
              top: `${cursorPos.y}px`,
              transform: "translate(-50%, -100%)",
            }}
          >
            {/* Pill tag displaying elevation */}
            <div className="flex flex-col items-center">
              <div className="flex items-center gap-1.5 rounded-full border border-white/60 bg-[#0F243D]/90 px-2.5 py-0.5 text-[11px] font-mono font-semibold tracking-wide text-white shadow-lg backdrop-blur-sm">
                <span className="h-1.5 w-1.5 rounded-full bg-[#60A5FA]" />
                <span>{cursorPos.elevation.toLocaleString()} m</span>
              </div>
              {/* Hairline pin stem and anchor dot */}
              <div className="h-4 w-[1px] bg-white/70" />
              <div className="h-2 w-2 rounded-full border border-white bg-[#0F243D] ring-2 ring-white/30" />
            </div>
          </div>
        )}
      </div>
    </footer>
  );
};
