import React, { useEffect, useRef, useState } from "react";
import { Terminal } from "lucide-react";

/**
 * High-performance falling alphanumeric characters animation for cybersecurity hero background.
 * Uses HTML5 Canvas to eliminate 60fps DOM thrashing, supports reduced motion,
 * dynamically scales down particle density on mobile devices, and cleans up all resources on unmount.
 */
export const RainingLetters: React.FC<{ className?: string }> = ({ className }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let animationFrameId: number;
    const rect = canvas.getBoundingClientRect();
    let width = (canvas.width = rect.width || window.innerWidth);
    let height = (canvas.height = rect.height || window.innerHeight);

    // Alphanumeric characters, technical glyphs, and cybersecurity hex tokens
    const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ010101#@$%&*<>+-=/\\|{}[]~_λπΣΩ§∆µø";
    
    // Scale column spacing for responsive performance (wider spacing on mobile reduces count)
    const isMobile = width < 768;
    const fontSize = isMobile ? 18 : 15;
    const columns = Math.floor(width / fontSize) + 1;

    interface Stream {
      y: number;
      speed: number;
      length: number;
      chars: string[];
      highlightTimer: number;
    }

    const initStreams = (count: number): Stream[] => {
      const streams: Stream[] = [];
      for (let i = 0; i < count; i++) {
        const streamLength = isMobile ? 10 + Math.floor(Math.random() * 15) : 14 + Math.floor(Math.random() * 26);
        streams.push({
          y: Math.random() * -80,
          speed: prefersReducedMotion ? 0 : isMobile ? 0.45 + Math.random() * 0.7 : 0.6 + Math.random() * 0.95,
          length: streamLength,
          chars: Array.from({ length: 40 }, () => chars[Math.floor(Math.random() * chars.length)] || "0"),
          highlightTimer: Math.floor(Math.random() * 100),
        });
      }
      return streams;
    };

    let streams = initStreams(columns);

    const handleResize = () => {
      if (!canvas) return;
      const r = canvas.getBoundingClientRect();
      width = canvas.width = r.width || window.innerWidth;
      height = canvas.height = r.height || window.innerHeight;
      const newCols = Math.floor(width / fontSize) + 1;
      if (newCols > streams.length) {
        streams = [...streams, ...initStreams(newCols - streams.length)];
      } else {
        streams = streams.slice(0, newCols);
      }
    };

    window.addEventListener("resize", handleResize);

    const render = () => {
      // Semi-transparent fade trail creating the smooth falling rain persistence
      ctx.fillStyle = "rgba(5, 8, 7, 0.17)";
      ctx.fillRect(0, 0, width, height);

      ctx.font = `${fontSize}px 'JetBrains Mono', monospace`;

      for (let i = 0; i < streams.length; i++) {
        const stream = streams[i];
        if (!stream) continue;

        const x = i * fontSize;
        stream.highlightTimer++;

        for (let j = 0; j < stream.length; j++) {
          const charY = (stream.y - j) * fontSize;
          if (charY < 0 || charY > height + fontSize) continue;

          const char = stream.chars[j % stream.chars.length] || "0";

          // Leading character or randomized green highlight
          const isRandomHighlight = (stream.highlightTimer + j) % 73 === 0;

          if (j === 0 || isRandomHighlight) {
            ctx.fillStyle = "#39FF88";
            ctx.shadowColor = "#39FF88";
            ctx.shadowBlur = 8;
          } else if (j < 3) {
            ctx.fillStyle = "rgba(57, 255, 136, 0.9)";
            ctx.shadowBlur = 0;
          } else if (j < 8) {
            ctx.fillStyle = "rgba(22, 201, 106, 0.6)";
            ctx.shadowBlur = 0;
          } else {
            ctx.fillStyle = "rgba(14, 58, 36, 0.35)";
            ctx.shadowBlur = 0;
          }

          ctx.fillText(char, x, charY);
        }

        // Randomly mutate a character in the stream for cryptographic shimmer
        if (Math.random() < 0.04) {
          const mutIdx = Math.floor(Math.random() * stream.chars.length);
          stream.chars[mutIdx] = chars[Math.floor(Math.random() * chars.length)] || "1";
        }

        // Advance stream
        if (!prefersReducedMotion) {
          stream.y += stream.speed;
          if (stream.y * fontSize - stream.length * fontSize > height) {
            stream.y = Math.random() * -20;
            stream.speed = isMobile ? 0.45 + Math.random() * 0.7 : 0.6 + Math.random() * 0.95;
          }
        }
      }

      ctx.shadowBlur = 0;

      if (!prefersReducedMotion) {
        animationFrameId = requestAnimationFrame(render);
      }
    };

    // Initial clear
    ctx.fillStyle = "#050807";
    ctx.fillRect(0, 0, width, height);

    render();

    return () => {
      window.removeEventListener("resize", handleResize);
      if (animationFrameId) cancelAnimationFrame(animationFrameId);
    };
  }, []);

  return (
    <div
      className={`pointer-events-none absolute inset-0 z-0 overflow-hidden select-none ${
        className || ""
      }`}
      aria-hidden="true"
    >
      <canvas ref={canvasRef} className="block h-full w-full opacity-65" />
      {/* Central radial vignette to guarantee text legibility */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(5,8,7,0.72)_0%,rgba(5,8,7,0.92)_70%,#050807_100%)]" />
      {/* Subtle top and bottom blend gradients */}
      <div className="absolute inset-x-0 top-0 h-32 bg-gradient-to-b from-[#050807] to-transparent opacity-80" />
      <div className="absolute inset-x-0 bottom-0 h-40 bg-gradient-to-t from-[#050807] to-transparent opacity-90" />
    </div>
  );
};

/**
 * TextScramble class implementation adapting the classic terminal character scrambling algorithm.
 * Guarantees safe string construction without innerHTML injection.
 */
export class TextScramble {
  el: HTMLElement | null = null;
  chars = "!<>-_\\/[]{}—=+*^?#________0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  queue: Array<{
    from: string;
    to: string;
    start: number;
    end: number;
    char: string;
  }> = [];
  frame = 0;
  frameRequest: number | null = null;
  resolve: (() => void) | null = null;

  constructor(el?: HTMLElement | null) {
    if (el) this.el = el;
  }

  setText(newText: string): Promise<void> {
    const oldText = this.el?.textContent || "";
    const length = Math.max(oldText.length, newText.length);
    const promise = new Promise<void>((resolve) => {
      this.resolve = resolve;
    });
    this.queue = [];

    for (let i = 0; i < length; i++) {
      const from = oldText[i] || "";
      const to = newText[i] || "";
      const start = Math.floor(Math.random() * 20);
      const end = start + Math.floor(Math.random() * 20);
      this.queue.push({ from, to, start, end, char: "" });
    }

    if (this.frameRequest) {
      cancelAnimationFrame(this.frameRequest);
    }
    this.frame = 0;
    this.update();
    return promise;
  }

  update = () => {
    let output = "";
    let complete = 0;

    for (let i = 0, n = this.queue.length; i < n; i++) {
      const item = this.queue[i]!;
      const { from, to, start, end } = item;
      let { char } = item;

      if (this.frame >= end) {
        complete++;
        output += to;
      } else if (this.frame >= start) {
        if (!char || Math.random() < 0.28) {
          char = this.chars[Math.floor(Math.random() * this.chars.length)] || "#";
          item.char = char;
        }
        output += char;
      } else {
        output += from;
      }
    }

    if (this.el) {
      this.el.textContent = output;
    }

    if (complete === this.queue.length) {
      if (this.resolve) this.resolve();
    } else {
      this.frameRequest = requestAnimationFrame(this.update);
      this.frame++;
    }
  };

  destroy() {
    if (this.frameRequest) {
      cancelAnimationFrame(this.frameRequest);
      this.frameRequest = null;
    }
    this.resolve = null;
  }
}

/**
 * Accessible React component for the scrambled terminal headline.
 * Displays the 4 SentinelAuth X phrases with typewriter/scramble transition,
 * neon green cursor, layout shift prevention, and reduced-motion fallback.
 */
export const DEFAULT_PHRASES = [
  "SENTINELAUTH X",
  "DETECT. DEFEND. ADAPT.",
  "EXPLAINABLE CYBER DEFENSE",
  "TRUST NOTHING. VERIFY EVERYTHING.",
];

export interface ScrambleHeadlineProps {
  phrases?: string[];
  interval?: number;
  className?: string;
}

export const ScrambleHeadline: React.FC<ScrambleHeadlineProps> = ({
  phrases = DEFAULT_PHRASES,
  interval = 2800,
  className,
}) => {
  const [displayText, setDisplayText] = useState(phrases[0] || "");
  const [phraseIndex, setPhraseIndex] = useState(0);
  const headlineRef = useRef<HTMLHeadingElement | null>(null);
  const currentTextRef = useRef(displayText);

  useEffect(() => {
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion) {
      const phrase = phrases[phraseIndex] || "";
      setDisplayText(phrase);
      currentTextRef.current = phrase;
      const timer = setTimeout(() => {
        setPhraseIndex((prev) => (prev + 1) % phrases.length);
      }, interval + 1000);
      return () => clearTimeout(timer);
    }

    let isCancelled = false;
    let pauseTimer: NodeJS.Timeout;
    const scrambler = new TextScramble();

    const targetPhrase = phrases[phraseIndex] || phrases[0]!;

    // Custom hook-level scrambler directly mutating state for React purity
    const oldText = currentTextRef.current;
    const length = Math.max(oldText.length, targetPhrase.length);
    const queue: Array<{
      from: string;
      to: string;
      start: number;
      end: number;
      char: string;
    }> = [];

    for (let i = 0; i < length; i++) {
      const from = oldText[i] || "";
      const to = targetPhrase[i] || "";
      const start = Math.floor(Math.random() * 15);
      const end = start + Math.floor(Math.random() * 15);
      queue.push({ from, to, start, end, char: "" });
    }

    let frame = 0;
    let animId: number;

    const tick = () => {
      if (isCancelled) return;
      let output = "";
      let complete = 0;

      for (let i = 0; i < queue.length; i++) {
        const item = queue[i]!;
        if (frame >= item.end) {
          complete++;
          output += item.to;
        } else if (frame >= item.start) {
          if (!item.char || Math.random() < 0.28) {
            item.char = "!<>-_\\/[]{}—=+*^?#________0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[
              Math.floor(Math.random() * 60)
            ] || "#";
          }
          output += item.char;
        } else {
          output += item.from;
        }
      }

      if (complete === queue.length) {
        setDisplayText(targetPhrase);
        currentTextRef.current = targetPhrase;
        pauseTimer = setTimeout(() => {
          if (!isCancelled) {
            setPhraseIndex((prev) => (prev + 1) % phrases.length);
          }
        }, interval);
      } else {
        setDisplayText(output);
        currentTextRef.current = output;
        frame++;
        animId = requestAnimationFrame(tick);
      }
    };

    animId = requestAnimationFrame(tick);

    return () => {
      isCancelled = true;
      scrambler.destroy();
      cancelAnimationFrame(animId);
      clearTimeout(pauseTimer);
    };
  }, [phraseIndex, phrases, interval]);

  return (
    <div
      className={`relative inline-flex min-h-[4rem] items-center justify-center font-mono tracking-tight sm:min-h-[5.5rem] md:min-h-[6.5rem] ${
        className || ""
      }`}
      aria-live="polite"
    >
      <h1
        ref={headlineRef}
        aria-label={phrases[phraseIndex] || DEFAULT_PHRASES[0]}
        className="text-white font-mono font-black text-3xl sm:text-5xl md:text-6xl tracking-tight drop-shadow-[0_0_24px_rgba(57,255,136,0.3)] select-none text-center max-w-4xl px-2 leading-tight"
      >
        <span>{displayText}</span>
        <span
          className="ml-2 inline-block h-[0.8em] w-1.5 sm:w-2 bg-[#39FF88] shadow-[0_0_12px_#39FF88] animate-cursor-blink align-baseline"
          aria-hidden="true"
        />
      </h1>
    </div>
  );
};

export interface ModernAnimatedHeroSectionProps {
  systemLabel?: string;
  eyebrow?: string;
  supportingText?: string;
  ctaText?: string;
  onCtaClick?: () => void;
  isTransitioning?: boolean;
  phrases?: string[];
  className?: string;
  children?: React.ReactNode;
}

/**
 * ModernAnimatedHeroSection component integrating the animated alphanumeric digital rain,
 * scrambled cybersecurity headline, system identifier, and SentinelAuth X call-to-action.
 */
export const ModernAnimatedHeroSection: React.FC<ModernAnimatedHeroSectionProps> = ({
  systemLabel = "SENTINELAUTH X // DEFENSE SUITE V1.0",
  eyebrow = "AUTONOMOUS AUTHENTICATION & THREAT GOVERNANCE",
  supportingText = "EXPLAINABLE RISK INTELLIGENCE · SELF-TESTING DEFENSES · HUMAN-SUPERVISED REMEDIATION",
  ctaText = "[ ENTER SENTINELAUTH X ]",
  onCtaClick,
  isTransitioning = false,
  phrases = DEFAULT_PHRASES,
  className,
  children,
}) => {
  return (
    <section
      className={`relative flex min-h-screen min-h-[100svh] w-full flex-col justify-between overflow-hidden bg-[#050807] text-[#F4F7F5] ${
        className || ""
      }`}
    >
      {/* High-Performance Canvas Alphanumeric Matrix Rain */}
      <RainingLetters />

      {/* Top Header / System Label Bar */}
      <header className="relative z-10 flex w-full items-center justify-between px-6 py-6 sm:px-10 lg:px-16">
        <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-[#16C96A]">
          <span className="h-2 w-2 rounded-sm bg-[#39FF88] shadow-[0_0_8px_#39FF88]" />
          <span>[ {systemLabel} ]</span>
        </div>

        <div className="hidden sm:flex items-center gap-2 font-mono text-[11px] text-[#64736A]">
          <span className="h-2 w-2 rounded-full bg-[#39FF88] animate-pulse" />
          <span>ADAPTIVE ZERO-TRUST ACTIVE</span>
        </div>
      </header>

      {/* Central Hero Content */}
      <main className="relative z-10 flex flex-1 flex-col items-center justify-center px-4 py-12 text-center sm:px-6">
        <div className="mx-auto flex max-w-5xl flex-col items-center">
          {/* Eyebrow */}
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-[#16C96A]/25 bg-[#0C1410]/80 px-4 py-1.5 font-mono text-xs font-semibold uppercase tracking-widest text-[#39FF88] shadow-[0_0_15px_rgba(57,255,136,0.15)] backdrop-blur-md">
            <Terminal className="h-3.5 w-3.5 text-[#39FF88]" />
            <span>{eyebrow}</span>
          </div>

          {/* Scrambled Headline */}
          <div className="mt-2 mb-4 w-full">
            <ScrambleHeadline phrases={phrases} />
          </div>

          {/* Supporting Text */}
          <p className="mt-3 max-w-3xl text-sm font-mono tracking-wide text-[#9AA8A0] sm:text-base leading-relaxed">
            {supportingText}
          </p>

          <p className="mt-2 text-xs text-[#64736A] font-sans">
            Intelligent risk assessment. Adaptive verification. Explainable security.
          </p>

          {/* Terminal Outlined CTA Button */}
          <div className="mt-10">
            <button
              type="button"
              onClick={onCtaClick}
              disabled={isTransitioning}
              className="group relative inline-flex items-center justify-center overflow-hidden rounded-md border border-[#39FF88]/70 bg-transparent px-8 py-3.5 font-mono text-sm font-bold uppercase tracking-wider text-[#39FF88] shadow-[0_0_20px_rgba(57,255,136,0.15)] transition-all duration-300 hover:border-[#39FF88] hover:bg-[#39FF88]/10 hover:shadow-[0_0_30px_rgba(57,255,136,0.4)] focus:outline-none focus:ring-2 focus:ring-[#39FF88] focus:ring-offset-2 focus:ring-offset-[#050807] disabled:pointer-events-none disabled:opacity-50"
            >
              <span className="relative z-10 flex items-center gap-2">
                <span>{ctaText}</span>
              </span>
              <span className="absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-[#39FF88]/15 to-transparent transition-transform duration-700 group-hover:translate-x-full" />
            </button>
          </div>
        </div>

        {children}
      </main>
    </section>
  );
};

export default ModernAnimatedHeroSection;
