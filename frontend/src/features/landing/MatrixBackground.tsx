import React, { useEffect, useRef } from "react";

/**
 * Matrix-inspired digital rain background effect using high-performance HTML5 Canvas.
 * Renders streams of binary, hex, uppercase, and cybersecurity glyphs.
 * Includes center radial vignette for high text legibility and supports reduced-motion.
 */
export const MatrixBackground: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    // Check prefers-reduced-motion
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let animationFrameId: number;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    // Characters: Binary, Hex, Technical Glyphs, Uppercase
    const glyphs = "01010101ABCDEF0123456789λπΣΩ§∆µø░▒»«√∫≈≠XYZKMNPQR";
    const fontSize = 14;
    const columns = Math.floor(width / fontSize) + 1;

    // Array holding y-position and speed for each column
    interface Stream {
      y: number;
      speed: number;
      length: number;
      chars: string[];
    }

    const streams: Stream[] = [];
    for (let i = 0; i < columns; i++) {
      streams.push({
        y: Math.random() * -100, // staggered start
        speed: prefersReducedMotion ? 0 : 0.6 + Math.random() * 0.9,
        length: 12 + Math.floor(Math.random() * 22),
        chars: Array.from({ length: 35 }, () => glyphs[Math.floor(Math.random() * glyphs.length)] || "0"),
      });
    }

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
      const newCols = Math.floor(width / fontSize) + 1;
      while (streams.length < newCols) {
        streams.push({
          y: Math.random() * -100,
          speed: prefersReducedMotion ? 0 : 0.6 + Math.random() * 0.9,
          length: 12 + Math.floor(Math.random() * 22),
          chars: Array.from({ length: 35 }, () => glyphs[Math.floor(Math.random() * glyphs.length)] || "0"),
        });
      }
    };

    window.addEventListener("resize", handleResize);

    const render = () => {
      // Semi-transparent fade trail with #050807 background
      ctx.fillStyle = "rgba(5, 8, 7, 0.16)";
      ctx.fillRect(0, 0, width, height);

      ctx.font = `${fontSize}px 'JetBrains Mono', monospace`;

      for (let i = 0; i < streams.length; i++) {
        const stream = streams[i];
        if (!stream) continue;

        const x = i * fontSize;

        for (let j = 0; j < stream.length; j++) {
          const charY = (stream.y - j) * fontSize;
          if (charY < 0 || charY > height + fontSize) continue;

          const char = stream.chars[j % stream.chars.length] || "0";

          if (j === 0) {
            // Leading character: bright neon green with subtle glow
            ctx.fillStyle = "#39FF88";
            ctx.shadowColor = "#39FF88";
            ctx.shadowBlur = 6;
          } else if (j < 4) {
            // High intensity trail
            ctx.fillStyle = "rgba(57, 255, 136, 0.85)";
            ctx.shadowBlur = 0;
          } else if (j < 12) {
            // Secondary green
            ctx.fillStyle = "rgba(22, 201, 106, 0.55)";
            ctx.shadowBlur = 0;
          } else {
            // Fading tail
            ctx.fillStyle = "rgba(12, 43, 27, 0.35)";
            ctx.shadowBlur = 0;
          }

          ctx.fillText(char, x, charY);
        }

        // Randomly mutate a character in the stream for cryptographic shimmer
        if (Math.random() < 0.05) {
          const mutIdx = Math.floor(Math.random() * stream.chars.length);
          stream.chars[mutIdx] = glyphs[Math.floor(Math.random() * glyphs.length)] || "1";
        }

        // Advance stream
        if (!prefersReducedMotion) {
          stream.y += stream.speed;
          if (stream.y * fontSize - stream.length * fontSize > height) {
            stream.y = Math.random() * -20;
            stream.speed = 0.6 + Math.random() * 0.9;
          }
        }
      }

      ctx.shadowBlur = 0;

      if (!prefersReducedMotion) {
        animationFrameId = requestAnimationFrame(render);
      }
    };

    // Initial background paint
    ctx.fillStyle = "#050807";
    ctx.fillRect(0, 0, width, height);

    render();

    return () => {
      window.removeEventListener("resize", handleResize);
      if (animationFrameId) cancelAnimationFrame(animationFrameId);
    };
  }, []);

  return (
    <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none">
      <canvas ref={canvasRef} className="block h-full w-full opacity-65" />
      {/* Central radial vignette to preserve text legibility */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(5,8,7,0.7)_0%,rgba(5,8,7,0.92)_70%,#050807_100%)]" />
      {/* Subtle top and bottom gradients */}
      <div className="absolute inset-x-0 top-0 h-32 bg-gradient-to-b from-[#050807] to-transparent opacity-80" />
      <div className="absolute inset-x-0 bottom-0 h-40 bg-gradient-to-t from-[#050807] to-transparent opacity-90" />
    </div>
  );
};
