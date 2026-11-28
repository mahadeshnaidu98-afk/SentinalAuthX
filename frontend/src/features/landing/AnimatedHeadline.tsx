import React, { useState, useEffect } from "react";

const PHRASES = [
  "SENTINELAUTH X",
  "DETECT. DEFEND. ADAPT.",
  "EXPLAINABLE CYBER DEFENSE",
  "TRUST NOTHING. VERIFY EVERYTHING.",
];

interface AnimatedHeadlineProps {
  className?: string;
}

export const AnimatedHeadline: React.FC<AnimatedHeadlineProps> = ({ className }) => {
  const [phraseIndex, setPhraseIndex] = useState(0);
  const [displayText, setDisplayText] = useState("");
  const [isDeleting, setIsDeleting] = useState(false);

  useEffect(() => {
    // Check reduced motion
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion) {
      setDisplayText(PHRASES[phraseIndex] || PHRASES[0]!);
      return;
    }

    const currentPhrase = PHRASES[phraseIndex] || PHRASES[0]!;
    let timeout: NodeJS.Timeout;

    if (!isDeleting) {
      // Typing characters
      if (displayText.length < currentPhrase.length) {
        timeout = setTimeout(() => {
          setDisplayText(currentPhrase.slice(0, displayText.length + 1));
        }, 65 + Math.random() * 30); // natural keystroke variation
      } else {
        // Pause at full phrase
        timeout = setTimeout(() => {
          setIsDeleting(true);
        }, 2400);
      }
    } else {
      // Deleting characters
      if (displayText.length > 0) {
        timeout = setTimeout(() => {
          setDisplayText(displayText.slice(0, -1));
        }, 32);
      } else {
        // Move to next phrase
        setIsDeleting(false);
        setPhraseIndex((prev) => (prev + 1) % PHRASES.length);
      }
    }

    return () => clearTimeout(timeout);
  }, [displayText, isDeleting, phraseIndex]);

  return (
    <div
      className={`relative inline-flex min-h-[3.5rem] items-center justify-center font-mono tracking-tight sm:min-h-[4.5rem] md:min-h-[5.5rem] ${className || ""}`}
      aria-label={PHRASES[phraseIndex]}
    >
      <span className="bg-gradient-to-r from-[#F4F7F5] via-[#39FF88] to-[#16C96A] bg-clip-text text-3xl font-black text-transparent sm:text-5xl md:text-6xl drop-shadow-[0_0_20px_rgba(57,255,136,0.3)]">
        {displayText}
      </span>
      {/* Thin glowing green cursor */}
      <span
        className="ml-1 inline-block h-8 w-1 bg-[#39FF88] shadow-[0_0_10px_#39FF88] sm:h-12 sm:w-1.5 animate-cursor-blink align-middle"
        aria-hidden="true"
      />
    </div>
  );
};
