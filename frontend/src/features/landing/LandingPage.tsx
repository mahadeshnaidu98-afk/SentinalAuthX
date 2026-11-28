import React, { useState } from "react";
import { ModernAnimatedHeroSection } from "@/components/ui/modern-animated-hero-section";
import { RidgelineDitherFooter } from "@/components/ui/ridgeline-dither-footer";
import { AuthTransition } from "@/features/auth/components/AuthTransition";

export const LandingPage: React.FC = () => {
  const [isTransitioning, setIsTransitioning] = useState(false);

  const handleEnterClick = () => {
    if (isTransitioning) return;
    setIsTransitioning(true);
  };

  return (
    <div className="relative min-h-screen w-full bg-[#050807] text-[#F4F7F5] selection:bg-[#39FF88]/20 selection:text-[#39FF88]">
      {/* Cinematic Transition Overlay */}
      <AuthTransition
        isActive={isTransitioning}
        onFinished={() => setIsTransitioning(false)}
      />

      {/* 1. Full-Screen 100svh Hero Section */}
      <ModernAnimatedHeroSection
        systemLabel="SENTINELAUTH X // DEFENSE SUITE V1.0"
        eyebrow="AUTONOMOUS AUTHENTICATION & THREAT GOVERNANCE"
        supportingText="EXPLAINABLE RISK INTELLIGENCE · SELF-TESTING DEFENSES · HUMAN-SUPERVISED REMEDIATION"
        ctaText="[ ENTER SENTINELAUTH X ]"
        onCtaClick={handleEnterClick}
        isTransitioning={isTransitioning}
      />

      {/* 2. Separate Footer Section (Rendered in normal document flow below the hero) */}
      <RidgelineDitherFooter />
    </div>
  );
};

export default LandingPage;
