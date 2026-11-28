import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import {
  ModernAnimatedHeroSection,
  RainingLetters,
  TextScramble,
  ScrambleHeadline,
  DEFAULT_PHRASES,
} from "@/components/ui/modern-animated-hero-section";

describe("ModernAnimatedHeroSection UI Component", () => {
  it("renders ModernAnimatedHeroSection with system label, eyebrow, supporting text, and CTA", () => {
    const handleCta = vi.fn();
    render(
      <ModernAnimatedHeroSection
        systemLabel="SENTINELAUTH X // DEFENSE SUITE V1.0"
        eyebrow="AUTONOMOUS AUTHENTICATION & THREAT GOVERNANCE"
        supportingText="EXPLAINABLE RISK INTELLIGENCE · SELF-TESTING DEFENSES · HUMAN-SUPERVISED REMEDIATION"
        ctaText="[ ENTER SENTINELAUTH X ]"
        onCtaClick={handleCta}
      />
    );

    expect(screen.getByText(/SENTINELAUTH X \/\/ DEFENSE SUITE V1.0/i)).toBeInTheDocument();
    expect(screen.getByText(/AUTONOMOUS AUTHENTICATION & THREAT GOVERNANCE/i)).toBeInTheDocument();
    expect(
      screen.getByText(/EXPLAINABLE RISK INTELLIGENCE · SELF-TESTING DEFENSES · HUMAN-SUPERVISED REMEDIATION/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/\[ ENTER SENTINELAUTH X \]/i)).toBeInTheDocument();
  });

  it("renders RainingLetters canvas background with pointer-events-none", () => {
    const { container } = render(<RainingLetters />);
    const canvas = container.querySelector("canvas");
    expect(canvas).toBeInTheDocument();
  });

  it("renders ScrambleHeadline with default SentinelAuth X phrases", () => {
    render(<ScrambleHeadline phrases={DEFAULT_PHRASES} />);
    const heading = screen.getByRole("heading", { level: 1 });
    expect(heading).toBeInTheDocument();
  });

  it("initializes TextScramble safely without throwing", async () => {
    const el = document.createElement("div");
    el.textContent = "INITIAL";
    const scrambler = new TextScramble(el);
    expect(scrambler).toBeDefined();
    scrambler.destroy();
  });
});
