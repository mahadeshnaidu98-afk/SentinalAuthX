import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { LandingPage } from "@/features/landing/LandingPage";
import { SignInForm } from "@/features/auth/components/SignInForm";
import { AuthGuard } from "@/features/auth/components/AuthGuard";
import { NotFoundPage } from "@/components/common/NotFoundPage";
import { Providers } from "@/app/providers";
import * as envModule from "@/lib/env";

const routerFutureConfig = {
  v7_startTransition: true,
  v7_relativeSplatPath: true,
} as const;

describe("Routing & Application Rendering", () => {
  it("renders Landing Page with Matrix-inspired hero and terminal CTA", async () => {
    render(
      <MemoryRouter initialEntries={["/"]} future={routerFutureConfig}>
        <Providers>
          <LandingPage />
        </Providers>
      </MemoryRouter>
    );

    expect(await screen.findByText(/SENTINELAUTH X \/\/ DEFENSE SUITE V1.0/i)).toBeInTheDocument();
    expect(screen.getByText(/AUTONOMOUS AUTHENTICATION & THREAT GOVERNANCE/i)).toBeInTheDocument();
    expect(screen.getByText(/Intelligent risk assessment/i)).toBeInTheDocument();
    expect(screen.getByText(/\[ ENTER SENTINELAUTH X \]/i)).toBeInTheDocument();
  });

  it("renders Sign In form with two-panel layout, android labels, and password input", async () => {
    render(
      <MemoryRouter initialEntries={["/login"]} future={routerFutureConfig}>
        <Providers>
          <SignInForm />
        </Providers>
      </MemoryRouter>
    );

    expect(await screen.findByText(/ENTER CREDENTIALS/i)).toBeInTheDocument();
    expect(screen.getByText(/BACK TO TERMINAL/i)).toBeInTheDocument();
    expect(screen.getByText(/NODE 01/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/SECURITY IDENTIFIER \(EMAIL\)/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/AUTHENTICATION KEY \(PASSWORD\)/i)).toBeInTheDocument();
    expect(screen.getByText(/\[ AUTHENTICATE SESSION \]/i)).toBeInTheDocument();
    expect(screen.getByText(/ACTIVE_DEFENSE/i)).toBeInTheDocument();
  });

  it("renders actionable configuration notice on protected route when Supabase is unconfigured", () => {
    vi.spyOn(envModule, "isSupabaseConfigured").mockReturnValue(false);

    render(
      <MemoryRouter initialEntries={["/dashboard"]} future={routerFutureConfig}>
        <Providers>
          <AuthGuard>
            <div>Protected SOC Dashboard Content</div>
          </AuthGuard>
        </Providers>
      </MemoryRouter>
    );

    expect(screen.getByText(/Supabase Credentials Required/i)).toBeInTheDocument();
    expect(screen.getByText(/VITE_SUPABASE_URL/i)).toBeInTheDocument();
    expect(screen.queryByText(/Protected SOC Dashboard Content/i)).not.toBeInTheDocument();
  });

  it("renders NotFoundPage for unknown routes", () => {
    render(
      <MemoryRouter initialEntries={["/non-existent-route"]} future={routerFutureConfig}>
        <Routes>
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.getByText(/404 — Access Route Not Found/i)).toBeInTheDocument();
  });
});
