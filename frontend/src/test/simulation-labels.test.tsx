import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { DashboardOverview } from "@/features/dashboard/DashboardOverview";
import { LoginActivityPage } from "@/features/login-activity/LoginActivityPage";
import { TrustedDevicesPage } from "@/features/trusted-devices/TrustedDevicesPage";
import { SecurityPoliciesPage } from "@/features/security-policies/SecurityPoliciesPage";
import { RiskEventsPage } from "@/features/risk-events/RiskEventsPage";
import { apiClient } from "@/services/api/client";

const routerFutureConfig = {
  v7_startTransition: true,
  v7_relativeSplatPath: true,
} as const;

vi.mock("@/features/auth/hooks/useAuth", () => ({
  useAuth: () => ({
    user: { id: "usr_mock_operator", email: "sec-ops@sentinelauth.io" },
    session: null,
    isLoading: false,
    isConfigured: true,
  }),
}));

describe("Simulation & Sample Data Labeling Verification", () => {
  it("displays 'DEMO FIXTURES ACTIVE' badge on DashboardOverview", async () => {
    vi.spyOn(apiClient, "get").mockResolvedValueOnce({
      status: "healthy",
      service: "sentinelauth-x-risk-engine",
    });

    render(
      <MemoryRouter future={routerFutureConfig}>
        <DashboardOverview />
      </MemoryRouter>
    );

    expect(await screen.findByText(/DEMO FIXTURES ACTIVE/i)).toBeInTheDocument();
    expect(await screen.findByText(/RISK ENGINE: ONLINE/i)).toBeInTheDocument();
  });

  it("displays 'SIMULATED TELEMETRY' badge on RiskEventsPage", () => {
    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    expect(screen.getByText(/SIMULATED TELEMETRY/i)).toBeInTheDocument();
  });

  it("displays 'SIMULATED AUDIT' badge on LoginActivityPage", () => {
    render(
      <MemoryRouter future={routerFutureConfig}>
        <LoginActivityPage />
      </MemoryRouter>
    );

    expect(screen.getByText(/SIMULATED AUDIT/i)).toBeInTheDocument();
  });

  it("displays 'SAMPLE ENROLLMENTS' badge on TrustedDevicesPage", () => {
    render(
      <MemoryRouter future={routerFutureConfig}>
        <TrustedDevicesPage />
      </MemoryRouter>
    );

    expect(screen.getByText(/SAMPLE ENROLLMENTS/i)).toBeInTheDocument();
  });

  it("displays 'DEFAULT TEMPLATES' badge on SecurityPoliciesPage", () => {
    render(
      <MemoryRouter future={routerFutureConfig}>
        <SecurityPoliciesPage />
      </MemoryRouter>
    );

    expect(screen.getByText(/DEFAULT TEMPLATES/i)).toBeInTheDocument();
  });
});

