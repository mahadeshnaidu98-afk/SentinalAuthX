import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RiskEventsPage } from "@/features/risk-events/RiskEventsPage";
import { apiClient } from "@/services/api/client";
import { MemoryRouter } from "react-router-dom";

const routerFutureConfig = {
  v7_startTransition: true,
  v7_relativeSplatPath: true,
} as const;

vi.mock("@/features/auth/hooks/useAuth", () => ({
  useAuth: () => ({
    user: { id: "usr_operator_audit", email: "sec-operator@sentinelauth.io" },
    session: null,
    isLoading: false,
    isConfigured: true,
  }),
}));

describe("RiskEventsPage — Audit Details Modal & Enforcement Tests", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("opens the audit modal when clicking Audit button and displays full event context", async () => {
    const user = userEvent.setup();

    const mockAuditDetail = {
      id: "evt-001",
      eventId: "evt-001",
      timestamp: "2026-10-27T10:15:00.000Z",
      userId: "usr-12345",
      userEmail: "alex.mercer@apexglobal.io",
      organizationId: "org-alpha-99",
      ipAddress: "198.51.100.42",
      location: { city: "Frankfurt", country: "DE", countryCode: "DE" },
      device: { browser: "Firefox 120", os: "Linux", deviceType: "desktop" },
      status: "FLAGGED",
      decision: "FLAGGED",
      riskScore: 80,
      severity: "high" as const,
      recommendedAction: "FLAG_FOR_REVIEW" as const,
      enforcedAction: "FLAG_FOR_REVIEW" as const,
      triggeredFactors: [
        {
          id: "FACTOR-IP-VPN-COMMERCIAL",
          name: "Commercial VPN Exit Node",
          description: "Traffic originating from known commercial VPN subnet",
          impactScore: 35,
          category: "IP_REPUTATION" as const,
        },
      ],
      triggeredReasons: ["Commercial VPN subnet identified"],
      explanation: "Aegis Zero-Trust detected commercial VPN. Access restricted.",
      resolved: false,
      isSimulated: false,
      auditLogs: [
        {
          id: "aud-9988",
          action: "LOGIN_FLAGGED",
          resourceType: "login_event",
          actorId: "usr-12345",
          details: { risk_score: 80, policy: "RESTRICTED" },
          timestamp: "2026-10-27T10:15:01.000Z",
        },
      ],
      alerts: [],
    };

    vi.spyOn(apiClient, "get").mockImplementation((url: string) => {
      if (url.includes("/api/v1/risk/events/")) {
        return Promise.resolve(mockAuditDetail);
      }
      return Promise.resolve({ items: [], total: 0 });
    });

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Find Audit button for evt-001
    const auditButtons = await screen.findAllByRole("button", { name: /audit/i });
    expect(auditButtons.length).toBeGreaterThan(0);
    await user.click(auditButtons[0]!);

    // Verify modal is displayed
    const modal = await screen.findByTestId("audit-detail-modal");
    expect(modal).toBeInTheDocument();

    const modalQueries = within(modal);
    expect(modalQueries.getByText(/Event Audit:/i)).toBeInTheDocument();
    expect(modalQueries.getByText(/GENUINE AUTHENTICATION/i)).toBeInTheDocument();
    expect(modalQueries.getByText("alex.mercer@apexglobal.io")).toBeInTheDocument();
    expect(modalQueries.getAllByText(/198.51.100.42/).length).toBeGreaterThanOrEqual(1);
    expect(modalQueries.getByText("Commercial VPN Exit Node")).toBeInTheDocument();
    expect(modalQueries.getByText("LOGIN_FLAGGED")).toBeInTheDocument();

    // Close modal
    const closeButton = modalQueries.getByRole("button", { name: /Close Audit Trail/i });
    await user.click(closeButton);

    await waitFor(() => {
      expect(screen.queryByTestId("audit-detail-modal")).not.toBeInTheDocument();
    });
  });

  it("displays proper empty state when no immutable audit logs exist", async () => {
    const user = userEvent.setup();

    const mockEmptyAudit = {
      id: "evt-clean-01",
      eventId: "evt-clean-01",
      timestamp: "2026-10-27T08:00:00.000Z",
      userEmail: "clean.user@sentinelauth.io",
      ipAddress: "192.168.1.100",
      location: { city: "Seoul", country: "KR" },
      device: { browser: "Chrome 122", os: "Windows 11", deviceType: "desktop" },
      status: "SUCCESS",
      decision: "SUCCESS",
      riskScore: 10,
      severity: "low" as const,
      recommendedAction: "ALLOW" as const,
      enforcedAction: "ALLOW" as const,
      triggeredFactors: [],
      triggeredReasons: [],
      explanation: "Nominal baseline authentication.",
      resolved: true,
      isSimulated: true,
      auditLogs: [],
      alerts: [],
    };

    vi.spyOn(apiClient, "get").mockImplementation((url: string) => {
      if (url.includes("/api/v1/risk/events/")) {
        return Promise.resolve(mockEmptyAudit);
      }
      return Promise.resolve({ items: [], total: 0 });
    });

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    const auditButtons = await screen.findAllByRole("button", { name: /audit/i });
    expect(auditButtons.length).toBeGreaterThan(0);
    await user.click(auditButtons[0]!);

    const modal = await screen.findByTestId("audit-detail-modal");
    const modalQueries = within(modal);

    expect(modalQueries.getByText(/SIMULATED TELEMETRY/i)).toBeInTheDocument();
    expect(modalQueries.getByText(/No audit-log records found for this event/i)).toBeInTheDocument();
  });
});
