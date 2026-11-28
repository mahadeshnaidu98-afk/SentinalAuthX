import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RiskEventsPage } from "@/features/risk-events/RiskEventsPage";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";
import { MemoryRouter } from "react-router-dom";

const routerFutureConfig = {
  v7_startTransition: true,
  v7_relativeSplatPath: true,
} as const;

// Mock useAuth to provide an active operator session
vi.mock("@/features/auth/hooks/useAuth", () => ({
  useAuth: () => ({
    user: { id: "usr_operator_test", email: "sec-operator@sentinelauth.io" },
    session: null,
    isLoading: false,
    isConfigured: true,
  }),
}));

describe("RiskEventsPage — Live Risk Evaluation Integration", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("submits low-risk scenario and displays exact riskScore (10), severity (low), and action (ALLOW)", async () => {
    const user = userEvent.setup();

    const lowRiskResponse = {
      riskScore: 10,
      severity: "low" as const,
      recommendedAction: "ALLOW" as const,
      triggeredFactors: [],
      triggeredReasons: [],
      evaluatedAt: "2026-10-27T18:00:00.000Z",
      isDevelopmentEngine: true,
      explanation: "Development Risk Engine evaluated 0 anomalous signals. Base score: 10, Total penalty: 0. Recommended access posture: ALLOW.",
    };

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce(lowRiskResponse);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Initial table count
    const initialRows = screen.getAllByRole("row");

    // Click the evaluate button for default Scenario A (low risk)
    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    expect(evaluateButton).toBeInTheDocument();
    await user.click(evaluateButton);

    // Verify apiClient.post was called with low risk scenario payload
    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        API_ENDPOINTS.RISK_EVALUATE,
        expect.objectContaining({
          userEmail: "sec-operator@sentinelauth.io",
          ipAddress: "192.168.1.100",
          isKnownDevice: true,
          isVpnOrTor: false,
          failedAttempts: 0,
        })
      );
    });

    // Verify UI displays exact score, severity, recommendedAction, and explanation in the decision banner
    const banner = await screen.findByTestId("live-evaluation-banner");
    const bannerQueries = within(banner);

    expect(bannerQueries.getByText(/LATEST ENGINE DECISION:/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/LOW RISK/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/\(10\)/)).toBeInTheDocument();
    expect(bannerQueries.getByText(/ACTION: ALLOW/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/✓ FASTAPI EVALUATION NOMINAL/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(lowRiskResponse.explanation)).toBeInTheDocument();

    // Verify table updated with new row without page refresh
    const updatedRows = screen.getAllByRole("row");
    expect(updatedRows.length).toBe(initialRows.length + 1);

    // Verify newly prepended row (the first row in the tbody)
    const prependedRow = updatedRows[1]!; // index 0 is the thead header row
    const rowQueries = within(prependedRow);
    expect(rowQueries.getByText("sec-operator@sentinelauth.io")).toBeInTheDocument();
    expect(rowQueries.getByText("192.168.1.100")).toBeInTheDocument();
    expect(rowQueries.getByText("Seoul, KR")).toBeInTheDocument();
    expect(rowQueries.getByText(/LOW RISK/i)).toBeInTheDocument();
    expect(rowQueries.getByText(/\(10\)/)).toBeInTheDocument();
    expect(rowQueries.getByText("ALLOW")).toBeInTheDocument();
    expect(rowQueries.getByText("Resolved")).toBeInTheDocument();
  });

  it("submits high-risk scenario and displays exact riskScore (100), severity (critical), and action (BLOCK)", async () => {
    const user = userEvent.setup();

    const highRiskResponse = {
      riskScore: 100,
      severity: "critical" as const,
      recommendedAction: "BLOCK" as const,
      triggeredFactors: [
        {
          id: "FACTOR-IP-VPN",
          name: "Anonymization Proxy / VPN Detected",
          description: "Client IP belongs to a known commercial VPN exit node or Tor relay",
          impactScore: 35,
          category: "IP_REPUTATION" as const,
        },
        {
          id: "FACTOR-DEV-UNRECOGNIZED",
          name: "Unrecognized Hardware Identity",
          description: "Hardware biometric token or device certificate has not been previously enrolled",
          impactScore: 20,
          category: "DEVICE_FINGERPRINT" as const,
        },
        {
          id: "FACTOR-VEL-FAILURES",
          name: "Consecutive Authentication Failures",
          description: "3 failed login attempts recorded within the evaluation window",
          impactScore: 45,
          category: "VELOCITY" as const,
        },
        {
          id: "FACTOR-GEO-ANOMALY",
          name: "High-Risk Geographical Origin",
          description: "Originating country (KP) is outside standard operational baseline",
          impactScore: 25,
          category: "GEO_ANOMALY" as const,
        },
      ],
      triggeredReasons: [
        "Connection routed through anonymizing proxy or VPN exit node",
        "Unrecognized browser fingerprint or hardware device",
        "3 prior failed authentication attempts in evaluation cycle",
        "Originating country KP flagged as anomalous",
      ],
      evaluatedAt: "2026-10-27T18:05:00.000Z",
      isDevelopmentEngine: true,
      explanation: "Development Risk Engine evaluated 4 anomalous signals. Base score: 10, Total penalty: 90. Recommended access posture: BLOCK.",
    };

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce(highRiskResponse);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Initial table count
    const initialRows = screen.getAllByRole("row");

    // Select Scenario D: Anonymized Tor + Geo Anomaly
    const scenarioButton = screen.getByRole("button", { name: /Scenario D: Anonymized Tor/i });
    await user.click(scenarioButton);

    // Click evaluate
    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    // Verify post arguments
    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        API_ENDPOINTS.RISK_EVALUATE,
        expect.objectContaining({
          ipAddress: "10.99.1.5",
          isVpnOrTor: true,
          failedAttempts: 3,
        })
      );
    });

    // Verify exact score, critical severity badge, and BLOCK action in the decision banner
    const banner = await screen.findByTestId("live-evaluation-banner");
    const bannerQueries = within(banner);

    expect(bannerQueries.getByText(/LATEST ENGINE DECISION:/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/CRITICAL/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/\(100\)/)).toBeInTheDocument();
    expect(bannerQueries.getByText(/ACTION: BLOCK/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(highRiskResponse.explanation)).toBeInTheDocument();

    // Verify triggered factor cards and penalty increments
    expect(bannerQueries.getByText("Anonymization Proxy / VPN Detected")).toBeInTheDocument();
    expect(bannerQueries.getByText("+35")).toBeInTheDocument();
    expect(bannerQueries.getByText("High-Risk Geographical Origin")).toBeInTheDocument();
    expect(bannerQueries.getByText("+25")).toBeInTheDocument();

    // Verify new table row prepended without page refresh
    const updatedRows = screen.getAllByRole("row");
    expect(updatedRows.length).toBe(initialRows.length + 1);

    const prependedRow = updatedRows[1]!;
    const rowQueries = within(prependedRow);
    expect(rowQueries.getByText("10.99.1.5")).toBeInTheDocument();
    expect(rowQueries.getByText("Unknown, KP")).toBeInTheDocument();
    expect(rowQueries.getByText(/CRITICAL/i)).toBeInTheDocument();
    expect(rowQueries.getByText(/\(100\)/)).toBeInTheDocument();
    expect(rowQueries.getByText("BLOCK")).toBeInTheDocument();
    expect(rowQueries.getByText("Audit")).toBeInTheDocument();
  });

  it("renders loading state with disabled button and spinner while API call is inflight", async () => {
    const user = userEvent.setup();

    let resolvePromise!: (value: unknown) => void;
    const pendingPromise = new Promise((resolve) => {
      resolvePromise = resolve;
    });

    vi.spyOn(apiClient, "post").mockReturnValueOnce(pendingPromise as Promise<never>);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    // Button should now be disabled and show loading indicator
    expect(evaluateButton).toBeDisabled();
    expect(screen.getByText(/EVALUATING VIA FASTAPI.../i)).toBeInTheDocument();

    // Resolve promise
    resolvePromise!({
      riskScore: 20,
      severity: "low",
      recommendedAction: "ALLOW",
      triggeredFactors: [],
      triggeredReasons: [],
      evaluatedAt: "2026-10-27T18:10:00.000Z",
      isDevelopmentEngine: true,
      explanation: "Nominal evaluation completed.",
    });

    // Button should return to normal enabled state
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i })).not.toBeDisabled();
    });
  });

  it("handles backend API failure gracefully and displays explicit error notification", async () => {
    const user = userEvent.setup();

    vi.spyOn(apiClient, "post").mockRejectedValueOnce(
      new Error("Network connection failure: connect ECONNREFUSED 127.0.0.1:8000")
    );

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    const initialRows = screen.getAllByRole("row");
    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    // Verify error notification is displayed
    expect(await screen.findByText(/Backend Communication Failed:/i)).toBeInTheDocument();
    expect(screen.getByText(/Network connection failure: connect ECONNREFUSED 127.0.0.1:8000/i)).toBeInTheDocument();
    expect(screen.getByText(/Ensure FastAPI is active on http:\/\/127.0.0.1:8000/i)).toBeInTheDocument();

    // Verify button is re-enabled
    expect(evaluateButton).not.toBeDisabled();

    // Verify table was not modified
    const currentRows = screen.getAllByRole("row");
    expect(currentRows.length).toBe(initialRows.length);
  });

  it("routes Scenario G (Unfamiliar Location) to DEMO_RUN_SCENARIO and renders unfamiliar geo factor", async () => {
    const user = userEvent.setup();

    const unfamiliarLocationResponse = {
      eventId: "EVT-DEMO-UNFAMILIAR",
      status: "FLAGGED",
      riskScore: 55,
      severity: "medium" as const,
      recommendedAction: "STEP_UP_CHALLENGE" as const,
      triggeredFactors: [
        {
          id: "FACTOR-GEO-UNFAMILIAR",
          name: "Unfamiliar Geographical Origin",
          description: "First authentication observed from AU (Sydney) for this identity",
          impactScore: 25,
          category: "GEO_ANOMALY" as const,
        },
        {
          id: "FACTOR-DEV-UNRECOGNIZED",
          name: "Unrecognized Hardware Identity",
          description: "Hardware biometric token or device certificate has not been previously enrolled",
          impactScore: 20,
          category: "DEVICE_FINGERPRINT" as const,
        },
      ],
      triggeredReasons: [
        "Authentication originating from unfamiliar country: AU",
        "Unrecognized browser fingerprint or hardware device",
      ],
      evaluatedAt: "2026-10-27T18:20:00.000Z",
      isSimulated: true,
      explanation: "Aegis Zero-Trust Risk Engine evaluated 2 security signal(s). Recommended posture: STEP_UP_CHALLENGE.",
    };

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce(unfamiliarLocationResponse);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Select Scenario G
    const scenarioGButton = screen.getByRole("button", { name: /Scenario G: Aegis Unfamiliar Location/i });
    await user.click(scenarioGButton);

    // Verify endpoint label updates to DEMO_RUN_SCENARIO
    expect(screen.getByText(new RegExp(`ENDPOINT: POST ${API_ENDPOINTS.DEMO_RUN_SCENARIO}`, "i"))).toBeInTheDocument();

    // Click evaluate
    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    // Verify apiClient.post was called with DEMO_RUN_SCENARIO and unfamiliar_location scenarioId
    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        API_ENDPOINTS.DEMO_RUN_SCENARIO,
        {
          scenarioId: "unfamiliar_location",
          userEmail: "sec-operator@sentinelauth.io",
        }
      );
    });

    // Verify UI decision banner displays expected score (55), medium severity, STEP_UP_CHALLENGE action, and SIMULATED badge
    const banner = await screen.findByTestId("live-evaluation-banner");
    const bannerQueries = within(banner);

    expect(bannerQueries.getByText(/ELEVATED/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/\(55\)/)).toBeInTheDocument();
    expect(bannerQueries.getByText(/ACTION: STEP_UP_CHALLENGE/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/SIMULATED/i)).toBeInTheDocument();
    expect(bannerQueries.getByText("Unfamiliar Geographical Origin")).toBeInTheDocument();
    expect(bannerQueries.getByText("+25")).toBeInTheDocument();
    expect(bannerQueries.getByText("Unrecognized Hardware Identity")).toBeInTheDocument();
  });

  it("routes Scenario E (Impossible Travel) to DEMO_RUN_SCENARIO and renders impossible travel factor", async () => {
    const user = userEvent.setup();

    const impossibleTravelResponse = {
      eventId: "EVT-DEMO-TRAVEL",
      status: "FLAGGED",
      riskScore: 100,
      severity: "critical" as const,
      recommendedAction: "BLOCK" as const,
      triggeredFactors: [
        {
          id: "FACTOR-GEO-IMPOSSIBLE-TRAVEL",
          name: "Impossible Travel Anomaly",
          description: "Physical displacement anomaly: traversed 10,850 km in 5.0 min exceeding velocity threshold",
          impactScore: 50,
          category: "GEO_ANOMALY" as const,
        },
      ],
      triggeredReasons: ["Impossible travel detected: 10,850 km in 5.0 min (>130,000 km/h)"],
      evaluatedAt: "2026-10-27T18:25:00.000Z",
      isSimulated: true,
      explanation: "Aegis Zero-Trust detected physical displacement anomaly. Recommended posture: BLOCK.",
    };

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce(impossibleTravelResponse);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Select Scenario E
    const scenarioEButton = screen.getByRole("button", { name: /Scenario E: Aegis Impossible Travel/i });
    await user.click(scenarioEButton);

    // Verify endpoint label displays DEMO_RUN_SCENARIO
    expect(screen.getByText(new RegExp(`ENDPOINT: POST ${API_ENDPOINTS.DEMO_RUN_SCENARIO}`, "i"))).toBeInTheDocument();

    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        API_ENDPOINTS.DEMO_RUN_SCENARIO,
        {
          scenarioId: "impossible_travel",
          userEmail: "sec-operator@sentinelauth.io",
        }
      );
    });

    const banner = await screen.findByTestId("live-evaluation-banner");
    const bannerQueries = within(banner);

    expect(bannerQueries.getByText(/CRITICAL/i)).toBeInTheDocument();
    expect(bannerQueries.getByText(/\(100\)/)).toBeInTheDocument();
    expect(bannerQueries.getByText(/ACTION: BLOCK/i)).toBeInTheDocument();
    expect(bannerQueries.getByText("Impossible Travel Anomaly")).toBeInTheDocument();
    expect(bannerQueries.getByText("+50")).toBeInTheDocument();
  });

  it("routes Scenario F (Repeated Failures) to DEMO_RUN_SCENARIO and renders velocity factor", async () => {
    const user = userEvent.setup();

    const repeatedFailuresResponse = {
      eventId: "EVT-DEMO-FAILURES",
      status: "FAILED",
      riskScore: 100,
      severity: "critical" as const,
      recommendedAction: "BLOCK" as const,
      triggeredFactors: [
        {
          id: "FACTOR-VEL-FAILURES",
          name: "Consecutive Authentication Failures",
          description: "4 failed login attempt(s) recorded within the evaluation window",
          impactScore: 40,
          category: "VELOCITY" as const,
        },
      ],
      triggeredReasons: ["Brute-force velocity threshold exceeded: 4 failed attempts"],
      evaluatedAt: "2026-10-27T18:30:00.000Z",
      isSimulated: true,
      explanation: "Aegis Zero-Trust detected high velocity failures. Recommended posture: BLOCK.",
    };

    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValueOnce(repeatedFailuresResponse);

    render(
      <MemoryRouter future={routerFutureConfig}>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Select Scenario F
    const scenarioFButton = screen.getByRole("button", { name: /Scenario F: Aegis Repeated Brute-Force/i });
    await user.click(scenarioFButton);

    const evaluateButton = screen.getByRole("button", { name: /EVALUATE TELEMETRY VIA FASTAPI/i });
    await user.click(evaluateButton);

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        API_ENDPOINTS.DEMO_RUN_SCENARIO,
        {
          scenarioId: "repeated_failures",
          userEmail: "sec-operator@sentinelauth.io",
        }
      );
    });

    const banner = await screen.findByTestId("live-evaluation-banner");
    const bannerQueries = within(banner);
    expect(bannerQueries.getByText("Consecutive Authentication Failures")).toBeInTheDocument();
    expect(bannerQueries.getByText("+40")).toBeInTheDocument();
  });
});
