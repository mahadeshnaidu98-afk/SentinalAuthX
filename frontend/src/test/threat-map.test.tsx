import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RiskEventsPage } from "../features/risk-events/RiskEventsPage";
import { AuditLocationMap } from "../features/risk-events/components/AuditLocationMap";
import { apiClient } from "../services/api/client";

vi.mock("../features/auth/hooks/useAuth", () => ({
  useAuth: () => ({
    user: { id: "user-123", email: "operator@sentinelauth.io" },
  }),
}));

describe("Phase 4 Threat Map & Audit Location Map UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("switches between Events Table, Threat Map, and Combined View", () => {
    vi.spyOn(apiClient, "get").mockResolvedValue({ items: [], events: [], impossibleTravelSegments: [] });

    render(
      <MemoryRouter>
        <RiskEventsPage />
      </MemoryRouter>
    );

    // Default combined view shows both Threat Map and Events Table
    expect(screen.getByTestId("threat-map-section")).toBeInTheDocument();
    expect(screen.getByTestId("events-table-card")).toBeInTheDocument();

    // Switch to Events Table only
    fireEvent.click(screen.getByTestId("view-mode-table"));
    expect(screen.queryByTestId("threat-map-section")).not.toBeInTheDocument();
    expect(screen.getByTestId("events-table-card")).toBeInTheDocument();

    // Switch to Threat Map only
    fireEvent.click(screen.getByTestId("view-mode-map"));
    expect(screen.getByTestId("threat-map-section")).toBeInTheDocument();
    expect(screen.queryByTestId("events-table-card")).not.toBeInTheDocument();

    // Legend and privacy notice are rendered
    expect(screen.getByTestId("threat-map-legend")).toBeInTheDocument();
    expect(screen.getByTestId("privacy-notice-banner")).toBeInTheDocument();

    // Verified test fixtures plot 3 geolocated events and exclude 1 reserved/test IP (198.51.100.44)
    expect(screen.getByText(/3 geolocated event\(s\) plotted/i)).toBeInTheDocument();
    expect(screen.getByText(/1 excluded/i)).toBeInTheDocument();

    // Filtering by critical reduces plotted count to 1
    fireEvent.change(screen.getByLabelText(/Severity/i), { target: { value: "critical" } });
    expect(screen.getByText(/1 geolocated event\(s\) plotted/i)).toBeInTheDocument();

    // Refresh button triggers API fetch
    fireEvent.click(screen.getByRole("button", { name: /Refresh threat map/i }));
    expect(apiClient.get).toHaveBeenCalled();
  });

  it("displays reserved/test IP warning without fabricating coordinates in AuditLocationMap", () => {
    render(
      <AuditLocationMap
        ipAddress="198.51.100.42"
        location={{ city: "Unknown", country: "Reserved", resolutionStatus: "private_reserved" }}
        severity="high"
        enforcedAction="FLAG_FOR_REVIEW"
        isSimulated={false}
      />
    );

    const unavailable = screen.getByTestId("audit-location-unavailable");
    expect(unavailable).toBeInTheDocument();
    expect(unavailable.textContent).toContain("Geolocation unavailable — reserved/test IP address.");
    expect(screen.queryByTestId("audit-location-map-canvas")).not.toBeInTheDocument();
  });

  it("renders audit map canvas with metadata when valid coordinates are provided", () => {
    render(
      <AuditLocationMap
        ipAddress="81.2.69.142"
        location={{
          city: "London",
          country: "United Kingdom",
          countryCode: "GB",
          latitude: 51.5142,
          longitude: -0.0931,
          accuracyRadius: 50,
          provider: "maxmind",
          isTestDatabase: true,
          resolutionStatus: "resolved",
        }}
        severity="medium"
        enforcedAction="STEP_UP_CHALLENGE"
        isVpn={true}
        isTor={false}
        isSimulated={false}
      />
    );

    expect(screen.getByTestId("audit-location-map-canvas")).toBeInTheDocument();
    expect(screen.getByText(/51.5142, -0.0931/)).toBeInTheDocument();
    expect(screen.getByText(/±50 km/)).toBeInTheDocument();
    expect(screen.getByText("VPN / PROXY")).toBeInTheDocument();
    expect(screen.getByText("TEST GEOIP DB")).toBeInTheDocument();
  });
});
