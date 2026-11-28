import { createBrowserRouter } from "react-router-dom";
import { PublicLayout } from "@/components/layout/PublicLayout";
import { DashboardLayout } from "@/components/layout/DashboardLayout";
import { AuthGuard } from "@/features/auth/components/AuthGuard";
import { LandingPage } from "@/features/landing/LandingPage";
import { SignInForm } from "@/features/auth/components/SignInForm";
import { SignUpForm } from "@/features/auth/components/SignUpForm";
import { ForgotPasswordForm } from "@/features/auth/components/ForgotPasswordForm";
import { AuthCallback } from "@/features/auth/components/AuthCallback";
import { DashboardOverview } from "@/features/dashboard/DashboardOverview";
import { RiskEventsPage } from "@/features/risk-events/RiskEventsPage";
import { LoginActivityPage } from "@/features/login-activity/LoginActivityPage";
import { TrustedDevicesPage } from "@/features/trusted-devices/TrustedDevicesPage";
import { SecurityPoliciesPage } from "@/features/security-policies/SecurityPoliciesPage";
import { IntegrationsPage } from "@/features/integrations/IntegrationsPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { NotFoundPage } from "@/components/common/NotFoundPage";

export const router = createBrowserRouter(
  [
    // Public Routes (Marketing & Authentication)
    {
      path: "/",
      element: <PublicLayout />,
      errorElement: <NotFoundPage />,
      children: [
        {
          index: true,
          element: <LandingPage />,
        },
        {
          path: "login",
          element: <SignInForm />,
        },
        {
          path: "signup",
          element: <SignUpForm />,
        },
        {
          path: "forgot-password",
          element: <ForgotPasswordForm />,
        },
        {
          path: "auth/callback",
          element: <AuthCallback />,
        },
      ],
    },

    // Authenticated Protected Routes (Security Operations Center)
    {
      path: "/dashboard",
      element: (
        <AuthGuard>
          <DashboardLayout />
        </AuthGuard>
      ),
      errorElement: <NotFoundPage />,
      children: [
        {
          index: true,
          element: <DashboardOverview />,
        },
        {
          path: "activity",
          element: <LoginActivityPage />,
        },
        {
          path: "risk-events",
          element: <RiskEventsPage />,
        },
        {
          path: "devices",
          element: <TrustedDevicesPage />,
        },
        {
          path: "policies",
          element: <SecurityPoliciesPage />,
        },
        {
          path: "integrations",
          element: <IntegrationsPage />,
        },
        {
          path: "settings",
          element: <SettingsPage />,
        },
      ],
    },

    // Fallback Catch-All
    {
      path: "*",
      element: <NotFoundPage />,
    },
  ],
  {
    future: {
      v7_relativeSplatPath: true,
    },
  }
);
