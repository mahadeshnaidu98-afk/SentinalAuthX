import React from "react";
import { useLocation } from "react-router-dom";
import { Menu, Bell, Search, ShieldCheck } from "lucide-react";
import { useAuth } from "@/features/auth/hooks/useAuth";

interface AppHeaderProps {
  onToggleSidebar?: () => void;
}

export const AppHeader: React.FC<AppHeaderProps> = ({ onToggleSidebar }) => {
  const { user } = useAuth();
  const location = useLocation();

  // Dynamic Breadcrumb resolver based on current path
  const getBreadcrumbTitle = (pathname: string): string => {
    switch (pathname) {
      case "/dashboard/activity":
        return "Login Activity";
      case "/dashboard/risk-events":
        return "Risk Events";
      case "/dashboard/devices":
        return "Trusted Devices";
      case "/dashboard/policies":
        return "Security Policies";
      case "/dashboard/integrations":
        return "Integrations";
      case "/dashboard/settings":
        return "Settings & Credentials";
      case "/dashboard":
      default:
        return "Overview";
    }
  };

  const currentSection = getBreadcrumbTitle(location.pathname);

  return (
    <header className="sticky top-0 z-30 flex h-14 w-full items-center justify-between border-b border-[#E8E8E8] bg-white px-4 text-[#171717] sm:px-6">
      {/* Left: Mobile hamburger & Dynamic Breadcrumbs */}
      <div className="flex items-center gap-3">
        {onToggleSidebar && (
          <button
            type="button"
            onClick={onToggleSidebar}
            className="md:hidden rounded p-1.5 text-[#737373] hover:bg-[#F1F1F1] hover:text-[#171717] focus:outline-none"
            aria-label="Toggle navigation drawer"
          >
            <Menu className="h-5 w-5" />
          </button>
        )}

        {/* 9.3 Dynamic Breadcrumbs */}
        <nav aria-label="Breadcrumb" className="flex items-center text-xs text-[#737373] font-medium">
          <span className="text-[#737373]">SentinelAuth X</span>
          <span className="mx-2 text-[#E8E8E8]">/</span>
          <span className="text-[#171717] font-semibold">{currentSection}</span>
        </nav>
      </div>

      {/* Right Controls: Search, Notifications & User Account */}
      <div className="flex items-center gap-3">
        {/* Quick Search Shortcut Button */}
        <button
          type="button"
          className="hidden sm:flex items-center gap-2 rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-2.5 py-1 text-xs text-[#737373] hover:border-[#16A765] hover:text-[#171717] transition-colors"
        >
          <Search className="h-3.5 w-3.5" />
          <span>Quick search...</span>
          <kbd className="rounded border border-[#E8E8E8] bg-white px-1 font-mono text-[10px] text-[#737373]">
            ⌘K
          </kbd>
        </button>

        {/* Live Policy Engine Status Badge */}
        <div className="hidden lg:flex items-center gap-1.5 rounded-full bg-[#EBFDF3] border border-[#A7F3D0] px-2.5 py-0.5 text-[11px] font-mono font-semibold text-[#0F7A48]">
          <span className="h-1.5 w-1.5 rounded-full bg-[#16A765] animate-pulse" />
          <span>ACTIVE ENFORCEMENT</span>
        </div>

        {/* Notifications Control */}
        <button
          type="button"
          aria-label="View notifications"
          className="relative rounded-md p-1.5 text-[#737373] hover:bg-[#F1F1F1] hover:text-[#171717] transition-colors"
        >
          <Bell className="h-4 w-4" />
          <span className="absolute top-1 right-1 h-2 w-2 rounded-full bg-[#EF4444]" />
        </button>

        {/* User Account Controls */}
        <div className="flex items-center gap-2 border-l border-[#E8E8E8] pl-3">
          <div className="flex h-7 w-7 items-center justify-center rounded-full bg-[#16A765]/10 text-[#16A765] text-xs font-bold ring-1 ring-[#16A765]/20">
            {user?.email ? user.email.charAt(0).toUpperCase() : <ShieldCheck className="h-4 w-4" />}
          </div>
          <span className="hidden md:inline-block text-xs font-medium text-[#171717]">
            {user?.email ? user.email.split("@")[0] : "Operator"}
          </span>
        </div>
      </div>
    </header>
  );
};
