import React, { useState } from "react";
import { Outlet } from "react-router-dom";
import { AppSidebar } from "./AppSidebar";
import { AppHeader } from "./AppHeader";
import { ConfigNotice } from "@/components/feedback/ConfigNotice";

/**
 * Authenticated Dashboard Layout
 * Light SaaS administrative console (#FAFAFA background, #FFFFFF surfaces, #E8E8E8 borders).
 */
export const DashboardLayout: React.FC = () => {
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-[#FAFAFA] text-[#171717] antialiased">
      {/* Desktop Fixed Sidebar */}
      <div className="hidden md:fixed md:inset-y-0 md:flex md:w-[260px] md:flex-col z-40">
        <AppSidebar />
      </div>

      {/* Mobile Drawer Navigation with backdrop */}
      {mobileSidebarOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-xs transition-opacity"
            onClick={() => setMobileSidebarOpen(false)}
            aria-hidden="true"
          />
          <div className="relative flex w-full max-w-xs flex-1 flex-col bg-white shadow-xl">
            <AppSidebar onNavigate={() => setMobileSidebarOpen(false)} />
          </div>
        </div>
      )}

      {/* Main Administrative Console Surface */}
      <div className="flex flex-1 flex-col md:pl-[260px] min-w-0">
        <AppHeader onToggleSidebar={() => setMobileSidebarOpen(!mobileSidebarOpen)} />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 space-y-6 max-w-7xl w-full mx-auto">
          <ConfigNotice />
          <Outlet />
        </main>
      </div>
    </div>
  );
};
