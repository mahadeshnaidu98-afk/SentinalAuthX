import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Smartphone,
  ShieldCheck,
  Cpu,
  Settings,
  LogOut,
  Search,
  Building2,
  ChevronDown,
} from "lucide-react";
import { Logo } from "@/components/common/Logo";
import { useAuth } from "@/features/auth/hooks/useAuth";

interface AppSidebarProps {
  className?: string;
  onNavigate?: () => void;
}

export const AppSidebar: React.FC<AppSidebarProps> = ({ className = "", onNavigate }) => {
  const { user, signOut } = useAuth();
  const [searchFilter, setSearchFilter] = useState("");

  const navigationSections = [
    {
      title: "Primary",
      items: [
        {
          name: "Overview",
          to: "/dashboard",
          icon: LayoutDashboard,
          end: true,
        },
        {
          name: "Login Activity",
          to: "/dashboard/activity",
          icon: Activity,
        },
        {
          name: "Risk Events",
          to: "/dashboard/risk-events",
          icon: ShieldAlert,
          badge: "3 Flagged",
          badgeColor: "bg-rose-50 text-rose-600 border border-rose-200",
        },
      ],
    },
    {
      title: "Security Workspace",
      items: [
        {
          name: "Trusted Devices",
          to: "/dashboard/devices",
          icon: Smartphone,
        },
        {
          name: "Security Policies",
          to: "/dashboard/policies",
          icon: ShieldCheck,
        },
        {
          name: "Integrations",
          to: "/dashboard/integrations",
          icon: Cpu,
        },
      ],
    },
    {
      title: "Administration",
      items: [
        {
          name: "Settings",
          to: "/dashboard/settings",
          icon: Settings,
        },
      ],
    },
  ];

  return (
    <aside
      className={`flex h-full w-[260px] flex-col border-r border-[#E8E8E8] bg-white text-[#171717] select-none ${className}`}
    >
      {/* 9.2 Sidebar Header: Logo, Org Selector & Env label */}
      <div className="flex flex-col border-b border-[#E8E8E8] p-4 space-y-3">
        <NavLink to="/dashboard" className="flex items-center">
          <Logo variant="console" />
        </NavLink>

        {/* Organization / Environment Selector */}
        <div className="flex items-center justify-between rounded-md border border-[#E8E8E8] bg-[#FAFAFA] p-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded bg-white border border-[#E8E8E8] text-[#16A765]">
              <Building2 className="h-3.5 w-3.5" />
            </div>
            <div className="truncate text-left">
              <div className="font-semibold text-[#171717] truncate">Sentinel SOC 01</div>
              <div className="text-[10px] text-[#737373] truncate">Production // US-East</div>
            </div>
          </div>
          <ChevronDown className="h-3.5 w-3.5 text-[#737373] shrink-0" />
        </div>
      </div>

      {/* Quick Search Input */}
      <div className="p-3 border-b border-[#E8E8E8]">
        <div className="relative flex items-center rounded-md border border-[#E8E8E8] bg-[#FAFAFA] px-2.5 py-1.5 text-xs text-[#171717] focus-within:border-[#16A765] focus-within:bg-white">
          <Search className="h-3.5 w-3.5 text-[#737373] mr-2 shrink-0" />
          <input
            type="text"
            placeholder="Search navigation..."
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            className="w-full bg-transparent text-xs text-[#171717] placeholder-[#737373] focus:outline-none"
          />
        </div>
      </div>

      {/* Navigation Groups */}
      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        {navigationSections.map((section) => {
          const filteredItems = section.items.filter((item) =>
            item.name.toLowerCase().includes(searchFilter.toLowerCase())
          );

          if (filteredItems.length === 0) return null;

          return (
            <div key={section.title} className="space-y-1">
              <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-[#737373]">
                {section.title}
              </div>
              <nav className="space-y-0.5 pt-1">
                {filteredItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.end}
                      onClick={onNavigate}
                      className={({ isActive }) =>
                        `group flex items-center gap-3 rounded-md px-3 py-2 text-xs font-medium transition-colors ${
                          isActive
                            ? "bg-[#F1F1F1] text-[#171717] font-semibold shadow-xs"
                            : "text-[#737373] hover:bg-[#F9F9F9] hover:text-[#171717]"
                        }`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0 transition-transform group-hover:scale-105" />
                      <span className="flex-1 truncate">{item.name}</span>
                      {item.badge && (
                        <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${item.badgeColor}`}>
                          {item.badge}
                        </span>
                      )}
                    </NavLink>
                  );
                })}
              </nav>
            </div>
          );
        })}
      </div>

      {/* 9.2 Bottom User Session Card */}
      <div className="border-t border-[#E8E8E8] p-3 bg-[#FAFAFA]">
        <div className="flex items-center justify-between gap-2.5 rounded-lg border border-[#E8E8E8] bg-white p-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#16A765]/10 text-[#16A765] font-bold text-xs">
              {user?.email ? user.email.charAt(0).toUpperCase() : "O"}
            </div>
            <div className="min-w-0 flex-1 text-left">
              <div className="truncate font-semibold text-[#171717]">
                {user?.email || "Security Operator"}
              </div>
              <div className="truncate text-[10px] font-mono text-[#737373]">
                Role: Cluster Admin
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => signOut()}
            title="Sign out of console"
            className="rounded p-1.5 text-[#737373] transition-colors hover:bg-rose-50 hover:text-rose-600 focus:outline-none"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </aside>
  );
};
