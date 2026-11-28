import React from "react";
import { Outlet } from "react-router-dom";

/**
 * Public Layout Container
 * Houses public experience pages (Landing, Login, SignUp, Password Reset)
 * within the cinematic cyber aesthetic (#050807 background).
 */
export const PublicLayout: React.FC = () => {
  return (
    <div className="min-h-screen w-full bg-[#050807] text-[#F4F7F5] selection:bg-[#39FF88]/20 selection:text-[#39FF88] antialiased">
      <Outlet />
    </div>
  );
};
