import React, { useState, useEffect } from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Laptop, Smartphone, Trash2 } from "lucide-react";
import { MOCK_TRUSTED_DEVICES } from "@/mocks/securityFixtures";
import { formatTimestamp } from "@/lib/utils";
import type { TrustedDevice } from "@/types/security";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";

export const TrustedDevicesPage: React.FC = () => {
  const [devices, setDevices] = useState<TrustedDevice[]>(MOCK_TRUSTED_DEVICES);
  const [isLiveBackend, setIsLiveBackend] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  useEffect(() => {
    let isMounted = true;
    apiClient
      .get<TrustedDevice[]>(API_ENDPOINTS.TRUSTED_DEVICES)
      .then((data) => {
        if (isMounted && Array.isArray(data) && data.length > 0) {
          setDevices(data);
          setIsLiveBackend(true);
        }
      })
      .catch(() => {
        // Fallback remains active
      });

    return () => {
      isMounted = false;
    };
  }, []);

  const handleRevokeDevice = async (deviceId: string) => {
    setRevokingId(deviceId);
    try {
      if (isLiveBackend) {
        await apiClient.post(API_ENDPOINTS.REVOKE_DEVICE(deviceId));
      }
      setDevices((prev) => prev.filter((d) => d.id !== deviceId));
    } catch (err) {
      console.error("Failed to revoke device:", err);
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Trusted Hardware & Devices"
        description="Hardware-bound WebAuthn credentials and registered devices."
        badge={
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="border-emerald-200 bg-emerald-50 text-emerald-700 font-mono text-[11px]">
              {devices.length} Active Devices
            </Badge>
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                isLiveBackend
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800"
                  : "border-amber-300 bg-amber-50 text-amber-800"
              }`}
            >
              {isLiveBackend ? "POSTGRESQL PERSISTED" : "SAMPLE ENROLLMENTS"}
            </span>
          </div>
        }
      />

      {devices.length === 0 ? (
        <Card className="border-[#E8E8E8] bg-white p-8 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-neutral-100 text-neutral-400">
            <Laptop className="h-6 w-6" />
          </div>
          <h3 className="mt-4 text-sm font-semibold text-neutral-900">No Trusted Devices Registered</h3>
          <p className="mt-1 text-xs text-neutral-500">
            When users authenticate through WebAuthn or pass zero-trust hardware checks, verified devices appear here.
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {devices.map((device) => {
            const isMobile =
              (device.deviceName || "").toLowerCase().includes("iphone") ||
              (device.os || "").includes("iOS") ||
              (device.deviceName || "").toLowerCase().includes("android");
            const Icon = isMobile ? Smartphone : Laptop;

            return (
              <Card key={device.id} className="border-[#E8E8E8] bg-white shadow-xs">
                <CardHeader className="flex flex-row items-start justify-between pb-2 border-b border-[#E8E8E8]">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[#FAFAFA] border border-[#E8E8E8] text-[#16A765]">
                      <Icon className="h-5 w-5" />
                    </div>
                    <div>
                      <CardTitle className="text-sm font-semibold text-[#171717]">{device.deviceName}</CardTitle>
                      <CardDescription className="text-xs text-[#737373]">
                        {device.browser} • {device.os}
                      </CardDescription>
                    </div>
                  </div>
                  {device.isCurrentDevice && (
                    <Badge variant="success" className="font-mono text-[10px]">
                      Current Session
                    </Badge>
                  )}
                </CardHeader>
                <CardContent className="space-y-3 pt-4 text-xs">
                  <div className="flex justify-between font-mono text-[#737373]">
                    <span>Last Seen IP:</span>
                    <span className="text-[#171717] font-semibold">{device.ipAddress}</span>
                  </div>
                  <div className="flex justify-between font-mono text-[#737373]">
                    <span>Last Active:</span>
                    <span className="text-[#171717]">{formatTimestamp(device.lastUsedAt)}</span>
                  </div>
                  <div className="flex justify-between font-mono text-[#737373]">
                    <span>Enrolled Since:</span>
                    <span className="text-[#171717]">{formatTimestamp(device.trustedSince)}</span>
                  </div>

                  {!device.isCurrentDevice && (
                    <div className="pt-3 border-t border-[#E8E8E8] flex justify-end">
                      <button
                        type="button"
                        disabled={revokingId === device.id}
                        onClick={() => handleRevokeDevice(device.id)}
                        className="inline-flex items-center gap-1.5 rounded border border-rose-200 bg-rose-50 px-3 py-1 text-xs font-semibold text-rose-700 hover:bg-rose-100 transition-colors disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{revokingId === device.id ? "Revoking..." : "Revoke Device Trust"}</span>
                      </button>
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};
