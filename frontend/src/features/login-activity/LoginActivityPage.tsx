import React, { useState, useEffect } from "react";
import { PageHeader } from "@/components/common/PageHeader";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { RiskBadge } from "@/components/common/RiskBadge";
import { MOCK_LOGIN_ACTIVITIES } from "@/mocks/securityFixtures";
import { formatTimestamp } from "@/lib/utils";
import { apiClient } from "@/services/api/client";
import { API_ENDPOINTS } from "@/services/api/endpoints";

export const LoginActivityPage: React.FC = () => {
  const [activities, setActivities] = useState(MOCK_LOGIN_ACTIVITIES);

  useEffect(() => {
    let isMounted = true;
    apiClient
      .get<{ items: typeof MOCK_LOGIN_ACTIVITIES; total: number }>(API_ENDPOINTS.LOGIN_ACTIVITY)
      .then((data) => {
        if (isMounted && data && Array.isArray(data.items) && data.items.length > 0) {
          setActivities(data.items);
        }
      })
      .catch(() => {});
    return () => {
      isMounted = false;
    };
  }, []);

  return (
    <div className="space-y-6 text-left">
      <PageHeader
        title="Login Activity"
        description="Comprehensive telemetry stream and zero-trust authentication evaluations."
        badge={
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="border-[#E8E8E8] bg-white font-mono text-[11px] text-[#737373]">
              Audit Stream
            </Badge>
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-800">
              SIMULATED AUDIT
            </span>
          </div>
        }
      />

      <Card className="border-[#E8E8E8] bg-white shadow-xs overflow-hidden">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="bg-[#FAFAFA] border-b border-[#E8E8E8]">
                <TableHead className="font-semibold text-[#171717] text-xs">User Account</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">IP Address</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Location</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Client &amp; Device</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Result Status</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Risk Score</TableHead>
                <TableHead className="font-semibold text-[#171717] text-xs">Timestamp</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {activities.map((act) => (
                <TableRow key={act.id} className="hover:bg-[#FAFAFA] border-b border-[#E8E8E8]">
                  <TableCell className="font-medium text-xs text-[#171717]">{act.userEmail}</TableCell>
                  <TableCell className="font-mono text-xs text-[#737373]">{act.ipAddress}</TableCell>
                  <TableCell className="text-xs text-[#171717]">{act.location}</TableCell>
                  <TableCell className="text-xs text-[#737373]">{act.device}</TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        act.status === "SUCCESS"
                          ? "success"
                          : act.status === "CHALLENGED"
                          ? "warning"
                          : "danger"
                      }
                      className="font-mono text-[10px]"
                    >
                      {act.status}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <RiskBadge score={act.riskScore} />
                  </TableCell>
                  <TableCell className="font-mono text-xs text-[#737373] whitespace-nowrap">
                    {formatTimestamp(act.timestamp)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
};
