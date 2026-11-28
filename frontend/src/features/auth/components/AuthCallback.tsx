import React, { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ShieldCheck, AlertCircle, Loader2 } from "lucide-react";
import { supabase, isSupabaseConfigured } from "@/lib/supabase";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

export const AuthCallback: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [status, setStatus] = useState<"processing" | "success" | "error">("processing");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!isSupabaseConfigured()) {
      setStatus("error");
      setErrorMessage("Supabase is not configured. Provide credentials in .env to process authentication callbacks.");
      return;
    }

    const type = searchParams.get("type");

    // Process hash or query params
    const verifyCallback = async () => {
      try {
        const { data, error } = await supabase.auth.getSession();
        if (error) {
          setStatus("error");
          setErrorMessage(error.message);
          return;
        }

        if (data.session) {
          setStatus("success");
          if (type === "recovery") {
            setTimeout(() => navigate("/dashboard/settings?action=update-password"), 1500);
          } else {
            setTimeout(() => navigate("/dashboard"), 1500);
          }
        } else {
          // Listen once for auth state change
          const { data: authListener } = supabase.auth.onAuthStateChange((_event, session) => {
            if (session) {
              setStatus("success");
              authListener.subscription.unsubscribe();
              setTimeout(() => navigate("/dashboard"), 1200);
            }
          });
        }
      } catch (err) {
        setStatus("error");
        setErrorMessage(err instanceof Error ? err.message : "Authentication callback failure");
      }
    };

    verifyCallback();
  }, [navigate, searchParams]);

  return (
    <div className="flex min-h-[70vh] items-center justify-center p-4">
      <Card className="w-full max-w-md border-border/80 bg-card/90 backdrop-blur-md shadow-2xl text-center">
        <CardHeader>
          <div className="mx-auto mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-600/15 text-blue-400 ring-1 ring-blue-500/20">
            {status === "processing" && <Loader2 className="h-7 w-7 animate-spin text-blue-400" />}
            {status === "success" && <ShieldCheck className="h-7 w-7 text-emerald-400" />}
            {status === "error" && <AlertCircle className="h-7 w-7 text-destructive" />}
          </div>
          <CardTitle className="text-xl font-bold">
            {status === "processing" && "Verifying Security Token"}
            {status === "success" && "Cryptographic Session Verified"}
            {status === "error" && "Callback Verification Failed"}
          </CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            {status === "processing" && "Completing out-of-band identity handshake with Supabase..."}
            {status === "success" && "Session established successfully. Redirecting to workspace..."}
            {status === "error" && "Unable to authenticate exchange token."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {status === "error" && (
            <div className="space-y-4">
              <p className="rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive">
                {errorMessage}
              </p>
              <Button variant="outline" size="sm" onClick={() => navigate("/login")}>
                Return to Login
              </Button>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
