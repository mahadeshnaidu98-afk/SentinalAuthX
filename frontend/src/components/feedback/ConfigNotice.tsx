import React, { useState } from "react";
import { AlertCircle, ExternalLink, ChevronDown, ChevronUp } from "lucide-react";
import { isSupabaseConfigured } from "@/lib/env";

export const ConfigNotice: React.FC = () => {
  const [isExpanded, setIsExpanded] = useState(false);

  if (isSupabaseConfigured()) {
    return null;
  }

  return (
    <div className="rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 font-mono text-xs text-amber-200 transition-all">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[10px] uppercase font-bold text-amber-300">
          <AlertCircle className="h-3 w-3 text-amber-400 shrink-0" />
          <span>DEV MODE: SUPABASE UNCONFIGURED</span>
        </div>
        <button
          type="button"
          onClick={() => setIsExpanded((prev) => !prev)}
          className="flex items-center gap-1 text-[10px] text-amber-400 hover:text-amber-200 focus:outline-none"
        >
          <span>{isExpanded ? "[HIDE]" : "[DETAILS]"}</span>
          {isExpanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
        </button>
      </div>

      {isExpanded && (
        <div className="mt-2 pt-2 border-t border-amber-500/20 text-[10px] text-amber-200/80 leading-relaxed space-y-1">
          <p>
            Copy <code className="bg-black/50 px-1 py-0.5 rounded text-amber-300">.env.example</code> to{" "}
            <code className="bg-black/50 px-1 py-0.5 rounded text-amber-300">.env</code> to connect live authentication.
          </p>
          <a
            href="https://supabase.com/docs/guides/auth"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-amber-300 underline hover:text-amber-100 font-sans text-[11px]"
          >
            Supabase Auth Documentation <ExternalLink className="h-2.5 w-2.5" />
          </a>
        </div>
      )}
    </div>
  );
};

export default ConfigNotice;
