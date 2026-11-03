import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { getPublicConfig, type PublicConfig } from "@/src/lib/api";

/** Used until GET /config/public answers, and if it fails. */
export const DEFAULT_PUBLIC_CONFIG: PublicConfig = {
  bot_name: "DependOnMe",
  org_display_name: "",
  project_url: "",
  schedule_timezone: "UTC",
};

const PublicConfigContext = createContext<PublicConfig>(DEFAULT_PUBLIC_CONFIG);

function withFallbacks(cfg: Partial<PublicConfig> | null | undefined): PublicConfig {
  return {
    bot_name: cfg?.bot_name?.trim() || DEFAULT_PUBLIC_CONFIG.bot_name,
    org_display_name: cfg?.org_display_name?.trim() || "",
    project_url: cfg?.project_url?.trim() || "",
    schedule_timezone:
      cfg?.schedule_timezone?.trim() || DEFAULT_PUBLIC_CONFIG.schedule_timezone,
  };
}

export function PublicConfigProvider({ children }: { children: ReactNode }) {
  const [config, setConfig] = useState<PublicConfig>(DEFAULT_PUBLIC_CONFIG);

  useEffect(() => {
    let cancelled = false;
    getPublicConfig()
      .then((cfg) => {
        if (!cancelled) setConfig(withFallbacks(cfg));
      })
      .catch(() => {
        /* keep defaults */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <PublicConfigContext.Provider value={config}>
      {children}
    </PublicConfigContext.Provider>
  );
}

/** Deployment branding (bot name, org name, project link, schedule timezone). */
export function usePublicConfig(): PublicConfig {
  return useContext(PublicConfigContext);
}
