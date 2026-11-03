import { useCallback, useEffect, useState } from "react";
import { Loader2, Settings2 } from "lucide-react";
import { toast } from "sonner";
import {
  getAdminScanSettings,
  patchAdminScanSettings,
  nextScheduledLabel,
  type AdminScanSettingsResponse,
} from "@/src/lib/api";
import { usePublicConfig } from "@/src/hooks/usePublicConfig";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const SCAN_HOURS = Array.from({ length: 24 }, (_, i) => i);
const SCAN_MINUTES = Array.from({ length: 60 }, (_, i) => i);

function cadencePreviewLabel(
  days: number,
  hour: number,
  minute: number,
  timezone: string,
): string {
  const t = `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")} ${timezone}`;
  if (days === 1) return `Every day at ${t}`;
  if (days === 7) return `Every week (7 days) at ${t}`;
  if (days === 14) return `Every 2 weeks (14 days) at ${t}`;
  return `Every ${days} days at ${t}`;
}

export default function AdminSettings() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [data, setData] = useState<AdminScanSettingsResponse | null>(null);
  const [intervalDays, setIntervalDays] = useState<number>(3);
  const [autoScan, setAutoScan] = useState(true);
  const [scanHour, setScanHour] = useState(0);
  const [scanMinute, setScanMinute] = useState(0);
  const publicConfig = usePublicConfig();
  const timezone = data?.timezone || publicConfig.schedule_timezone;
  const nextRunLabel = data ? nextScheduledLabel(data) : null;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const s = await getAdminScanSettings();
      setData(s);
      setIntervalDays(s.interval_days);
      setAutoScan(s.auto_scan_enabled);
      setScanHour(s.scan_hour);
      setScanMinute(s.scan_minute);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load settings");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const applyServer = (s: AdminScanSettingsResponse) => {
    setData(s);
    setIntervalDays(s.interval_days);
    setAutoScan(s.auto_scan_enabled);
    setScanHour(s.scan_hour);
    setScanMinute(s.scan_minute);
  };

  const save = async () => {
    setSaving(true);
    try {
      const s = await patchAdminScanSettings({
        interval_days: intervalDays,
        auto_scan_enabled: autoScan,
        scan_hour: scanHour,
        scan_minute: scanMinute,
      });
      applyServer(s);
      toast.success("Scan settings saved");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Save failed");
    } finally {
      setSaving(false);
    }
  };

  const dirty =
    data !== null &&
    (intervalDays !== data.interval_days ||
      autoScan !== data.auto_scan_enabled ||
      scanHour !== data.scan_hour ||
      scanMinute !== data.scan_minute);

  return (
    <div className="space-y-8 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <Settings2 className="h-7 w-7 text-muted-foreground" />
          Settings
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          Organization-wide options. More sections can be added here later.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Scan settings</CardTitle>
          <CardDescription>
            Automatic security scans run on a fixed day interval at the clock time you choose in{" "}
            <span className="font-medium text-foreground/80">{timezone}</span>.
            Manual scans from Repositories are always available.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          {loading ? (
            <div className="flex items-center gap-2 text-muted-foreground text-sm py-4">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading…
            </div>
          ) : (
            <>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between rounded-lg border border-border bg-muted/20 px-4 py-3">
                <div className="space-y-0.5">
                  <Label htmlFor="auto-scan" className="text-base">
                    Automatic scanning
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    When off, scheduled org scans do not run. The scheduler checks this about once
                    a minute.
                  </p>
                </div>
                <Switch
                  id="auto-scan"
                  checked={autoScan}
                  onCheckedChange={setAutoScan}
                  className="shrink-0 data-[state=checked]:bg-primary"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="scan-interval">Scan frequency</Label>
                <Select
                  value={String(intervalDays)}
                  onValueChange={(v) => setIntervalDays(Number(v))}
                  disabled={!autoScan}
                >
                  <SelectTrigger id="scan-interval" className="max-w-md">
                    <SelectValue placeholder="Interval" />
                  </SelectTrigger>
                  <SelectContent>
                    {(data?.interval_options ?? []).map((opt) => (
                      <SelectItem key={opt.value} value={String(opt.value)}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label>Scan time ({timezone})</Label>
                <p className="text-xs text-muted-foreground">
                  24-hour clock in {timezone}, same for every scheduled run.
                </p>
                <div className="flex flex-wrap items-end gap-3 max-w-md">
                  <div className="space-y-1">
                    <span className="text-xs text-muted-foreground">Hour</span>
                    <Select
                      value={String(scanHour)}
                      onValueChange={(v) => setScanHour(Number(v))}
                      disabled={!autoScan}
                    >
                      <SelectTrigger className="w-[5.5rem]" aria-label={`Scan hour (${timezone})`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="max-h-60">
                        {SCAN_HOURS.map((h) => (
                          <SelectItem key={h} value={String(h)}>
                            {String(h).padStart(2, "0")}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <span className="pb-2 text-muted-foreground">:</span>
                  <div className="space-y-1">
                    <span className="text-xs text-muted-foreground">Minute</span>
                    <Select
                      value={String(scanMinute)}
                      onValueChange={(v) => setScanMinute(Number(v))}
                      disabled={!autoScan}
                    >
                      <SelectTrigger className="w-[5.5rem]" aria-label={`Scan minute (${timezone})`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="max-h-60">
                        {SCAN_MINUTES.map((m) => (
                          <SelectItem key={m} value={String(m)}>
                            {String(m).padStart(2, "0")}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <p className="text-xs text-muted-foreground">
                  Cadence:{" "}
                  {autoScan ? (
                    <span className="font-medium text-foreground/90">
                      {cadencePreviewLabel(intervalDays, scanHour, scanMinute, timezone)}
                    </span>
                  ) : (
                    <span className="text-muted-foreground">n/a while automatic scanning is off</span>
                  )}
                </p>
              </div>

              {autoScan ? (
                <p className="text-sm text-muted-foreground">
                  {dirty ? (
                    <>Save changes to update the next scheduled run time.</>
                  ) : nextRunLabel ? (
                    <>
                      Next scheduled run:{" "}
                      <span className="font-medium text-foreground/90 tabular-nums">
                        {nextRunLabel}
                      </span>
                      {data?.overdue ? (
                        <span className="text-amber-600 dark:text-amber-400 ml-2">Overdue</span>
                      ) : null}
                    </>
                  ) : (
                    <>Next run time will appear after you save with automatic scanning on.</>
                  )}
                </p>
              ) : null}

              <div className="flex gap-2 pt-2">
                <Button onClick={() => void save()} disabled={saving || !dirty}>
                  {saving ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin mr-2" />
                      Saving…
                    </>
                  ) : (
                    "Save changes"
                  )}
                </Button>
                <Button variant="outline" onClick={() => void load()} disabled={loading || saving}>
                  Reload
                </Button>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
