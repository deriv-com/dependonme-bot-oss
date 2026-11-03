import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

const MIN_DAYS = 1;
const MAX_DAYS = 3650;

export function StaleDaysEditor({
  inactiveDays,
  saving,
  onSave,
}: {
  inactiveDays: number | null;
  saving: boolean;
  onSave: (days: number) => Promise<void>;
}) {
  const [draft, setDraft] = useState(inactiveDays == null ? "" : String(inactiveDays));

  useEffect(() => {
    setDraft(inactiveDays == null ? "" : String(inactiveDays));
  }, [inactiveDays]);

  const parsed = Number(draft);
  const valid =
    draft.trim() !== "" &&
    Number.isInteger(parsed) &&
    parsed >= MIN_DAYS &&
    parsed <= MAX_DAYS;

  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!valid || saving) return;
        void onSave(parsed);
      }}
    >
      <div className="space-y-1">
        <Label htmlFor="stale-inactive-days">Days without a push</Label>
        <Input
          id="stale-inactive-days"
          type="number"
          inputMode="numeric"
          min={MIN_DAYS}
          max={MAX_DAYS}
          step={1}
          size="md"
          className="w-32"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          disabled={saving}
          required
        />
      </div>
      <Button type="submit" disabled={!valid || saving || parsed === inactiveDays}>
        {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
        Save
      </Button>
    </form>
  );
}
