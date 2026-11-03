import { CheckCircle, ShieldAlert } from "lucide-react";
import type { SecurityIssue } from "@/src/lib/types";
import { cn } from "@/src/lib/utils";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

type Fields = Pick<
  SecurityIssue,
  "ai_dismiss_analysis_status" | "ai_dismissable" | "ai_dismiss_explanation"
>;

type Props = Fields & {
  className?: string;
  iconClassName?: string;
};

/**
 * Shown only after an AI dismissal check has completed (`done`).
 * Green check: AI suggests the issue is safe to dismiss.
 * Shield + alert: AI does not recommend dismissing.
 */
export function AiDismissStatusIndicator({
  ai_dismiss_analysis_status,
  ai_dismissable,
  ai_dismiss_explanation,
  className,
  iconClassName,
}: Props) {
  if (ai_dismiss_analysis_status !== "done") {
    return null;
  }
  if (typeof ai_dismissable !== "boolean") {
    return null;
  }

  const label = ai_dismissable
    ? "AI: safe to dismiss"
    : "AI: dismissal not recommended";

  const body = (
    <div className="space-y-1.5 text-left text-sm font-normal">
      <p className="font-medium">{label}</p>
      {ai_dismiss_explanation ? (
        <p className="text-sm break-words [overflow-wrap:anywhere] opacity-95">
          {ai_dismiss_explanation}
        </p>
      ) : null}
    </div>
  );

  const trigger = (
    <span
      className={cn(
        "inline-flex items-center cursor-default",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 rounded",
        className,
      )}
      role="img"
      aria-label={label}
      tabIndex={0}
      onClick={(e) => e.stopPropagation()}
      onPointerDown={(e) => e.stopPropagation()}
    >
      {ai_dismissable ? (
        <CheckCircle
          className={cn("h-3.5 w-3.5 shrink-0 text-emerald-500", iconClassName)}
        />
      ) : (
        <ShieldAlert
          className={cn("h-3.5 w-3.5 shrink-0 text-amber-500", iconClassName)}
        />
      )}
    </span>
  );

  return (
    <Tooltip>
      <TooltipTrigger asChild>{trigger}</TooltipTrigger>
      <TooltipContent side="top" className="max-w-sm">
        {body}
      </TooltipContent>
    </Tooltip>
  );
}
