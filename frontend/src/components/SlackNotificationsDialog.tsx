import { ExternalLink, Loader2, Slack, Check, CheckCircle } from "lucide-react";
import type { UserProfile } from "@/src/lib/api";
import { usePublicConfig } from "@/src/hooks/usePublicConfig";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

export interface SlackNotificationsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  userProfile: UserProfile | null | undefined;
  /** Optional repo or scope label (e.g. owner/repo) for the not-connected copy */
  contextLabel?: string;
  onConnect: () => void | Promise<void>;
  connectingSlack: boolean;
}

function notConnectedDescription(contextLabel?: string): string {
  if (contextLabel?.trim()) {
    return `Get Slack DMs when your requested fix or pull request is ready for ${contextLabel}—so nothing ships without you seeing it.`;
  }
  return "Get Slack DMs when your requested fix or pull request is ready—so merges and reviews don't wait on you checking the app.";
}

export function SlackNotificationsDialog({
  open,
  onOpenChange,
  userProfile,
  contextLabel,
  onConnect,
  connectingSlack,
}: SlackNotificationsDialogProps) {
  const connected = !!userProfile?.slack_connected;
  const { bot_name } = usePublicConfig();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>Slack Notifications</DialogTitle>
          <DialogDescription>
            {connected
              ? "Slack is connected for your account"
              : notConnectedDescription(contextLabel)}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-6 py-4">
          {connected ? (
            <>
              <div className="p-6 rounded-lg bg-green-500/10 border border-green-500/20">
                <div className="flex items-center gap-4">
                  {userProfile!.slack_avatar ? (
                    <img
                      src={userProfile!.slack_avatar}
                      alt={userProfile!.slack_display_name || "Slack user"}
                      className="w-14 h-14 rounded-lg"
                    />
                  ) : (
                    <div className="w-14 h-14 rounded-lg bg-green-500/20 flex items-center justify-center">
                      <CheckCircle className="w-7 h-7 text-green-500" />
                    </div>
                  )}
                  <div className="flex-1">
                    <h3 className="font-semibold text-foreground">
                      {userProfile!.slack_display_name ||
                        userProfile!.slack_username ||
                        "Slack User"}
                    </h3>
                    {userProfile!.slack_username &&
                      userProfile!.slack_display_name && (
                        <p className="text-sm text-muted-foreground">
                          @{userProfile!.slack_username}
                        </p>
                      )}
                    <p className="text-sm text-green-500 flex items-center gap-1 mt-1">
                      <CheckCircle className="w-3 h-3" />
                      Connected to {userProfile!.slack_team_name || "Slack"}
                    </p>
                  </div>
                </div>
              </div>

              <div className="p-4 rounded-lg bg-blue-500/10 border border-blue-500/20">
                <p className="text-sm text-foreground font-medium mb-2">
                  We&apos;ll DM you here when it matters
                </p>
                <ul className="space-y-1 text-sm text-muted-foreground">
                  <li>• When a fix you requested is generated and ready</li>
                  <li>• When a pull request is created and ready for your review</li>
                  <li>• Direct links so you can open GitHub in one click</li>
                </ul>
              </div>
            </>
          ) : (
            <>
              <div className="p-6 rounded-lg bg-surface-primary border border-border text-center">
                <div className="w-12 h-12 rounded-full bg-[#611f69]/10 dark:bg-[#E01E5A]/10 flex items-center justify-center mx-auto mb-4">
                  <Slack className="w-6 h-6 text-[#611f69] dark:text-[#E01E5A]" />
                </div>
                <h3 className="font-semibold text-foreground mb-2">
                  Don&apos;t miss your fixes and PRs
                </h3>
                <p className="text-sm text-muted-foreground mb-4">
                  {bot_name} sends Slack DMs when work you asked for is done—your
                  AI fix is ready or your PR is live—not random scan noise. One
                  connection means you stay on top of what you actually requested.
                </p>
                <Button
                  onClick={() => void onConnect()}
                  disabled={connectingSlack}
                  variant="black"
                >
                  {connectingSlack ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <ExternalLink className="w-4 h-4" />
                  )}
                  Connect Slack
                </Button>
              </div>

              <div className="space-y-2">
                <p className="text-xs text-muted-foreground font-medium uppercase tracking-wide">
                  What you&apos;ll get in Slack
                </p>
                <ul className="space-y-2 text-sm text-muted-foreground">
                  <li className="flex items-center gap-2">
                    <Check className="w-4 h-4 text-green-500 shrink-0" />
                    A DM when your requested fix is generated
                  </li>
                  <li className="flex items-center gap-2">
                    <Check className="w-4 h-4 text-green-500 shrink-0" />
                    A DM when the PR is created and ready to review
                  </li>
                  <li className="flex items-center gap-2">
                    <Check className="w-4 h-4 text-green-500 shrink-0" />
                    Links to jump straight to the PR or issue
                  </li>
                </ul>
              </div>
            </>
          )}
        </div>

        <div className="flex justify-end pt-4 border-t border-border">
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
