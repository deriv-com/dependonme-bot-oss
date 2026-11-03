import { useState, useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import {
  User,
  Bell,
  Github,
  LogOut,
  Check,
  X,
  Loader2,
  ExternalLink,
  Slack,
  Shield,
} from "lucide-react";
import { useAuth } from "@/src/hooks/useAuth";
import { usePublicConfig } from "@/src/hooks/usePublicConfig";
import { toast } from "sonner";
import {
  getSlackConnectUrl,
  disconnectSlack,
  exchangeSlackCode,
  getUserProfile,
  sendSlackTestMessage,
  type UserProfile,
} from "@/src/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";

export function Settings() {
  const { user, logout } = useAuth();
  const { bot_name } = usePublicConfig();
  const [searchParams, setSearchParams] = useSearchParams();
  const [connectingSlack, setConnectingSlack] = useState(false);
  const [disconnectingSlack, setDisconnectingSlack] = useState(false);
  const [sendingTestMessage, setSendingTestMessage] = useState(false);
  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [loadingProfile, setLoadingProfile] = useState(true);
  const slackCallbackProcessed = useRef(false);

  // Fetch user profile on mount
  useEffect(() => {
    getUserProfile()
      .then((profile) => {
        setUserProfile(profile);
      })
      .catch(() => {})
      .finally(() => setLoadingProfile(false));
  }, []);

  // Handle Slack OAuth callback
  useEffect(() => {
    const isSlackCallback = searchParams.get("slack_callback") === "true";
    const success = searchParams.get("success") === "true";
    const code = searchParams.get("code");
    const state = searchParams.get("state");

    // Backend already processed the callback and redirected with success=true
    if (isSlackCallback && success && !slackCallbackProcessed.current) {
      slackCallbackProcessed.current = true;

      // Clear URL params
      setSearchParams({});

      // Backend already handled the OAuth exchange, just refresh the profile
      toast.success("Slack connected successfully!");
      getUserProfile()
        .then((profile) => {
          setUserProfile(profile);
        })
        .catch((err) => {
          toast.error(
            err instanceof Error ? err.message : "Failed to refresh profile",
          );
        });
    }
    // Legacy: Frontend handles OAuth exchange (if code and state are present)
    else if (isSlackCallback && code && state && !slackCallbackProcessed.current) {
      slackCallbackProcessed.current = true;

      // Clear URL params
      setSearchParams({});

      // Exchange code for token
      exchangeSlackCode(code, state)
        .then(() => {
          toast.success("Slack connected successfully!");
          return getUserProfile();
        })
        .then((profile) => {
          setUserProfile(profile);
        })
        .catch((err) => {
          toast.error(
            err instanceof Error ? err.message : "Failed to connect Slack",
          );
        });
    }
  }, [searchParams, setSearchParams]);

  const slackConnected = userProfile?.slack_connected ?? false;

  const handleConnectSlack = async () => {
    if (!user) return;

    setConnectingSlack(true);
    try {
      const { auth_url } = await getSlackConnectUrl();
      window.location.href = auth_url;
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to connect Slack",
      );
      setConnectingSlack(false);
    }
  };

  const handleDisconnectSlack = async () => {
    if (!user || !userProfile) return;

    setDisconnectingSlack(true);
    try {
      await disconnectSlack();
      const profile = await getUserProfile();
      setUserProfile(profile);
      toast.success("Slack disconnected");
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to disconnect Slack",
      );
    } finally {
      setDisconnectingSlack(false);
    }
  };

  const handleTestMessage = async () => {
    if (!user) return;

    setSendingTestMessage(true);
    try {
      await sendSlackTestMessage();
      toast.success("Test message sent! Check your Slack DMs.");
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to send test message",
      );
    } finally {
      setSendingTestMessage(false);
    }
  };


  return (
    <div className="space-y-8 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-foreground">Settings</h1>
        <p className="text-muted-foreground">
          Manage your account and preferences
        </p>
      </div>

      {/* Profile */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <User className="w-5 h-5 text-primary" />
            Profile
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-4">
            <Avatar className="h-16 w-16">
              <AvatarImage src={user?.avatar_url} alt={user?.login} />
              <AvatarFallback>
                {user?.login?.charAt(0).toUpperCase()}
              </AvatarFallback>
            </Avatar>

            <div>
              <p className="font-semibold text-lg text-foreground">
                {user?.name || user?.login}
              </p>
              <p className="text-muted-foreground">@{user?.login}</p>
              {user?.email && (
                <p className="text-sm text-muted-foreground">{user.email}</p>
              )}
            </div>
          </div>

          <div className="mt-4 pt-4 border-t border-border">
            <Button variant="outline" asChild>
              <a
                href={`https://github.com/${user?.login}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                <Github className="w-4 h-4" />
                View GitHub Profile
                <ExternalLink className="w-4 h-4" />
              </a>
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Notifications */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bell className="w-5 h-5 text-primary" />
            Notifications
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Loading State */}
          {loadingProfile ? (
            <div className="flex items-center justify-center p-8">
              <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
            </div>
          ) : slackConnected && userProfile ? (
            /* Connected State - Show full profile */
            <div className="p-4 rounded-lg bg-surface-primary">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3 flex-1">
                  {userProfile.slack_avatar ? (
                    <img
                      src={userProfile.slack_avatar}
                      alt={userProfile.slack_display_name || "Slack user"}
                      className="w-12 h-12 rounded-lg"
                    />
                  ) : (
                    <div className="w-12 h-12 rounded-lg bg-[#611f69] dark:bg-[#E01E5A] flex items-center justify-center">
                      <svg
                        className="w-7 h-7 text-white"
                        viewBox="0 0 24 24"
                        fill="currentColor"
                      >
                        <path d="M5.042 15.165a2.528 2.528 0 0 1-2.52 2.523A2.528 2.528 0 0 1 0 15.165a2.527 2.527 0 0 1 2.522-2.52h2.52v2.52zm1.271 0a2.527 2.527 0 0 1 2.521-2.52 2.527 2.527 0 0 1 2.521 2.52v6.313A2.528 2.528 0 0 1 8.834 24a2.528 2.528 0 0 1-2.521-2.522v-6.313zM8.834 5.042a2.528 2.528 0 0 1-2.521-2.52A2.528 2.528 0 0 1 8.834 0a2.528 2.528 0 0 1 2.521 2.522v2.52H8.834zm0 1.271a2.528 2.528 0 0 1 2.521 2.521 2.528 2.528 0 0 1-2.521 2.521H2.522A2.528 2.528 0 0 1 0 8.834a2.528 2.528 0 0 1 2.522-2.521h6.312zm10.124 2.521a2.528 2.528 0 0 1 2.52-2.521A2.528 2.528 0 0 1 24 8.834a2.528 2.528 0 0 1-2.522 2.521h-2.52V8.834zm-1.271 0a2.528 2.528 0 0 1-2.521 2.521 2.528 2.528 0 0 1-2.521-2.521V2.522A2.528 2.528 0 0 1 15.166 0a2.528 2.528 0 0 1 2.521 2.522v6.312zm-2.521 10.124a2.528 2.528 0 0 1 2.521 2.52A2.528 2.528 0 0 1 15.166 24a2.528 2.528 0 0 1-2.521-2.522v-2.52h2.521zm0-1.271a2.528 2.528 0 0 1-2.521-2.521 2.528 2.528 0 0 1 2.521-2.521h6.312A2.528 2.528 0 0 1 24 15.166a2.528 2.528 0 0 1-2.522 2.521h-6.312z" />
                      </svg>
                    </div>
                  )}
                  <div>
                    <p className="font-semibold text-foreground">
                      {userProfile.slack_display_name ||
                        userProfile.slack_username ||
                        "Slack User"}
                    </p>
                    {userProfile.slack_username && (
                      <p className="text-sm text-muted-foreground">
                        @{userProfile.slack_username}
                      </p>
                    )}
                    <p className="text-xs text-green-500 flex items-center gap-1">
                      <Check className="w-3 h-3" />
                      {userProfile.slack_team_name || "Connected"}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    onClick={handleTestMessage}
                    disabled={sendingTestMessage}
                    variant="outline"
                    size="sm"
                    className="border-blue-500/40 bg-blue-500/10 text-blue-700 hover:bg-blue-500/20 hover:border-blue-500/50 dark:border-blue-400/50 dark:bg-blue-500/10 dark:text-blue-300 dark:hover:bg-blue-500/20"
                  >
                    {sendingTestMessage ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Bell className="w-4 h-4" />
                    )}
                    Test Message
                  </Button>
                  <AlertDialog>
                    <AlertDialogTrigger asChild>
                      <Button
                        disabled={disconnectingSlack}
                        variant="outline"
                        size="sm"
                        className="text-destructive border-destructive/30 hover:bg-destructive/10"
                      >
                        {disconnectingSlack ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <X className="w-4 h-4" />
                        )}
                        Disconnect
                      </Button>
                    </AlertDialogTrigger>
                    <AlertDialogContent>
                      <AlertDialogHeader>
                        <AlertDialogTitle>Disconnect Slack?</AlertDialogTitle>
                        <AlertDialogDescription>
                          You will no longer receive Slack DMs when fixes or PRs
                          are ready. You can reconnect at any time.
                        </AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogCancel>Cancel</AlertDialogCancel>
                        <AlertDialogAction
                          onClick={handleDisconnectSlack}
                          className="bg-destructive hover:bg-destructive/90"
                        >
                          Disconnect
                        </AlertDialogAction>
                      </AlertDialogFooter>
                    </AlertDialogContent>
                  </AlertDialog>
                </div>
              </div>
              <p className="text-sm text-muted-foreground">
                Fix-ready and PR notifications will be sent as direct messages to
                this Slack account.
              </p>
            </div>
          ) : (
            /* Not Connected State */
            <div className="flex items-center justify-between p-4 rounded-lg bg-surface-primary">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#611f69] dark:bg-[#E01E5A] flex items-center justify-center">
                  <svg
                    className="w-6 h-6 text-white"
                    viewBox="0 0 24 24"
                    fill="currentColor"
                  >
                    <path d="M5.042 15.165a2.528 2.528 0 0 1-2.52 2.523A2.528 2.528 0 0 1 0 15.165a2.527 2.527 0 0 1 2.522-2.52h2.52v2.52zm1.271 0a2.527 2.527 0 0 1 2.521-2.52 2.527 2.527 0 0 1 2.521 2.52v6.313A2.528 2.528 0 0 1 8.834 24a2.528 2.528 0 0 1-2.521-2.522v-6.313zM8.834 5.042a2.528 2.528 0 0 1-2.521-2.52A2.528 2.528 0 0 1 8.834 0a2.528 2.528 0 0 1 2.521 2.522v2.52H8.834zm0 1.271a2.528 2.528 0 0 1 2.521 2.521 2.528 2.528 0 0 1-2.521 2.521H2.522A2.528 2.528 0 0 1 0 8.834a2.528 2.528 0 0 1 2.522-2.521h6.312zm10.124 2.521a2.528 2.528 0 0 1 2.52-2.521A2.528 2.528 0 0 1 24 8.834a2.528 2.528 0 0 1-2.522 2.521h-2.52V8.834zm-1.271 0a2.528 2.528 0 0 1-2.521 2.521 2.528 2.528 0 0 1-2.521-2.521V2.522A2.528 2.528 0 0 1 15.166 0a2.528 2.528 0 0 1 2.521 2.522v6.312zm-2.521 10.124a2.528 2.528 0 0 1 2.521 2.52A2.528 2.528 0 0 1 15.166 24a2.528 2.528 0 0 1-2.521-2.522v-2.52h2.521zm0-1.271a2.528 2.528 0 0 1-2.521-2.521 2.528 2.528 0 0 1 2.521-2.521h6.312A2.528 2.528 0 0 1 24 15.166a2.528 2.528 0 0 1-2.522 2.521h-6.312z" />
                  </svg>
                </div>
                <div>
                  <p className="font-medium text-foreground">Slack</p>
                  <p className="text-sm text-muted-foreground">
                    Connect to receive notifications
                  </p>
                </div>
              </div>
              <Button
                onClick={handleConnectSlack}
                disabled={connectingSlack}
                variant="brand"
              >
                {connectingSlack ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  "Connect Slack"
                )}
              </Button>
            </div>
          )}

          {!loadingProfile && !slackConnected && (
            <>
              <p className="text-sm text-muted-foreground">
                When connected, you&apos;ll get Slack DMs when:
              </p>
              <ul className="text-sm text-muted-foreground space-y-1 ml-4">
                <li>• A fix you requested is generated and ready</li>
                <li>• A pull request is created and ready for your review</li>
                <li>• We need to nudge you about long-running work (with links)</li>
              </ul>
            </>
          )}
        </CardContent>
      </Card>

      {/* GitHub Authorization */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-primary" />
            GitHub Authorization
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="p-4 rounded-lg bg-surface-primary">
            <div className="space-y-3">
              <div>
                <p className="font-medium text-foreground mb-2">
                  Re-authorize Organizations
                </p>
                <p className="text-sm text-muted-foreground mb-4">
                  If you need to grant access to additional organizations or
                  re-authorize existing ones, you can revoke the app in GitHub
                  Settings and log in again. This will show the organization
                  authorization screen where you can select which organizations
                  to grant access to.
                </p>
                <div className="p-3 rounded-md bg-yellow-500/10 border border-yellow-500/20">
                  <p className="text-sm text-yellow-600 dark:text-yellow-400 mb-3">
                    <strong>To re-authorize organizations:</strong>
                  </p>
                  <Button
                    variant="outline"
                    size="sm"
                    asChild
                    className="w-fit"
                  >
                    <a
                      href="https://github.com/settings/applications"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <ExternalLink className="w-4 h-4 mr-2" />
                      Open GitHub Settings
                    </a>
                  </Button>
                  <p className="text-xs text-yellow-600/80 dark:text-yellow-400/80 mt-3">
                    Look for <strong>{bot_name}</strong> (or your deployment&apos;s OAuth app name) in the
                    Authorized OAuth Apps section and click "Revoke". Then log
                    in again to see the organization authorization screen.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Danger Zone */}
      <Card className="border-destructive/30">
        <CardHeader>
          <CardTitle className="text-destructive">Danger Zone</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium text-foreground">Sign Out</p>
              <p className="text-sm text-muted-foreground">
                Sign out of your account on this device
              </p>
            </div>
            <Button onClick={logout} variant="brand">
              <LogOut className="w-4 h-4" />
              Sign Out
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
