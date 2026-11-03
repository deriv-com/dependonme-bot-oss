import { Github, Loader2, Moon, Sun } from "lucide-react";
import { useAuth } from "@/src/hooks/useAuth";
import { useTheme } from "@/src/hooks/useTheme";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

type LoginRequiredViewProps = {
  /** Shown above the sign-in button (e.g. app vs admin). */
  title?: string;
  description?: string;
};

/**
 * Full-viewport sign-in prompt. Used when a protected route loads without a session
 * so the URL (e.g. /app/repos?…) stays in the address bar and return-after-OAuth works.
 */
export function LoginRequiredView({
  title = "Sign in to continue",
  description = "Sign in with GitHub to access DependOnMe. After you authorize, you will return to the page you opened.",
}: LoginRequiredViewProps) {
  const { login, isLoggingIn } = useAuth();
  const { theme, toggleTheme } = useTheme();

  const logoSrc =
    theme === "dark"
      ? "/asset/images/logo.svg"
      : "/asset/images/logo-light.svg";

  return (
    <div className="min-h-screen flex flex-col bg-background">
      <header className="flex items-center justify-between px-4 py-3 border-b border-border md:px-8">
        <img src={logoSrc} alt="DependOnMe" className="h-9 md:h-10" />
        <Button
          type="button"
          onClick={toggleTheme}
          variant="ghost"
          size="icon-sm"
          title={theme === "dark" ? "Light mode" : "Dark mode"}
        >
          {theme === "dark" ? (
            <Sun className="w-5 h-5" />
          ) : (
            <Moon className="w-5 h-5" />
          )}
        </Button>
      </header>

      <div className="flex-1 flex items-center justify-center p-4">
        <Card className="w-full max-w-md shadow-lg border-border">
          <CardHeader className="text-center space-y-1">
            <CardTitle className="text-xl">{title}</CardTitle>
            <CardDescription className="text-base">{description}</CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center pb-6">
            <Button
              type="button"
              size="lg"
              className="gap-2 min-w-[240px]"
              onClick={() => void login()}
              disabled={isLoggingIn}
            >
              {isLoggingIn ? (
                <Loader2 className="h-5 w-5 animate-spin" />
              ) : (
                <Github className="h-5 w-5" />
              )}
              Continue with GitHub
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
