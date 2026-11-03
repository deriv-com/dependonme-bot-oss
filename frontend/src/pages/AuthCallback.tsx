import { useEffect, useState, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Loader2, AlertCircle } from "lucide-react";
import { OAUTH_STATE_KEY, useAuth } from "@/src/hooks/useAuth";
import { consumePostLoginRedirect } from "@/src/lib/postLoginRedirect";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

export function AuthCallback() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { handleCallback } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const isProcessing = useRef(false);

  useEffect(() => {
    // Prevent double execution from React StrictMode
    if (isProcessing.current) {
      return;
    }

    const code = searchParams.get("code");
    const state = searchParams.get("state");
    const errorParam = searchParams.get("error");
    const errorDescription = searchParams.get("error_description");

    if (errorParam) {
      setError(errorDescription || errorParam);
      return;
    }

    if (!code) {
      setError("No authorization code received");
      return;
    }

    // Only finish a sign-in this tab started: the state must match the one stored before
    // redirecting to GitHub. Otherwise someone could sign this browser into their account.
    let expectedState: string | null = null;
    try {
      expectedState = sessionStorage.getItem(OAUTH_STATE_KEY);
      sessionStorage.removeItem(OAUTH_STATE_KEY);
    } catch {
      expectedState = null;
    }
    if (!state || !expectedState || state !== expectedState) {
      setError("This sign-in could not be verified. Please start signing in again.");
      return;
    }

    // Mark as processing to prevent duplicate calls
    isProcessing.current = true;

    handleCallback(code, state)
      .then(() => {
        const next = consumePostLoginRedirect();
        navigate(next ?? "/app", { replace: true });
      })
      .catch((err) => {
        // Only show error if this is the first attempt
        if (isProcessing.current) {
          setError(err.message || "Authentication failed");
        }
      });
  }, [searchParams, handleCallback, navigate]);

  if (error) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-background">
        <Card className="max-w-md text-center">
          <CardContent className="pt-6">
            <AlertCircle className="w-16 h-16 mx-auto mb-4 text-destructive" />
            <h1 className="text-xl font-semibold mb-2 text-foreground">
              Authentication Failed
            </h1>
            <p className="text-muted-foreground mb-6">{error}</p>
            <Button onClick={() => navigate("/")} variant="brand">
              Back to Home
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-background">
      <div className="text-center">
        <Loader2 className="w-12 h-12 animate-spin text-primary mx-auto mb-4" />
        <p className="text-muted-foreground">Authenticating...</p>
      </div>
    </div>
  );
}
