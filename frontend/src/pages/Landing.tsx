import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import {
  Github,
  Sparkles,
  Bell,
  Zap,
  ArrowRight,
  GitBranch,
  Scan,
  CheckCircle,
  ShieldCheck,
  Sun,
  Moon,
  Loader2,
  Target,
  FileText,
  GitPullRequest,
  Workflow,
} from "lucide-react";
import { useAuth } from "@/src/hooks/useAuth";
import { useTheme } from "@/src/hooks/useTheme";
import { usePublicConfig } from "@/src/hooks/usePublicConfig";
import { useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";

const features = [
  {
    icon: ShieldCheck,
    title: "Unified Security Dashboard",
    description:
      "View all Dependabot, secret scanning, and code scanning alerts across all repositories in one centralized dashboard.",
    gradient: "from-blue-500/10 to-cyan-500/10",
    iconColor: "text-blue-500",
  },
  {
    icon: Sparkles,
    title: "AI-Powered Fix Suggestions",
    description:
      "Get intelligent, context-aware, AI-powered fix suggestions. Review, edit, and commit fixes with a single click.",
    gradient: "from-purple-500/10 to-pink-500/10",
    iconColor: "text-purple-500",
  },
  {
    icon: FileText,
    title: "Bulk Fix Generation",
    description:
      "Generate fixes for all issues in a repository at once. Get a summary of changes and create PRs with comprehensive fixes automatically.",
    gradient: "from-green-500/10 to-emerald-500/10",
    iconColor: "text-green-500",
  },
  {
    icon: Bell,
    title: "Slack Notifications",
    description:
      "Receive instant Slack DMs when critical security issues are detected. Stay informed without checking dashboards constantly.",
    gradient: "from-orange-500/10 to-amber-500/10",
    iconColor: "text-orange-500",
  },
  {
    icon: Zap,
    title: "Automated Scanning",
    description:
      "Schedule automatic security scans (daily, weekly, or monthly) to continuously monitor your repositories for new vulnerabilities.",
    gradient: "from-yellow-500/10 to-orange-500/10",
    iconColor: "text-yellow-600 dark:text-yellow-500",
  },
  {
    icon: GitPullRequest,
    title: "One-Click PR Creation",
    description:
      "Create pull requests directly from the dashboard with AI-generated fixes, complete with descriptions and test plans.",
    gradient: "from-indigo-500/10 to-blue-500/10",
    iconColor: "text-indigo-500",
  },
];

const setupSteps = [
  {
    step: "1",
    icon: Github,
    title: "Connect GitHub Account",
    description:
      "Sign in with GitHub and grant access to your repositories. Admin permissions required for repos you want to monitor.",
  },
  {
    step: "2",
    icon: Target,
    title: "Subscribe to Repositories",
    description:
      "Select repositories to monitor and configure scan frequency. Choose between daily, weekly, or monthly automated scans.",
  },
  {
    step: "3",
    icon: Scan,
    title: "Automatic Security Scanning",
    description:
      "DependOnMe automatically scans for Dependabot alerts, secret leaks, and code vulnerabilities. Get notified via Slack instantly.",
  },
  {
    step: "4",
    icon: Sparkles,
    title: "Review & Apply AI Fixes",
    description:
      "Review issues in the dashboard, get AI-generated fix suggestions, and commit directly to your repo or create PRs with one click.",
  },
];

const containerVariants = {
  hidden: { opacity: 0 },
  visible: {
    opacity: 1,
    transition: {
      staggerChildren: 0.1,
    },
  },
};

const itemVariants = {
  hidden: { opacity: 0, y: 20 },
  visible: {
    opacity: 1,
    y: 0,
    transition: {
      duration: 0.5,
    },
  },
};

const fadeInUp = {
  hidden: { opacity: 0, y: 60 },
  visible: {
    opacity: 1,
    y: 0,
    transition: {
      duration: 0.6,
    },
  },
};

export function Landing() {
  const { login, isAuthenticated, isLoading, isLoggingIn } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { bot_name, org_display_name, project_url } = usePublicConfig();
  const navigate = useNavigate();

  useEffect(() => {
    if (isAuthenticated) {
      navigate("/app");
    }
  }, [isAuthenticated, navigate]);

  const logoSrc =
    theme === "dark"
      ? "/asset/images/logo.svg"
      : "/asset/images/logo-light.svg";

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <motion.div
          initial={{ opacity: 0, scale: 0.9 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.3 }}
          className="flex flex-col items-center gap-3"
        >
          <Loader2 className="w-8 h-8 animate-spin text-primary" />
          <p className="text-sm text-muted-foreground">Loading...</p>
        </motion.div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <motion.header
        initial={{ y: -100, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ duration: 0.5 }}
        className="fixed top-0 left-0 right-0 z-50 bg-background/80 backdrop-blur-lg border-b border-border"
      >
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <motion.div
            initial={{ opacity: 0, x: -20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: 0.2, duration: 0.5 }}
            className="flex items-center gap-3"
          >
            <img src={logoSrc} alt="DependOnMe" className="h-12" />
          </motion.div>

          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: 0.2, duration: 0.5 }}
            className="flex items-center gap-2"
          >
            <Button
              onClick={toggleTheme}
              variant="ghost"
              size="icon-sm"
              title={
                theme === "dark"
                  ? "Switch to light mode"
                  : "Switch to dark mode"
              }
            >
              {theme === "dark" ? (
                <Sun className="w-4 h-4" />
              ) : (
                <Moon className="w-4 h-4" />
              )}
            </Button>
            <Button
              onClick={login}
              variant="ghost"
              size="icon-sm"
              disabled={isLoggingIn}
              title={isLoggingIn ? "Connecting..." : "Sign in with GitHub"}
            >
              {isLoggingIn ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Github className="w-4 h-4" />
              )}
            </Button>
          </motion.div>
        </div>
      </motion.header>

      {/* Hero Section */}
      <section className="pt-32 pb-20 px-6 relative overflow-hidden">
        {/* Background Gradient */}
        <div className="absolute inset-0 bg-gradient-to-b from-primary/5 via-transparent to-transparent" />
        <div className="absolute top-20 left-1/4 w-96 h-96 bg-primary/10 rounded-full blur-3xl" />
        <div className="absolute top-40 right-1/4 w-96 h-96 bg-purple-500/10 rounded-full blur-3xl" />

        <div className="max-w-5xl mx-auto text-center relative z-10">
          <motion.div
            initial={{ opacity: 0, y: 30 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
          >
            <motion.div
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ duration: 0.5, delay: 0.1 }}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full bg-primary/10 text-primary text-sm font-medium mb-6 border border-primary/20"
            >
              <Sparkles className="w-4 h-4" />
              AI-Powered Security Monitoring
            </motion.div>

            <motion.h1
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: 0.2 }}
              className="text-5xl md:text-7xl font-bold leading-tight mb-6 text-foreground"
            >
              Secure Your Code with{" "}
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-primary via-purple-500 to-pink-500">
                AI Assistance
              </span>
            </motion.h1>

            <motion.p
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: 0.3 }}
              className="text-xl text-muted-foreground mb-10 max-w-3xl mx-auto leading-relaxed"
            >
              Monitor GitHub security vulnerabilities across all your
              repositories. Get intelligent, AI-powered fix suggestions and
              instant Slack notifications when critical issues need your
              attention.
            </motion.p>

            <motion.div
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: 0.4 }}
              className="flex justify-center"
            >
              <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                <Button
                  onClick={login}
                  variant="black"
                  size="lg"
                  disabled={isLoggingIn}
                  className="relative overflow-hidden group text-lg px-10 py-7 shadow-xl"
                >
                  <span className="relative z-10 flex items-center gap-3">
                    {isLoggingIn ? (
                      <Loader2 className="w-5 h-5 animate-spin" />
                    ) : (
                      <Github className="w-5 h-5" />
                    )}
                    {isLoggingIn ? "Connecting to GitHub..." : "Get Started"}
                    {!isLoggingIn && <ArrowRight className="w-5 h-5" />}
                  </span>
                  <motion.div
                    className="absolute inset-0 bg-gradient-to-r from-primary/20 to-transparent"
                    initial={{ x: "-100%" }}
                    whileHover={{ x: "100%" }}
                    transition={{ duration: 0.6 }}
                  />
                </Button>
              </motion.div>
            </motion.div>
          </motion.div>
        </div>
      </section>

      {/* Interactive Demo Section */}
      <section className="py-20 px-6 bg-surface-primary relative overflow-hidden">
        <div className="max-w-7xl mx-auto">
          <motion.div
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true, margin: "-100px" }}
            variants={fadeInUp}
            className="text-center mb-16"
          >
            <h2 className="text-3xl md:text-4xl font-bold mb-4 text-foreground">
              Fix Issues in Seconds
            </h2>
            <p className="text-lg text-muted-foreground max-w-2xl mx-auto">
              Choose your workflow: One-click fixes or copy prompts for your
              local AI tools
            </p>
          </motion.div>

          <div className="relative">
            <div className="grid lg:grid-cols-2 gap-12 items-start">
              {/* One-Click Fix Demo */}
            <motion.div
              initial={{ opacity: 0, x: -50 }}
              whileInView={{ opacity: 1, x: 0 }}
              viewport={{ once: true }}
              transition={{ duration: 0.6 }}
              className="space-y-6"
            >
              <div className="flex items-center gap-3 mb-6">
                <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-green-500 to-emerald-600 flex items-center justify-center">
                  <CheckCircle className="w-6 h-6 text-white" />
                </div>
                <h3 className="text-2xl font-bold text-foreground">
                  One-Click Fix
                </h3>
              </div>

              <p className="text-muted-foreground mb-6">
                AI analyzes the vulnerability and generates a fix. Review
                the changes and commit directly to your repository with a single
                click.
              </p>

              {/* Animated Card */}
              <motion.div
                whileHover={{ scale: 1.02 }}
                transition={{ duration: 0.3 }}
                className="relative"
              >
                <Card className="border-2 border-border/50 overflow-hidden bg-gradient-to-br from-background to-surface-primary">
                  <CardContent className="p-6 space-y-4">
                    {/* Mock Issue */}
                    <div className="flex items-start gap-3">
                      <div className="w-2 h-2 rounded-full bg-red-500 mt-2" />
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                          <span className="text-xs font-medium px-2 py-1 rounded-full bg-red-500/10 text-red-500 border border-red-500/20">
                            HIGH
                          </span>
                          <span className="text-xs text-muted-foreground">
                            Dependabot Alert
                          </span>
                        </div>
                        <h4 className="font-semibold text-sm mb-1">
                          Prototype Pollution in lodash
                        </h4>
                        <p className="text-xs text-muted-foreground">
                          package.json • lodash 4.17.15 → 4.17.21
                        </p>
                      </div>
                    </div>

                    {/* AI Fix Section */}
                    <motion.div
                      initial={{ opacity: 0, height: 0 }}
                      animate={{ opacity: 1, height: "auto" }}
                      transition={{ delay: 0.5, duration: 0.5 }}
                      className="border-t border-border pt-4"
                    >
                      <div className="flex items-center gap-2 mb-3">
                        <Sparkles className="w-4 h-4 text-purple-500" />
                        <span className="text-xs font-medium text-purple-500">
                          AI-Generated Fix
                        </span>
                      </div>

                      <div className="bg-surface-primary rounded-lg p-3 text-xs font-mono mb-4">
                        <div className="flex items-center gap-2 mb-2 text-muted-foreground">
                          <FileText className="w-3 h-3" />
                          <span>package.json</span>
                        </div>
                        <div className="space-y-1">
                          <div className="text-red-400">- "lodash": "4.17.15"</div>
                          <div className="text-green-400">+ "lodash": "4.17.21"</div>
                        </div>
                      </div>

                      <motion.div
                        whileHover={{ scale: 1.05 }}
                        whileTap={{ scale: 0.95 }}
                      >
                        <Button
                          className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700 text-white"
                          size="sm"
                        >
                          <CheckCircle className="w-4 h-4" />
                          Commit Fix to Repository
                          <ArrowRight className="w-4 h-4" />
                        </Button>
                      </motion.div>
                    </motion.div>
                  </CardContent>
                </Card>

                {/* Animated Success */}
                <motion.div
                  initial={{ opacity: 0, scale: 0.8, y: 20 }}
                  animate={{ opacity: 1, scale: 1, y: 0 }}
                  transition={{ delay: 1.5, duration: 0.5 }}
                  className="absolute -bottom-4 -right-4 bg-green-500 text-white rounded-2xl px-4 py-2 shadow-lg flex items-center gap-2"
                >
                  <CheckCircle className="w-5 h-5" />
                  <span className="text-sm font-medium">Fix committed!</span>
                </motion.div>
              </motion.div>
            </motion.div>

            {/* Copy Prompt Demo */}
            <motion.div
              initial={{ opacity: 0, x: 50 }}
              whileInView={{ opacity: 1, x: 0 }}
              viewport={{ once: true }}
              transition={{ duration: 0.6 }}
              className="space-y-6"
            >
              <div className="flex items-center gap-3 mb-6">
                <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center">
                  <FileText className="w-6 h-6 text-white" />
                </div>
                <h3 className="text-2xl font-bold text-foreground">
                  Copy Prompt
                </h3>
              </div>

              <p className="text-muted-foreground mb-6">
                Prefer using your local AI tools? Copy the detailed prompt with
                full context and use it in Cursor, GitHub Copilot, or any other
                AI assistant.
              </p>

              {/* Animated Card */}
              <motion.div
                whileHover={{ scale: 1.02 }}
                transition={{ duration: 0.3 }}
                className="relative"
              >
                <Card className="border-2 border-border/50 overflow-hidden bg-gradient-to-br from-background to-surface-primary">
                  <CardContent className="p-6 space-y-4">
                    {/* Mock Issue */}
                    <div className="flex items-start gap-3">
                      <div className="w-2 h-2 rounded-full bg-orange-500 mt-2" />
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                          <span className="text-xs font-medium px-2 py-1 rounded-full bg-orange-500/10 text-orange-500 border border-orange-500/20">
                            CRITICAL
                          </span>
                          <span className="text-xs text-muted-foreground">
                            Secret Scanning
                          </span>
                        </div>
                        <h4 className="font-semibold text-sm mb-1">
                          AWS Access Key Exposed
                        </h4>
                        <p className="text-xs text-muted-foreground">
                          config.js:23
                        </p>
                      </div>
                    </div>

                    {/* Prompt Section */}
                    <motion.div
                      initial={{ opacity: 0, height: 0 }}
                      animate={{ opacity: 1, height: "auto" }}
                      transition={{ delay: 0.5, duration: 0.5 }}
                      className="border-t border-border pt-4"
                    >
                      <div className="flex items-center gap-2 mb-3">
                        <Sparkles className="w-4 h-4 text-blue-500" />
                        <span className="text-xs font-medium text-blue-500">
                          Generated Prompt
                        </span>
                      </div>

                      <div className="bg-surface-primary rounded-lg p-3 mb-4 max-h-32 overflow-hidden relative">
                        <div className="text-xs text-muted-foreground space-y-2 font-mono">
                          <p>Fix the exposed AWS access key in config.js</p>
                          <p className="text-[10px]">File: config.js, Line: 23</p>
                          <p className="text-[10px]">
                            Issue: Hardcoded AWS credentials detected...
                          </p>
                        </div>
                        <div className="absolute inset-x-0 bottom-0 h-12 bg-gradient-to-t from-surface-primary to-transparent" />
                      </div>

                      <motion.div
                        whileHover={{ scale: 1.05 }}
                        whileTap={{ scale: 0.95 }}
                      >
                        <Button
                          className="bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700 text-white"
                          size="sm"
                        >
                          <FileText className="w-4 h-4" />
                          Copy Prompt
                          <ArrowRight className="w-4 h-4" />
                        </Button>
                      </motion.div>
                    </motion.div>
                  </CardContent>
                </Card>

                {/* Animated Success */}
                <motion.div
                  initial={{ opacity: 0, scale: 0.8, y: 20 }}
                  animate={{ opacity: 1, scale: 1, y: 0 }}
                  transition={{ delay: 1.5, duration: 0.5 }}
                  className="absolute -bottom-4 -right-4 bg-blue-500 text-white rounded-2xl px-4 py-2 shadow-lg flex items-center gap-2"
                >
                  <CheckCircle className="w-5 h-5" />
                  <span className="text-sm font-medium">Copied!</span>
                </motion.div>
              </motion.div>

              <motion.div
                initial={{ opacity: 0, y: 20 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true }}
                transition={{ delay: 0.8, duration: 0.5 }}
                className="flex items-center gap-4 pt-4"
              >
                <div className="flex -space-x-2">
                  <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-purple-500 to-pink-500 flex items-center justify-center text-white text-xs font-bold border-2 border-background">
                    C
                  </div>
                  <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-500 to-cyan-500 flex items-center justify-center text-white text-xs font-bold border-2 border-background">
                    CP
                  </div>
                  <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-green-500 to-emerald-500 flex items-center justify-center text-white text-xs font-bold border-2 border-background">
                    CH
                  </div>
                </div>
                <p className="text-xs text-muted-foreground">
                  Works with Cursor, Copilot, ChatGPT, and more
                </p>
              </motion.div>
            </motion.div>
            </div>

            {/* Vertical Divider */}
            <div className="hidden lg:block absolute top-0 left-1/2 -translate-x-1/2 w-px h-full bg-gradient-to-b from-transparent via-border to-transparent" />
          </div>
        </div>
      </section>

      {/* CTA Section */}
      <section className="py-20 px-6 bg-gradient-to-br from-primary/10 via-purple-500/5 to-background relative overflow-hidden">
        <div className="absolute inset-0 bg-grid-white/5" />
        <motion.div
          initial="hidden"
          whileInView="visible"
          viewport={{ once: true }}
          variants={fadeInUp}
          className="max-w-4xl mx-auto text-center relative z-10"
        >
          <h2 className="text-3xl md:text-5xl font-bold mb-6 text-foreground">
            Ready to Secure Your Code?
          </h2>
          <p className="text-lg text-muted-foreground mb-10 max-w-2xl mx-auto">
            Join your team in using AI-powered security monitoring. Setup takes
            less than 5 minutes.
          </p>

          <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
            <Button
              onClick={login}
              variant="black"
              size="lg"
              disabled={isLoggingIn}
              className="text-lg px-10 py-7 shadow-2xl shadow-primary/20"
            >
              {isLoggingIn ? (
                <Loader2 className="w-6 h-6 animate-spin" />
              ) : (
                <Github className="w-6 h-6" />
              )}
              {isLoggingIn ? "Connecting..." : "Connect GitHub Now"}
              {!isLoggingIn && <ArrowRight className="w-6 h-6" />}
            </Button>
          </motion.div>
        </motion.div>
      </section>

      {/* Footer */}
      <motion.footer
        initial={{ opacity: 0 }}
        whileInView={{ opacity: 1 }}
        viewport={{ once: true }}
        transition={{ duration: 0.6 }}
        className="py-8 px-6 border-t border-border bg-background"
      >
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
          <div className="flex items-center gap-2">
            <img src={logoSrc} alt="DependOnMe" className="h-12" />
          </div>
          <p>
            {org_display_name ? <>{org_display_name} • </> : null}
            {bot_name}
            {project_url ? (
              <>
                {" • "}
                <a
                  href={project_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline-offset-4 hover:underline hover:text-foreground"
                >
                  Source
                </a>
              </>
            ) : null}
          </p>
        </div>
      </motion.footer>
    </div>
  );
}
