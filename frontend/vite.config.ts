import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./"),
    },
  },
  server: {
    port: 4321,
    host: true,
    allowedHosts: ["dependonme.local", "localhost"],
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true,
        // Large admin payloads; avoid premature close (see api.ts resolveApiBase — dev defaults to direct backend).
        timeout: 600_000,
        proxyTimeout: 600_000,
      },
    },
  },
});
