import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import "./index.css";
import { FRONTEND_VERSION } from "./version";
import { getVersion } from "./lib/api";

// Set dark mode by default
document.documentElement.classList.add("dark");

// Initialize app version on window object for console access
async function initializeAppVersion() {
  try {
    const versionInfo = await getVersion();
    // Override backend version with frontend version from our file
    (window as any).app_version = {
      frontend: FRONTEND_VERSION,
      backend: versionInfo.backend,
    };
    console.log("App version initialized:", (window as any).app_version);
  } catch (error) {
    // Fallback if backend is unavailable
    (window as any).app_version = {
      frontend: FRONTEND_VERSION,
      backend: "unknown",
    };
    console.warn("Failed to fetch backend version, using fallback:", error);
  }
}

// Initialize version immediately
initializeAppVersion();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <BrowserRouter>
    <App />
  </BrowserRouter>,
);
