import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { buildCsp } from "./csp.ts";

function cspPlugin(env: Record<string, string>): Plugin {
  return {
    name: "inject-production-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "</title>",
        `</title><meta http-equiv="Content-Security-Policy" content="${buildCsp(env)}" />`,
      );
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  return {
    plugins: [react(), cspPlugin(env)],
    server: {
      proxy: {
        "/api": { target: env.VITE_BACKEND_URL || "http://127.0.0.1:8080", changeOrigin: false },
        "/health": { target: env.VITE_BACKEND_URL || "http://127.0.0.1:8080", changeOrigin: false },
      },
    },
    test: { environment: "jsdom", setupFiles: ["./src/test/setup.ts"] },
  };
});
