import { defineConfig, devices } from "@playwright/test";
import path from "node:path";

const port = (name: string): number => {
  const value = Number(process.env[name]);
  if (!Number.isInteger(value) || value < 1024 || value > 65535) throw new Error("Use npm run test:browser to allocate isolated fixture ports.");
  return value;
};
const apiPort = port("ART_BROWSER_API_PORT");
const webPort = port("ART_BROWSER_WEB_PORT");
const directory = process.env.ART_BROWSER_STATE_DIR;
const python = process.env.ART_BROWSER_PYTHON;
if (!directory || !python || apiPort === webPort) throw new Error("Browser fixture configuration is incomplete.");
// The fixed launcher passes the trusted executable to spawn without a shell.
const command = "node e2e/start-api.mjs";

export default defineConfig({
  testDir: "./e2e", testMatch: "**/*.browser.ts", fullyParallel: false, workers: 1,
  forbidOnly: Boolean(process.env.CI), retries: 0, timeout: 60_000, globalTimeout: 300_000,
  expect: { timeout: 10_000 },
  outputDir: path.join(directory, "results"),
  reporter: [["list"], ["junit", { outputFile: path.join(directory, "junit.xml") }]],
  use: {
    baseURL: `http://127.0.0.1:${webPort}`, trace: "off", screenshot: "off", video: "off",
    serviceWorkers: "block", acceptDownloads: false,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    { name: "isolated-api", command, url: `http://127.0.0.1:${apiPort}/health`, reuseExistingServer: false, timeout: 60_000, stdout: "ignore", stderr: "pipe" },
    { name: "isolated-console", command: "node e2e/start-vite.mjs", url: `http://127.0.0.1:${webPort}`, reuseExistingServer: false, timeout: 60_000, stdout: "ignore", stderr: "pipe" },
  ],
});
