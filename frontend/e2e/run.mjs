// Only launch fresh loopback fixtures. No URL flag and no reuse of an existing service.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const frontend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repository = path.dirname(frontend);
const freePort = () => new Promise((resolve, reject) => {
  const probe = createServer();
  probe.once("error", reject);
  probe.listen(0, "127.0.0.1", () => {
    const address = probe.address();
    if (address === null || typeof address === "string") return reject(new Error("Loopback port unavailable"));
    probe.close((error) => error ? reject(error) : resolve(address.port));
  });
});

const apiPort = await freePort();
let webPort = await freePort();
while (apiPort === webPort) webPort = await freePort();
const directory = path.join(repository, "var", "browser-acceptance", randomUUID());
mkdirSync(directory, { recursive: true, mode: 0o700 });
const localPython = path.join(repository, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const python = process.env.ART_BROWSER_PYTHON || (existsSync(localPython) ? localPython : "python");
// A fixture must never inherit an operator's production composition or a Vite token destination.
const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("ART_") && !key.startsWith("VITE_")));
Object.assign(environment, {
  ART_BROWSER_API_PORT: String(apiPort), ART_BROWSER_WEB_PORT: String(webPort),
  ART_BROWSER_STATE_DIR: directory, ART_BROWSER_PYTHON: python,
  VITE_AUTH_MODE: "development", VITE_BACKEND_URL: `http://127.0.0.1:${apiPort}`,
});
const cli = path.join(frontend, "node_modules", "@playwright", "test", "cli.js");
const child = spawn(process.execPath, [cli, "test", "--config", "playwright.config.ts", ...process.argv.slice(2)], {
  cwd: frontend, env: environment, stdio: ["inherit", "pipe", "pipe"], windowsHide: true,
});
const redact = (value) => value
  .replace(/Bearer\s+[^\s<>"']+/gi, "Bearer [redacted]")
  .replace(/development:[^\s<>"'`]+/gi, "[development identity redacted]")
  .replace(/\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g, "[token redacted]");
const forward = (stream, target) => {
  let buffer = "";
  stream.setEncoding("utf8");
  stream.on("data", (value) => {
    buffer += value;
    let newline;
    while ((newline = buffer.indexOf("\n")) !== -1) {
      target.write(redact(buffer.slice(0, newline + 1)).slice(0, 16_384));
      buffer = buffer.slice(newline + 1);
    }
    if (buffer.length > 65_536) { target.write("[oversized browser diagnostic omitted]\n"); buffer = ""; }
  });
  stream.on("end", () => { if (buffer) target.write(redact(buffer).slice(0, 16_384)); });
};
forward(child.stdout, process.stdout);
forward(child.stderr, process.stderr);
child.on("error", () => { console.error("Browser acceptance could not start."); process.exitCode = 2; });
child.on("close", (code) => {
  process.exitCode = code ?? 2;
  const report = path.join(directory, "junit.xml");
  if (existsSync(report)) {
    const content = readFileSync(report, "utf8");
    if (Buffer.byteLength(content, "utf8") > 2 * 1024 * 1024) {
      writeFileSync(report, '<testsuites><testsuite name="browser-report" tests="1" failures="1"><testcase name="bounded-report"><failure message="Browser report exceeded its byte budget" /></testcase></testsuite></testsuites>');
      process.exitCode = 2;
    } else writeFileSync(report, redact(content));
  }
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
