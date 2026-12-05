import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const python = process.env.ART_BROWSER_PYTHON;
if (!python) throw new Error("Browser fixture Python executable is missing");
const child = spawn(python, [path.join(repository, "scripts", "start_browser_test_api.py")], {
  cwd: repository, env: process.env, stdio: "inherit", windowsHide: true,
});
child.on("error", () => { console.error("Isolated browser API could not start."); process.exitCode = 2; });
child.on("exit", (code) => { process.exitCode = code ?? 2; });
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
