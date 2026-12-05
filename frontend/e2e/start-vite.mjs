import { createServer } from "vite";

const port = Number(process.env.ART_BROWSER_WEB_PORT);
if (!Number.isInteger(port) || port < 1024 || port > 65535 || process.env.VITE_AUTH_MODE !== "development") {
  throw new Error("Browser fixture requires its isolated development configuration");
}
const server = await createServer({ server: { host: "127.0.0.1", port, strictPort: true } });
await server.listen();
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => void server.close().then(() => process.exit(0)));
