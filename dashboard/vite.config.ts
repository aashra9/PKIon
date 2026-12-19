import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const BACKEND = "http://127.0.0.1:8000";

const proxied = [
  "/health",
  "/certificates",
  "/ca",
  "/root.pem",
  "/chain.pem",
  "/crl",
  "/ocsp",
  "/pqc",
  "/metrics",
  "/issuance",
];

export default defineConfig({
  // Served by FastAPI under /dashboard/ in production.
  base: "/dashboard/",
  plugins: [react()],
  server: {
    proxy: Object.fromEntries(proxied.map((path) => [path, BACKEND])),
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    globals: true,
  },
});
