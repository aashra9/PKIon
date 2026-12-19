# Security dashboard

A React single-page app that turns the PKIon API into an operator view:
certificate lifecycle, cryptographic inventory, and live PQC migration
reporting. It is a local demo UI, not a hardened console.

## Architecture

```text
Browser (React SPA)
   |  same-origin fetch: /health /metrics /ca /certificates /pqc/report ...
   v
FastAPI app (pkion.api)
   |-- /dashboard/*   static files from dashboard/dist (when built)
   |-- /...           JSON API backed by SQLite + CA files
   v
PKI directory (metadata.sqlite3, issued/*.crt, CA keys, audit.log)
```

- **Build:** Vite + React + TypeScript (`dashboard/`), `base: "/dashboard/"`.
- **Serve:** FastAPI mounts `dashboard/dist` at `/dashboard` when the
  directory exists (`PKION_DASHBOARD_DIR` overrides the location). `/`
  redirects there once mounted.
- **Development:** `npm run dev` serves the SPA on port 5173 and proxies the
  API paths to `http://127.0.0.1:8000`; CORS allows those origins
  (`PKION_CORS_ORIGINS`).
- No external assets, fonts, or CDNs: the dashboard works offline.

## Views

| View | Data source | Purpose |
|---|---|---|
| Overview | `/health`, `/metrics`, `/ca` | API/issuer status, CA algorithms and fingerprints, lifecycle counters |
| Lifecycle | `/certificates`, `/issuance/options` | Filter by status (valid/expiring/expired/revoked/renewed), inspect a certificate, issue or revoke |
| Inventory | `/ca`, `/certificates` | Algorithm distribution and PQC readiness for CA and leaf certificates |
| PQC report | `/pqc/report` | Runs the benchmark live, renders results and recommendations, downloads Markdown |

## Backend additions

| Endpoint | Response |
|---|---|
| `GET /ca` | Root and issuing CA subject, key/signature algorithm, validity, SHA-256 fingerprint |
| `GET /metrics` | `total`, `valid`, `expiring_30d`, `expired`, `revoked`, `renewed` |
| `GET /issuance/options` | Accepted kinds, revocation reasons, maximum validity |
| `GET /pqc/report?iterations=N&format=json|markdown` | Live signature/KEM benchmarks, capabilities, recommendations |

Certificate summaries now include `public_key_algorithm` and
`signature_algorithm`, recorded in SQLite at issuance (schema v4).

## Write actions and the API token

- Issuing and revoking use the existing `POST /certificates` and
  `POST /certificates/{serial}/revoke` endpoints.
- Reads are open. When `PKION_API_TOKEN` is set, the UI's token field is sent
  as `Authorization: Bearer ...` on writes.
- The token is kept in `sessionStorage` only (cleared when the tab closes) and
  never written to the PKI directory.

## Build and run

```bash
# Production-style: build once, let FastAPI serve it
cd dashboard && npm ci && npm run build && cd ..
PKION_HOME=./var/pki uvicorn pkion.api:app
# open http://127.0.0.1:8000/dashboard/

# Development with hot reload
cd dashboard && npm run dev   # http://localhost:5173/dashboard/
```

Docker builds the dashboard in a Node stage and serves it from the API image.

## Tests

- Backend: `pytest` (the static-serving test skips when `dashboard/dist` is absent).
- Frontend: `npm test` (Vitest + Testing Library).

## Security notes

- The API has no authorization on reads, so anyone who can reach the port can
  list certificate metadata. Bind to localhost.
- `sessionStorage` is readable by any script in the page; a real deployment
  should terminate TLS, use an HttpOnly cookie or a dedicated auth flow, and
  add a Content-Security-Policy.
- React escapes rendered values, and the app renders no HTML from the API.
- `/pqc/report` performs expensive key generation and is unauthenticated
  (like other reads). It is a denial-of-service risk if the API is exposed;
  keep it local or put it behind the token and rate limiting.
- CORS is limited to the configured dev origins; there are no wildcard
  origins by default.
