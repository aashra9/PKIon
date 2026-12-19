import { useState } from "react";

import { api } from "../api";
import type { PqcReport as Report } from "../types";

export default function PqcReport() {
  const [iterations, setIterations] = useState(3);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    setError("");
    try {
      setReport(await api.pqcReport(iterations));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <div className="row">
        <h2>PQC migration report</h2>
        <label>
          Iterations{" "}
          <input
            type="number"
            min={1}
            max={25}
            value={iterations}
            onChange={(event) => setIterations(Number(event.target.value))}
          />
        </label>
        <button onClick={run} disabled={busy}>
          {busy ? "Running…" : "Run benchmark"}
        </button>
      </div>

      {error && <p className="error">{error}</p>}
      {busy && <p className="muted">Benchmarking RSA, ECDSA, Ed25519, ML-DSA, X25519, ML-KEM…</p>}

      {report && (
        <>
          <p>
            <a href={api.pqcMarkdownUrl(iterations)} download="pqc-report.md">
              Download Markdown report
            </a>
          </p>

          <h3>Capabilities</h3>
          <ul className="compact">
            {Object.entries(report.capabilities).map(([key, value]) => (
              <li key={key}>
                <code>{key}</code>: {String(value)}
              </li>
            ))}
          </ul>

          <h3>Signature benchmark</h3>
          <table>
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Backend</th>
                <th>Public key (B)</th>
                <th>Signature (B)</th>
                <th>Sign (ms)</th>
                <th>Verify (ms)</th>
              </tr>
            </thead>
            <tbody>
              {report.signatures.map((row) => (
                <tr key={row.algorithm}>
                  <td>{row.algorithm}</td>
                  <td>{row.backend}</td>
                  <td>{row.public_key_bytes ?? "-"}</td>
                  <td>{row.signature_bytes}</td>
                  <td>{row.sign_ms.toFixed(3)}</td>
                  <td>{row.verify_ms.toFixed(3)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <h3>KEM benchmark</h3>
          <table>
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Backend</th>
                <th>Public key (B)</th>
                <th>Ciphertext (B)</th>
                <th>Encaps (ms)</th>
                <th>Decaps (ms)</th>
              </tr>
            </thead>
            <tbody>
              {report.kems.map((row) => (
                <tr key={row.algorithm}>
                  <td>{row.algorithm}</td>
                  <td>{row.backend}</td>
                  <td>{row.public_key_bytes ?? "-"}</td>
                  <td>{row.ciphertext_bytes}</td>
                  <td>{row.encaps_ms.toFixed(3)}</td>
                  <td>{row.decaps_ms.toFixed(3)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <h3>Recommendations</h3>
          <ul>
            {report.recommendations.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </>
      )}

      {!report && !busy && (
        <p className="muted">
          Runs the benchmark live against the API (a few seconds for the RSA key generation).
        </p>
      )}
    </section>
  );
}
