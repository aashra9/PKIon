import type { CaResponse, CertificateSummary } from "../types";

type Props = {
  ca: CaResponse | null;
  certificates: CertificateSummary[];
};

function tally(values: string[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}

function isPqc(name: string | null): boolean {
  if (!name) return false;
  return name.startsWith("ML-DSA") || name.startsWith("ML-KEM") || name.startsWith("SLH-DSA");
}

function AlgorithmTable({ title, rows }: { title: string; rows: [string, number][] }) {
  return (
    <div className="card wide">
      <strong>{title}</strong>
      {rows.length === 0 ? (
        <small>No certificates yet</small>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Algorithm</th>
              <th>Count</th>
              <th>PQC</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, count]) => (
              <tr key={name}>
                <td>{name}</td>
                <td>{count}</td>
                <td>{isPqc(name) ? "yes" : "no"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default function Inventory({ ca, certificates }: Props) {
  const keyAlgorithms = tally(
    certificates.map((cert) => cert.public_key_algorithm ?? "unknown"),
  );
  const signatureAlgorithms = tally(
    certificates.map((cert) => cert.signature_algorithm ?? "unknown"),
  );
  const pqcLeaves = certificates.filter((cert) => isPqc(cert.signature_algorithm)).length;

  return (
    <section>
      <h2>Cryptographic inventory</h2>
      <div className="cards">
        <div className="card">
          <span>Issuing CA key</span>
          <strong>{ca?.issuing.key_algorithm ?? "-"}</strong>
          <small>root: {ca?.root.key_algorithm ?? "-"}</small>
        </div>
        <div className="card">
          <span>Issuing CA signature</span>
          <strong>{ca?.issuing.signature_algorithm ?? "-"}</strong>
          <small>{isPqc(ca?.issuing.signature_algorithm ?? null) ? "PQC" : "classical"}</small>
        </div>
        <div className="card">
          <span>PQC leaf certificates</span>
          <strong>{pqcLeaves}</strong>
          <small>of {certificates.length} issued</small>
        </div>
      </div>

      <div className="grid">
        <AlgorithmTable title="Subject key algorithms" rows={keyAlgorithms} />
        <AlgorithmTable title="Certificate signature algorithms" rows={signatureAlgorithms} />
      </div>

      <p className="muted">
        ML-KEM is a key-encapsulation mechanism for key establishment and cannot sign
        certificates; ML-DSA is the signature scheme relevant to X.509. See{" "}
        <code>docs/pqc-migration.md</code> for the migration plan.
      </p>
    </section>
  );
}
