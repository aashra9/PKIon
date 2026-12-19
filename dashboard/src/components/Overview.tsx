import type { CaResponse, Health, Metrics } from "../types";

type Props = {
  health: Health | null;
  metrics: Metrics | null;
  ca: CaResponse | null;
  onRefresh: () => void;
};

export default function Overview({ health, metrics, ca, onRefresh }: Props) {
  return (
    <section>
      <div className="row">
        <h2>Overview</h2>
        <button onClick={onRefresh}>Refresh</button>
      </div>

      <div className="cards">
        <div className="card">
          <span>API</span>
          <strong>{health?.status ?? "unknown"}</strong>
          <small>{health?.mode ?? "-"}</small>
        </div>
        <div className="card">
          <span>Issuer</span>
          <strong>{health?.issuer ?? "-"}</strong>
          <small>{health?.auth_enabled ? "bearer token required" : "no token required"}</small>
        </div>
        <div className="card">
          <span>Certificates</span>
          <strong>{metrics?.total ?? 0}</strong>
          <small>{metrics?.valid ?? 0} valid</small>
        </div>
        <div className="card">
          <span>Expiring in 30 days</span>
          <strong>{metrics?.expiring_30d ?? 0}</strong>
          <small>{metrics?.expired ?? 0} expired</small>
        </div>
        <div className="card">
          <span>Revoked</span>
          <strong>{metrics?.revoked ?? 0}</strong>
          <small>{metrics?.renewed ?? 0} renewed</small>
        </div>
      </div>

      <h3>Certificate authorities</h3>
      {ca ? (
        <div className="grid">
          {[ca.root, ca.issuing].map((entry) => (
            <div className="card wide" key={entry.role}>
              <span>{entry.role} CA</span>
              <strong>{entry.subject}</strong>
              <small>
                {entry.key_algorithm} · {entry.signature_algorithm}
              </small>
              <small>valid until {entry.not_valid_after}</small>
              <code title="SHA-256 fingerprint">{entry.sha256_fingerprint}</code>
            </div>
          ))}
        </div>
      ) : (
        <p className="muted">No CA information (is the PKI initialized?).</p>
      )}
    </section>
  );
}
