import { useMemo, useState } from "react";

import { api } from "../api";
import type { CertificateSummary, IssuanceOptions } from "../types";
import IssueForm from "./IssueForm";

type Props = {
  certificates: CertificateSummary[];
  options: IssuanceOptions | null;
  onChanged: () => void;
};

const FILTERS = ["all", "valid", "expiring", "expired", "revoked", "renewed"] as const;
type Filter = (typeof FILTERS)[number];

const DAY_MS = 24 * 60 * 60 * 1000;

function statusOf(cert: CertificateSummary): Exclude<Filter, "all"> {
  const remaining = Date.parse(cert.not_valid_after) - Date.now();
  if (cert.revoked) return "revoked";
  if (cert.renewed_by) return "renewed";
  if (remaining < 0) return "expired";
  if (remaining <= 30 * DAY_MS) return "expiring";
  return "valid";
}

export default function Lifecycle({ certificates, options, onChanged }: Props) {
  const [filter, setFilter] = useState<Filter>("all");
  const [selected, setSelected] = useState<CertificateSummary | null>(null);
  const [reason, setReason] = useState("unspecified");
  const [notice, setNotice] = useState("");
  const [showIssue, setShowIssue] = useState(false);

  const visible = useMemo(
    () =>
      certificates.filter((cert) => filter === "all" || statusOf(cert) === filter),
    [certificates, filter],
  );

  async function handleRevoke(serial: string) {
    setNotice("");
    try {
      const result = await api.revoke(serial, reason);
      setNotice(`Revoked ${result.serial} (${result.reason})`);
      onChanged();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <section>
      <div className="row">
        <h2>Certificate lifecycle</h2>
        <button onClick={() => setShowIssue((value) => !value)}>
          {showIssue ? "Close issue form" : "Issue certificate"}
        </button>
      </div>

      {showIssue && (
        <IssueForm
          options={options}
          onIssued={() => {
            setShowIssue(false);
            onChanged();
          }}
        />
      )}

      <div className="row filters">
        {FILTERS.map((name) => (
          <button
            key={name}
            className={name === filter ? "active" : ""}
            onClick={() => setFilter(name)}
          >
            {name}
          </button>
        ))}
      </div>

      {notice && <p className="notice">{notice}</p>}

      <table>
        <thead>
          <tr>
            <th>Serial</th>
            <th>Subject</th>
            <th>Kind</th>
            <th>Key</th>
            <th>Not after</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {visible.map((cert) => (
            <tr key={cert.serial}>
              <td className="mono">{cert.serial}</td>
              <td>{cert.subject}</td>
              <td>{cert.kind}</td>
              <td>{cert.public_key_algorithm ?? "-"}</td>
              <td>{cert.not_valid_after.slice(0, 10)}</td>
              <td>
                <span className={`badge ${statusOf(cert)}`}>{statusOf(cert)}</span>
              </td>
              <td>
                <button onClick={() => setSelected(cert)}>Details</button>
              </td>
            </tr>
          ))}
          {visible.length === 0 && (
            <tr>
              <td colSpan={7} className="muted">
                No certificates match this filter.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      {selected && (
        <div className="panel">
          <div className="row">
            <h3>Certificate {selected.serial}</h3>
            <button onClick={() => setSelected(null)}>Close</button>
          </div>
          <dl>
            <dt>Subject</dt>
            <dd>{selected.subject}</dd>
            <dt>SANs</dt>
            <dd>{selected.sans.join(", ") || "-"}</dd>
            <dt>Key / signature</dt>
            <dd>
              {selected.public_key_algorithm ?? "-"} / {selected.signature_algorithm ?? "-"}
            </dd>
            <dt>Valid until</dt>
            <dd>{selected.not_valid_after}</dd>
            <dt>Revocation</dt>
            <dd>
              {selected.revoked
                ? `${selected.reason} at ${selected.revoked_at}`
                : "not revoked"}
            </dd>
            <dt>Renewed by</dt>
            <dd>{selected.renewed_by ?? "-"}</dd>
          </dl>
          <p>
            <a href={`/certificates/${selected.serial}`}>Certificate PEM</a>{" "}
            <a href="/chain.pem">CA chain</a> <a href="/crl.pem">CRL</a>
          </p>
          {!selected.revoked && (
            <div className="row">
              <select value={reason} onChange={(event) => setReason(event.target.value)}>
                {(options?.revocation_reasons ?? ["unspecified"]).map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
              <button className="danger" onClick={() => handleRevoke(selected.serial)}>
                Revoke
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
