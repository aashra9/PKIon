import { useState } from "react";
import type { FormEvent } from "react";

import { api } from "../api";
import type { IssuanceOptions } from "../types";

type Props = {
  options: IssuanceOptions | null;
  onIssued: () => void;
};

const split = (value: string) =>
  value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

export default function IssueForm({ options, onIssued }: Props) {
  const [csr, setCsr] = useState("");
  const [kind, setKind] = useState("server");
  const [commonName, setCommonName] = useState("");
  const [dns, setDns] = useState("");
  const [ips, setIps] = useState("");
  const [days, setDays] = useState(90);
  const [crlUrl, setCrlUrl] = useState("");
  const [caUrl, setCaUrl] = useState("");
  const [policyOid, setPolicyOid] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    try {
      const issued = await api.issue({
        csr_pem: csr,
        kind,
        common_name: commonName || null,
        dns_names: split(dns),
        ip_addresses: split(ips),
        days,
        crl_url: crlUrl || null,
        ca_url: caUrl || null,
        policy_oid: policyOid || null,
      });
      setMessage(`Issued serial ${issued.serial}`);
      setCsr("");
      onIssued();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="panel" onSubmit={submit}>
      <h3>Issue a certificate</h3>
      <label>
        CSR (PEM)
        <textarea
          required
          rows={6}
          value={csr}
          onChange={(event) => setCsr(event.target.value)}
          placeholder="-----BEGIN CERTIFICATE REQUEST-----"
        />
      </label>
      <div className="form-grid">
        <label>
          Kind
          <select value={kind} onChange={(event) => setKind(event.target.value)}>
            {(options?.kinds ?? ["server", "client"]).map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Common name override
          <input value={commonName} onChange={(event) => setCommonName(event.target.value)} />
        </label>
        <label>
          DNS SANs (comma separated)
          <input value={dns} onChange={(event) => setDns(event.target.value)} />
        </label>
        <label>
          IP SANs (comma separated)
          <input value={ips} onChange={(event) => setIps(event.target.value)} />
        </label>
        <label>
          Days
          <input
            type="number"
            min={1}
            max={options?.max_validity_days ?? 3650}
            value={days}
            onChange={(event) => setDays(Number(event.target.value))}
          />
        </label>
        <label>
          CRL URL
          <input value={crlUrl} onChange={(event) => setCrlUrl(event.target.value)} />
        </label>
        <label>
          CA issuers URL
          <input value={caUrl} onChange={(event) => setCaUrl(event.target.value)} />
        </label>
        <label>
          Policy OID
          <input value={policyOid} onChange={(event) => setPolicyOid(event.target.value)} />
        </label>
      </div>
      <div className="row">
        <button type="submit" disabled={busy}>
          {busy ? "Issuing…" : "Issue"}
        </button>
        {message && <span className="notice">{message}</span>}
      </div>
    </form>
  );
}
