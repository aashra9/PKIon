import { useCallback, useEffect, useState } from "react";

import { api, getToken, setToken } from "./api";
import Inventory from "./components/Inventory";
import Lifecycle from "./components/Lifecycle";
import Overview from "./components/Overview";
import PqcReport from "./components/PqcReport";
import type {
  CaResponse,
  CertificateSummary,
  Health,
  IssuanceOptions,
  Metrics,
} from "./types";

const TABS = ["Overview", "Lifecycle", "Inventory", "PQC report"] as const;
type Tab = (typeof TABS)[number];

export default function App() {
  const [tab, setTab] = useState<Tab>("Overview");
  const [token, setTokenState] = useState(getToken());
  const [health, setHealth] = useState<Health | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [ca, setCa] = useState<CaResponse | null>(null);
  const [certificates, setCertificates] = useState<CertificateSummary[]>([]);
  const [options, setOptions] = useState<IssuanceOptions | null>(null);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [healthData, metricsData, certificatesData, optionsData] = await Promise.all([
        api.health(),
        api.metrics(),
        api.certificates(),
        api.options(),
      ]);
      setHealth(healthData);
      setMetrics(metricsData);
      setCertificates(certificatesData);
      setOptions(optionsData);
      setCa(await api.ca().catch(() => null));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  function updateToken(value: string) {
    setTokenState(value);
    setToken(value);
  }

  return (
    <div className="app">
      <header>
        <div>
          <h1>PKIon security dashboard</h1>
          <p className="muted">Local demo CA · development-only</p>
        </div>
        <label className="token">
          API token
          <input
            type="password"
            value={token}
            onChange={(event) => updateToken(event.target.value)}
            placeholder="needed only to issue/revoke"
            autoComplete="off"
          />
        </label>
      </header>

      <nav>
        {TABS.map((name) => (
          <button
            key={name}
            className={name === tab ? "active" : ""}
            onClick={() => setTab(name)}
          >
            {name}
          </button>
        ))}
      </nav>

      {error && <p className="error">{error}</p>}

      <main>
        {tab === "Overview" && (
          <Overview health={health} metrics={metrics} ca={ca} onRefresh={refresh} />
        )}
        {tab === "Lifecycle" && (
          <Lifecycle certificates={certificates} options={options} onChanged={refresh} />
        )}
        {tab === "Inventory" && <Inventory ca={ca} certificates={certificates} />}
        {tab === "PQC report" && <PqcReport />}
      </main>
    </div>
  );
}
