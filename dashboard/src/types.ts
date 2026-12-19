export type Health = {
  status: string;
  mode: string;
  pki_initialized: boolean;
  auth_enabled: boolean;
  issuer: string;
};

export type Metrics = {
  total: number;
  valid: number;
  expiring_30d: number;
  expired: number;
  revoked: number;
  renewed: number;
};

export type IssuanceOptions = {
  kinds: string[];
  revocation_reasons: string[];
  max_validity_days: number;
};

export type CaCertificateInfo = {
  role: string;
  subject: string;
  key_algorithm: string;
  signature_algorithm: string;
  not_valid_before: string;
  not_valid_after: string;
  sha256_fingerprint: string;
};

export type CaResponse = {
  issuer: string;
  root: CaCertificateInfo;
  issuing: CaCertificateInfo;
};

export type CertificateSummary = {
  serial: string;
  subject: string;
  kind: string;
  sans: string[];
  not_valid_after: string;
  revoked: boolean;
  revoked_at: string | null;
  reason: string | null;
  renewed_by: string | null;
  public_key_algorithm: string | null;
  signature_algorithm: string | null;
};

export type IssuedCertificate = {
  serial: string;
  certificate_pem: string;
};

export type RevokedCertificate = {
  serial: string;
  revoked: boolean;
  reason: string;
  revoked_at: string;
};

export type IssueRequest = {
  csr_pem: string;
  kind: string;
  common_name?: string | null;
  dns_names: string[];
  ip_addresses: string[];
  days: number;
  crl_url?: string | null;
  ca_url?: string | null;
  policy_oid?: string | null;
};

export type SignatureBenchmark = {
  algorithm: string;
  backend: string;
  public_key_bytes: number | null;
  signature_bytes: number;
  sign_ms: number;
  verify_ms: number;
  sign_ops_per_second: number;
  verify_ops_per_second: number;
};

export type KemBenchmark = {
  algorithm: string;
  backend: string;
  public_key_bytes: number | null;
  ciphertext_bytes: number;
  encaps_ms: number;
  decaps_ms: number;
  encaps_ops_per_second: number;
  decaps_ops_per_second: number;
};

export type PqcReport = {
  capabilities: Record<string, unknown>;
  signatures: SignatureBenchmark[];
  kems: KemBenchmark[];
  recommendations: string[];
};
