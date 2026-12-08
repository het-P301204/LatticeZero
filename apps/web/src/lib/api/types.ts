/**
 * TypeScript mirrors of the LatticeZero HTTP API (docs/API.md, v1).
 * Binary values are standard base64 (`*_b64`), keys are PEM strings (`*_pem`),
 * hashes are lowercase hex, timestamps are ISO-8601 UTC strings.
 */

/* ------------------------------------------------------------------ */
/* Enums                                                               */
/* ------------------------------------------------------------------ */

export type KemAlgorithm = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

export type PqcSignatureAlgorithm =
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87"
  | "SLH-DSA-SHA2-128s"
  | "SLH-DSA-SHA2-128f"
  | "SLH-DSA-SHA2-192s"
  | "SLH-DSA-SHA2-192f"
  | "SLH-DSA-SHA2-256s"
  | "SLH-DSA-SHA2-256f"
  | "SLH-DSA-SHAKE-128s"
  | "SLH-DSA-SHAKE-128f"
  | "SLH-DSA-SHAKE-192s"
  | "SLH-DSA-SHAKE-192f"
  | "SLH-DSA-SHAKE-256s"
  | "SLH-DSA-SHAKE-256f";

export type ClassicalSignatureAlgorithm = "RSA-PSS-3072" | "ECDSA-P256" | "Ed25519";

export type SignatureAlgorithm = PqcSignatureAlgorithm | ClassicalSignatureAlgorithm;

export type KeyAgreementAlgorithm = "X25519" | "ECDH-P256";

export type SymmetricAlgorithm = "AES-128-GCM" | "AES-256-GCM" | "ChaCha20-Poly1305";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export type AlgorithmCategory = "kem" | "signature" | "key_agreement" | "symmetric" | "kdf";

/** Stable error codes returned in `{error: {code}}` bodies. */
export type ApiErrorCode =
  | "validation_error"
  | "unsupported_algorithm"
  | "invalid_key"
  | "malformed_package"
  | "authentication_failed"
  | "payload_too_large"
  | "rate_limited"
  | "not_found"
  | "disabled_in_public_mode"
  | "queue_full"
  | "engine_unavailable"
  | "bad_request"
  | "conflict"
  | "invalid_target"
  | "invalid_host"
  | "cross_site_request"
  | "dns_busy"
  | "invalid_attestation"
  | "attestation_expired"
  // Client-side codes (never sent by the server):
  | "network_error"
  | "invalid_response"
  | "unknown_error";

export interface ApiErrorBody {
  error: {
    code: ApiErrorCode | (string & {});
    message: string;
    details?: Record<string, unknown>;
  };
}

/* ------------------------------------------------------------------ */
/* System                                                              */
/* ------------------------------------------------------------------ */

export interface HealthResponse {
  status: "ok";
  version: string;
  time: string;
}

export interface CapabilityProvider {
  id: string;
  name: string;
  version: string;
  backend?: string;
  available: boolean;
  error: string | null;
}

export interface CapabilityAlgorithm {
  id: string;
  category: AlgorithmCategory;
  provider: string;
  available: boolean;
  standard?: string;
}

export interface Capabilities {
  app: {
    name: string;
    version: string;
    scanner_version: string;
    mode: "local" | "public" | (string & {});
  };
  /** Operations run in the LatticeZero API process. */
  processing: "server" | (string & {});
  providers: CapabilityProvider[];
  algorithms: CapabilityAlgorithm[];
  tls: { available: boolean; openssl: string | null; groups: string[] };
  limits: {
    max_message_bytes: number;
    max_file_bytes: number;
    max_bench_iterations: number;
    scan_rate_per_minute: number;
  };
  features: { reveal_secrets: boolean; scan_history: boolean; demo_data: boolean };
}

/* ------------------------------------------------------------------ */
/* Key encapsulation (FIPS 203)                                        */
/* ------------------------------------------------------------------ */

export interface KemKeygenRequest {
  algorithm?: KemAlgorithm;
}

export interface KemKeygenResponse {
  algorithm: KemAlgorithm;
  provider: string;
  public_key_pem: string;
  private_key_pem: string;
  public_key_b64: string;
  /** SHA-256 hex of the raw public key. */
  fingerprint: string;
  sizes: { public_key: number; private_key: number; ciphertext: number; shared_secret: number };
  timing_ms: { keygen: number };
}

export interface KemEncapsulateRequest {
  public_key_pem: string;
  reveal_secret?: boolean;
}

export interface KemEncapsulateResponse {
  algorithm: KemAlgorithm;
  ciphertext_b64: string;
  /** First 16 hex chars of SHA-256("latticezero/fp/v1" || shared secret). */
  secret_fingerprint: string;
  shared_secret_b64?: string | null;
  sizes: { ciphertext: number; shared_secret: number };
  timing_ms: { encapsulate: number };
}

export interface KemDecapsulateRequest {
  private_key_pem: string;
  ciphertext_b64: string;
  reveal_secret?: boolean;
}

export interface KemDecapsulateResponse {
  algorithm: KemAlgorithm;
  secret_fingerprint: string;
  shared_secret_b64?: string | null;
  timing_ms: { decapsulate: number };
}

/* ------------------------------------------------------------------ */
/* Message encryption (KEM-DEM)                                        */
/* ------------------------------------------------------------------ */

export interface EncryptRequest {
  public_key_pem: string;
  /** UTF-8, at most `limits.max_message_bytes`. */
  plaintext: string;
}

export interface EncryptedPackageFields {
  version: number;
  kem_ciphertext_b64: string;
  salt_b64: string;
  nonce_b64: string;
  metadata: { type: string; created_at: string; [key: string]: unknown };
  ciphertext_b64: string;
  tag_b64: string;
}

export interface EncryptResponse {
  algorithm: KemAlgorithm;
  kdf: string;
  aead: string;
  package_b64: string;
  armored: string;
  fields: EncryptedPackageFields;
  sizes: {
    plaintext: number;
    kem_ciphertext: number;
    header: number;
    package: number;
    overhead: number;
  };
  timing_ms: { encapsulate: number; kdf: number; encrypt: number; total: number };
}

export interface DecryptRequest {
  private_key_pem: string;
  /** Armored text or base64. */
  package: string;
}

export interface DecryptResponse {
  plaintext: string;
  algorithm: KemAlgorithm;
  metadata: Record<string, unknown>;
  authenticated: true;
  timing_ms: { decapsulate: number; kdf: number; decrypt: number; total: number };
}

/* ------------------------------------------------------------------ */
/* File encryption (multipart; result in X-LZ-Result header)           */
/* ------------------------------------------------------------------ */

export interface FileEncryptResult {
  algorithm: KemAlgorithm;
  original_name: string;
  original_size: number;
  package_size: number;
  sha256: string;
  timing_ms: { encapsulate: number; kdf: number; encrypt: number; total: number };
}

export interface FileDecryptResult {
  algorithm: KemAlgorithm;
  original_name: string;
  original_size: number;
  sha256: string;
  integrity_verified: true;
  timing_ms: { decapsulate: number; kdf: number; decrypt: number; total: number };
}

export interface FileInspectResponse {
  version: number;
  algorithm: KemAlgorithm;
  kdf: string;
  aead: string;
  kem_ciphertext_size: number;
  salt_b64: string;
  nonce_b64: string;
  metadata: Record<string, unknown>;
  payload_size: number;
  header_size: number;
  total_size: number;
}

/** Result of `api.postForm`: the binary body plus the decoded `X-LZ-Result` header. */
export interface FormResult<T> {
  blob: Blob;
  result: T;
  /** Filename from `Content-Disposition`, if present. */
  filename: string | null;
}

/* ------------------------------------------------------------------ */
/* Digital signatures                                                  */
/* ------------------------------------------------------------------ */

export interface SignatureKeygenRequest {
  algorithm?: SignatureAlgorithm;
}

export interface SignatureKeygenResponse {
  algorithm: SignatureAlgorithm;
  provider: string;
  public_key_pem: string;
  private_key_pem: string;
  fingerprint: string;
  sizes: { public_key: number; private_key: number; signature: number };
  timing_ms: { keygen: number };
}

export interface SignRequest {
  private_key_pem: string;
  message: string;
}

/** The `.lzsig` JSON document. Shape is defined in docs/FORMATS.md. */
export type SignatureFile = Record<string, unknown>;

export interface SignResponse {
  algorithm: SignatureAlgorithm;
  signature_b64: string;
  signature_file: SignatureFile;
  message_sha256: string;
  sizes: { message: number; signature: number };
  timing_ms: { sign: number };
}

export interface VerifyRequest {
  public_key_pem: string;
  message: string;
  signature_b64?: string;
  signature_file?: SignatureFile;
}

export interface VerifyResponse {
  valid: boolean;
  algorithm: SignatureAlgorithm;
  message_sha256: string;
  public_key_fingerprint: string;
  reason: string | null;
  timing_ms: { verify: number };
  /** Server-signed copy of this result; the PDF report accepts only this. Valid for one hour. */
  attestation: string;
}

export interface SignatureCompareRequest {
  algorithms?: SignatureAlgorithm[];
  message?: string;
}

export interface SignatureCompareResult {
  algorithm: SignatureAlgorithm;
  family: "pqc" | "classical";
  provider: string;
  sizes: { public_key: number; private_key: number; signature: number };
  timing_ms: { keygen: number; sign: number; verify: number };
  valid: boolean;
}

export interface SignatureCompareResponse {
  message_size: number;
  results: SignatureCompareResult[];
}

/* ------------------------------------------------------------------ */
/* Hybrid TLS lab                                                      */
/* ------------------------------------------------------------------ */

export type TlsEndpointId = "classical" | "hybrid" | "pq-auth";
export type TlsClientProfileId = "classical" | "hybrid" | "hybrid-p256" | "hybrid-p384";

export interface TlsLabEndpoint {
  id: TlsEndpointId;
  name: string;
  description: string;
  host: string;
  port: number;
  server_groups: string[];
  certificate_algorithm: "ECDSA P-256" | "ML-DSA-65" | (string & {});
  status: "up" | "down";
}

export interface TlsClientProfile {
  id: TlsClientProfileId;
  name: string;
  groups: string[];
}

export interface TlsHandshakeRequest {
  endpoint_id: TlsEndpointId;
  client_profile: TlsClientProfileId;
}

export interface TlsCompareRequest {
  endpoint_id?: TlsEndpointId;
}

export type TlsGroupKind = "hybrid_pqc" | "pqc" | "classical" | "unknown";

export interface TlsCertificate {
  subject: string;
  issuer: string;
  serial: string;
  not_before: string;
  not_after: string;
  days_remaining: number;
  public_key_algorithm: string;
  public_key_bits: number | null;
  curve: string | null;
  signature_algorithm: string;
  san: string[];
  sha256: string;
  is_pqc: boolean;
}

export interface TlsChainEntry {
  subject: string;
  issuer: string;
  public_key_algorithm: string;
  public_key_bits: number | null;
  signature_algorithm: string;
  not_after: string;
}

export interface TlsVerification {
  /** null: the chain could not be checked on this host (CA bundle not loaded). */
  trusted: boolean | null;
  code: number;
  message: string;
  hostname_match: boolean;
}

export interface TLSObservation {
  ok: boolean;
  error: string | null;
  error_code: string | null;
  target: { host: string; ip: string; port: number; sni: string };
  offered_groups: string[];
  tls_version: string | null;
  group: string | null;
  group_kind: TlsGroupKind;
  cipher_suite: string | null;
  peer_signature_algorithm: string | null;
  handshake_ms: number | null;
  bytes_sent: number | null;
  bytes_received: number | null;
  hello_retry: boolean;
  certificate: TlsCertificate | null;
  chain: TlsChainEntry[];
  verification: TlsVerification | null;
  measured_at: string;
}

export interface TlsCompareResponse {
  classical: TLSObservation;
  hybrid: TLSObservation;
}

export type DeploymentSurface = "lab_endpoint" | "app_frontend" | "reverse_proxy" | "public_edge";
export type DeploymentStatus = "confirmed_hybrid" | "classical" | "not_tls" | "unverified";

export interface TlsVerificationResponse {
  commands: { label: string; command: string }[];
  deployment: { surface: DeploymentSurface; status: DeploymentStatus; evidence: string }[];
}

/* ------------------------------------------------------------------ */
/* Website scanner                                                     */
/* ------------------------------------------------------------------ */

export type PqcStatus =
  | "hybrid_confirmed"
  | "classical_only"
  | "hybrid_not_negotiated"
  | "connection_failed"
  | "inconclusive"
  | "unsupported_test";

export type BandId =
  | "early_stage"
  | "developing"
  | "transitioning"
  | "advanced_transition"
  | "high_observed_readiness";

export interface ScanCreateRequest {
  /** Domain or https URL. */
  target: string;
  port?: number;
  /** Must be `true`: the user confirms authority to assess the target. */
  authorized: true;
}

export interface ScanCreateResponse {
  id: string;
  status: "queued";
}

export interface ScanSummary {
  id: string;
  target: string;
  host: string;
  status: JobStatus;
  pqc_status: PqcStatus | null;
  score: number | null;
  coverage: number | null;
  band: BandId | null;
  created_at: string;
  finished_at: string | null;
  is_demo: boolean;
}

export interface ScanListResponse {
  items: ScanSummary[];
  total: number;
}

export type VersionSupport = "supported" | "not_supported" | "error" | "not_tested";
export type GroupNegotiation = "negotiated" | "not_negotiated" | "error";

export interface ScanProbe {
  id: string;
  label: string;
  purpose: string;
  observation: TLSObservation;
}

export interface ScanTls {
  versions: Record<"TLSv1.3" | "TLSv1.2" | "TLSv1.1" | "TLSv1.0", VersionSupport>;
  negotiated_group: string | null;
  classical_group: string | null;
  hybrid_groups: Record<string, GroupNegotiation>;
  cipher_suite: string | null;
  certificate: TlsCertificate | null;
  chain: TlsChainEntry[];
  verification: TlsVerification | null;
}

export interface HstsInfo {
  present: boolean;
  max_age: number | null;
  include_subdomains: boolean;
  preload: boolean;
}

export interface ScanHttp {
  status: number | null;
  headers: Record<string, string>;
  hsts: HstsInfo;
  error: string | null;
}

export type FindingCategory =
  | "key_establishment"
  | "protocol"
  | "authentication"
  | "symmetric"
  | "certificate"
  | "http";

export interface Reference {
  label: string;
  url: string;
}

export interface Finding {
  /** e.g. `LZ-KEX-001` */
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  description: string;
  evidence: { label: string; value: string }[];
  business_impact: string;
  remediation: string;
  references: Reference[];
  confidence: Confidence;
}

export interface Scan {
  id: string;
  target: string;
  host: string;
  port: number;
  resolved_ips: string[];
  ip: string | null;
  status: JobStatus;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  scanner_version: string;
  is_demo: boolean;
  pqc_status: PqcStatus | null;
  probes: ScanProbe[];
  tls: ScanTls | null;
  http: ScanHttp | null;
  findings: Finding[];
  readiness: Readiness | null;
  limitations: string[];
}

/* ------------------------------------------------------------------ */
/* Readiness & migration                                               */
/* ------------------------------------------------------------------ */

export interface ReadinessBand {
  id: BandId;
  label: string;
  range: [number, number];
  description: string;
}

export type CheckStatus = "pass" | "fail" | "partial" | "unknown";

export interface ReadinessCheck {
  id: string;
  label: string;
  points: number;
  awarded: number;
  status: CheckStatus;
  detail: string;
}

export interface ReadinessCategory {
  id: string;
  name: string;
  max_points: number;
  awarded: number;
  missing: number;
  unknown: number;
  confidence: Confidence;
  methodology: string;
  evidence: string[];
  unknowns: string[];
  recommendations: string[];
  checks: ReadinessCheck[];
}

export interface Readiness {
  score: number;
  max_score: number;
  coverage: number;
  band: ReadinessBand;
  categories: ReadinessCategory[];
  disclaimer: string;
}

export type Priority = "critical" | "high" | "medium" | "low";
export type Complexity = "low" | "medium" | "high";

export interface Recommendation {
  /** e.g. `LZ-REC-001` */
  id: string;
  finding_id: string | null;
  title: string;
  description: string;
  technical_impact: string;
  priority: Priority;
  action: string;
  dependencies: string[];
  compatibility: string;
  complexity: Complexity;
  verification: string;
  references: Reference[];
}

export type MigrationStageKey =
  | "discovery"
  | "prioritisation"
  | "preparation"
  | "pilot"
  | "production"
  | "validation";

export interface MigrationStage {
  id: 1 | 2 | 3 | 4 | 5 | 6;
  key: MigrationStageKey;
  name: string;
  summary: string;
  recommendations: Recommendation[];
}

export interface MigrationPlan {
  scan_id: string;
  target: string;
  generated_at: string;
  stages: MigrationStage[];
}

/* ------------------------------------------------------------------ */
/* Benchmarks                                                          */
/* ------------------------------------------------------------------ */

export type BenchmarkCategory = "kem" | "signature" | "symmetric" | "key_agreement" | "tls";

export type BenchmarkOperation =
  | "keygen"
  | "encapsulate"
  | "decapsulate"
  | "sign"
  | "verify"
  | "encrypt"
  | "decrypt"
  | "derive"
  | "handshake";

export interface BenchmarkCreateRequest {
  category: BenchmarkCategory;
  /** For `tls`: lab client profile ids (`classical`, `hybrid`). */
  algorithms: string[];
  /** 1..500 */
  iterations: number;
  /** 0..50 */
  warmup: number;
  /** 16..16777216 */
  payload_bytes?: number;
}

export interface BenchmarkCreateResponse {
  id: string;
  status: JobStatus;
}

export interface BenchmarkSummary {
  id: string;
  category: BenchmarkCategory;
  algorithms: string[];
  status: JobStatus;
  created_at: string;
  is_demo: boolean;
}

export interface BenchmarkListResponse {
  items: BenchmarkSummary[];
  total: number;
}

export interface BenchmarkStats {
  n: number;
  min: number;
  max: number;
  mean: number;
  median: number;
  stdev: number;
  p95: number;
}

export interface BenchmarkResult {
  algorithm: string;
  provider: string;
  operation: BenchmarkOperation;
  stats: BenchmarkStats;
  unit: "ms";
  /** At most 500 raw samples. */
  samples: number[];
  throughput_mib_s: number | null;
}

export interface BenchmarkSize {
  algorithm: string;
  public_key: number;
  private_key: number;
  ciphertext: number | null;
  signature: number | null;
  shared_secret: number | null;
  source: "measured";
}

export interface BenchmarkReferenceSize {
  algorithm: string;
  public_key: number;
  private_key: number;
  ciphertext: number | null;
  signature: number | null;
  /** e.g. "FIPS 203 Table 3" */
  source: string;
}

export interface BenchmarkEnvironment {
  platform: string;
  machine: string;
  cpu: string;
  cpu_count: number;
  python: string;
  providers: CapabilityProvider[] | string[];
}

export interface Benchmark {
  id: string;
  status: JobStatus;
  /** 0..1 */
  progress: number;
  category: BenchmarkCategory;
  config: Partial<BenchmarkCreateRequest> & Record<string, unknown>;
  created_at: string;
  finished_at: string | null;
  error: string | null;
  is_demo: boolean;
  environment: BenchmarkEnvironment;
  results: BenchmarkResult[];
  sizes: BenchmarkSize[];
  reference_sizes: BenchmarkReferenceSize[];
  notes: string[];
}

/* ------------------------------------------------------------------ */
/* Reports                                                             */
/* ------------------------------------------------------------------ */

export type ReportKind = "readiness" | "tls" | "migration" | "consolidated" | "benchmark";
export type ReportFormat = "pdf" | "json" | "csv";

export interface ReportLogEntry {
  id: string;
  kind: ReportKind | "signature-verification";
  subject_id: string | null;
  format: ReportFormat;
  created_at: string;
  title: string;
}

export interface ReportListResponse {
  items: ReportLogEntry[];
}

export interface SignatureVerificationReportRequest {
  attestation: string;
  /** A label the user chose; the report marks it as supplied, not verified. */
  file_name?: string;
}

/* ------------------------------------------------------------------ */
/* Dashboard, settings, demo, explorer                                 */
/* ------------------------------------------------------------------ */

export interface Dashboard {
  totals: {
    scans: number;
    completed_scans: number;
    hybrid_confirmed: number;
    avg_score: number | null;
    avg_coverage: number | null;
    benchmark_runs: number;
  };
  recent_scans: ScanSummary[];
  score_distribution: { band: BandId; label: string; count: number }[];
  group_usage: { group: string; count: number }[];
  certificate_algorithms: { algorithm: string; count: number }[];
  recent_findings: {
    scan_id: string;
    target: string;
    id: string;
    title: string;
    severity: Severity;
  }[];
  activity: { kind: string; summary: string; created_at: string }[];
  has_demo_data: boolean;
}

export interface Settings {
  /** 1..3650 */
  retention_days: number;
  persist_scan_history: boolean;
  default_kem: KemAlgorithm;
  default_signature: SignatureAlgorithm;
  reveal_secrets: boolean;
}

export interface DemoSeedResponse {
  seeded: number;
}

export interface DemoDeleteResponse {
  deleted: number;
}

export type QuantumStatus = "quantum_resistant" | "quantum_vulnerable" | "reduced_margin";

export interface AlgorithmParameterSet {
  name: string;
  security_category?: number | string;
  public_key?: number;
  private_key?: number;
  ciphertext?: number;
  signature?: number;
  shared_secret?: number;
  notes?: string;
}

export interface AlgorithmRef {
  id: string;
  name: string;
  family: string;
  category: AlgorithmCategory;
  standard: Reference[];
  summary: string;
  purpose: string;
  parameter_sets: AlgorithmParameterSet[];
  security_assumptions: string;
  quantum_considerations: string;
  use_cases: string[];
  implementation_notes: string[];
  migration_alternatives: string[];
  quantum_status: QuantumStatus;
}

/* ------------------------------------------------------------------ */
/* Misc responses                                                      */
/* ------------------------------------------------------------------ */

export interface ScanStatusResponse {
  id: string;
  status: JobStatus;
}

export interface DeletedCountResponse {
  deleted: number;
}
