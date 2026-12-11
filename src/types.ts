/** A functional layer a website can depend on. */
export type Layer =
  | "dns"
  | "cdn"
  | "hosting"
  | "auth"
  | "payments"
  | "email"
  | "tls"
  | "analytics"
  | "support"
  | "monitoring"
  | "other";

/** What happens to the site if a provider on this layer goes down. */
export const LAYER_INFO: Record<Layer, { weight: number; label: string; impact: string }> = {
  dns: { weight: 1.0, label: "DNS", impact: "site unreachable (name does not resolve)" },
  cdn: { weight: 1.0, label: "CDN / edge", impact: "site unreachable or erroring at the edge" },
  hosting: { weight: 0.9, label: "Hosting / cloud", impact: "pages or APIs fail behind the edge" },
  auth: { weight: 0.7, label: "Login", impact: "nobody can sign in" },
  payments: { weight: 0.6, label: "Payments", impact: "checkout stops working" },
  email: { weight: 0.3, label: "Email", impact: "emails stop (password resets, receipts)" },
  tls: { weight: 0.1, label: "TLS certificate", impact: "usually nothing until renewal" },
  analytics: { weight: 0, label: "Analytics", impact: "nothing visible to users" },
  support: { weight: 0.1, label: "Support / chat", impact: "support widget disappears" },
  monitoring: { weight: 0, label: "Monitoring", impact: "nothing visible to users" },
  other: { weight: 0, label: "Other", impact: "unknown" },
};

/** Layers whose single-provider dependency counts as a single point of failure. */
export const CRITICAL_LAYERS: Layer[] = ["dns", "cdn", "hosting", "auth", "payments"];

export type Confidence = "high" | "medium" | "low";

/** One piece of observable evidence, e.g. an NS record or an HTTP header. */
export interface Evidence {
  kind: "ns" | "cname" | "header" | "asn" | "cloud-range" | "script" | "mx" | "spf" | "tls-issuer";
  value: string;
}

/** A detected dependency: this site relies on `vendor` for `layer`. */
export interface Dependency {
  layer: Layer;
  vendorId: string;
  vendorName: string;
  /** Parent company, used to spot correlated failures (CloudFront and Route 53 are both AWS). */
  company: string;
  /** Cloud region when known, e.g. "us-east-1". */
  region?: string;
  confidence: Confidence;
  evidence: Evidence[];
  /** Infrastructure this provider itself runs on, seen through its IPs (e.g. Netlify on AWS eu-central-1). */
  runsOn?: Upstream[];
}

export interface Upstream {
  company: string;
  name: string;
  region?: string;
  evidence: string;
}

export interface Finding {
  severity: "high" | "medium" | "low" | "info";
  title: string;
  detail: string;
}

export interface Scenario {
  company: string;
  companyName: string;
  layers: Layer[];
  outcome: string;
  /** Set when the company breaks the site indirectly, through providers that run on it. */
  via?: string[];
}

export interface ScanResult {
  domain: string;
  scannedAt: string;
  dependencies: Dependency[];
  /** Third-party hosts loaded by the page that no fingerprint recognises yet. */
  unrecognized: string[];
  findings: Finding[];
  scenarios: Scenario[];
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  /** Probes that could not run (network errors etc.), so readers know what is missing. */
  warnings: string[];
}
