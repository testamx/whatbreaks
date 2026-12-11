import { headerMatches, hostMatches, normalizeHost, type Vendor } from "./fingerprints.js";
import { lookupIp, type CloudRange } from "./probes/cloudRanges.js";
import { extractHosts, isFirstParty, type PageSnapshot } from "./probes/page.js";
import type { Probes } from "./probes/index.js";
import { evaluate } from "./score.js";
import type { Confidence, Dependency, Evidence, Layer, ScanResult } from "./types.js";

/** Common subdomains that often bypass the CDN and reveal where the backend runs. */
const ORIGIN_HINT_SUBDOMAINS = ["api", "app", "auth", "login", "static", "assets"];
const MAX_IPS = 16;
const MAX_CNAME_HOPS = 8;

export function normalizeDomain(input: string): string {
  let d = input.trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0].split(":")[0];
  return normalizeHost(d);
}

/** Approximate registrable domain (last two labels). Good enough for grouping unknown providers. */
export function baseDomain(host: string): string {
  return normalizeHost(host).split(".").slice(-2).join(".");
}

interface HostDns {
  host: string;
  cnames: string[];
  ips: string[];
}

async function resolveHost(host: string, p: Probes): Promise<HostDns> {
  const cnames: string[] = [];
  let current = host;
  for (let i = 0; i < MAX_CNAME_HOPS; i++) {
    const next = (await p.resolveCname(current))[0];
    if (!next || cnames.includes(normalizeHost(next))) break;
    current = normalizeHost(next);
    cnames.push(current);
  }
  const ips = await p.resolve4(host);
  return { host, cnames, ips };
}

class DependencySet {
  private map = new Map<string, Dependency>();

  add(dep: Omit<Dependency, "confidence" | "evidence">, evidence: Evidence): void {
    const key = `${dep.layer}:${dep.vendorId}`;
    let existing = this.map.get(key);
    if (!existing) {
      existing = { ...dep, confidence: "low", evidence: [] };
      this.map.set(key, existing);
    }
    if (!existing.region && dep.region) existing.region = dep.region;
    if (!existing.evidence.some((e) => e.kind === evidence.kind && e.value === evidence.value)) {
      existing.evidence.push(evidence);
    }
  }

  has(layer: Layer): boolean {
    return [...this.map.values()].some((d) => d.layer === layer);
  }

  list(): Dependency[] {
    const deps = [...this.map.values()];
    for (const d of deps) d.confidence = confidenceOf(d.evidence);
    const order: Layer[] = ["dns", "cdn", "hosting", "auth", "payments", "email", "tls", "support", "analytics", "monitoring", "other"];
    return deps.sort((a, b) => order.indexOf(a.layer) - order.indexOf(b.layer) || a.vendorName.localeCompare(b.vendorName));
  }
}

const STRONG: Evidence["kind"][] = ["ns", "cname", "cloud-range", "mx"];

export function confidenceOf(evidence: Evidence[]): Confidence {
  if (evidence.some((e) => STRONG.includes(e.kind)) || evidence.length >= 2) return "high";
  if (evidence.every((e) => e.value.startsWith("inline:"))) return "low";
  return "medium";
}

function vendorDep(v: Vendor, layer: Layer) {
  return { layer, vendorId: v.id, vendorName: v.name, company: v.company };
}

const CLOUD_NAMES: Record<CloudRange["provider"], { company: string; name: string }> = {
  aws: { company: "aws", name: "Amazon Web Services" },
  gcp: { company: "google", name: "Google Cloud" },
};

export async function scan(input: string, vendors: Vendor[], p: Probes, warn: (msg: string) => void = () => {}): Promise<ScanResult> {
  const domain = normalizeDomain(input);
  const warnings: string[] = [];
  const w = (msg: string) => {
    warnings.push(msg);
    warn(msg);
  };
  const safe = async <T>(label: string, fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch (e) {
      w(`${label} failed: ${(e as Error).message}`);
      return fallback;
    }
  };

  const [ns, mx, txt, page, issuer, ranges] = await Promise.all([
    safe("NS lookup", () => p.resolveNs(domain), [] as string[]),
    safe("MX lookup", () => p.resolveMx(domain), [] as string[]),
    safe("TXT lookup", () => p.resolveTxt(domain), [] as string[][]),
    safe("homepage fetch", () => p.page(domain), undefined as PageSnapshot | undefined),
    safe("TLS handshake", () => p.tlsIssuer(domain), undefined as string | undefined),
    safe("cloud ranges", () => p.cloudRanges(), [] as CloudRange[]),
  ]);

  // Hosts to resolve: apex, www, wherever the homepage redirected, plus origin hints.
  const hosts = new Set([domain, `www.${domain}`]);
  if (page) {
    try {
      hosts.add(normalizeHost(new URL(page.finalUrl).hostname));
    } catch {
      /* ignore */
    }
  }
  for (const s of ORIGIN_HINT_SUBDOMAINS) hosts.add(`${s}.${domain}`);
  const hostDns = (
    await Promise.all([...hosts].map((h) => safe(`DNS for ${h}`, () => resolveHost(h, p), { host: h, cnames: [], ips: [] })))
  ).filter((h) => h.cnames.length || h.ips.length);

  if (!ns.length && !hostDns.length && !page) {
    throw new Error(`could not resolve ${domain}: check the spelling or your network`);
  }

  const deps = new DependencySet();
  const recognizedHosts = new Set<string>();

  for (const v of vendors) {
    for (const rule of v.detect) {
      for (const suffix of rule.ns ?? []) {
        for (const n of ns) if (hostMatches(n, suffix)) deps.add(vendorDep(v, rule.layer), { kind: "ns", value: normalizeHost(n) });
      }
      for (const suffix of rule.cname ?? []) {
        for (const h of hostDns) {
          for (const c of h.cnames) {
            if (hostMatches(c, suffix)) deps.add(vendorDep(v, rule.layer), { kind: "cname", value: `${h.host} → ${c}` });
          }
        }
      }
      for (const suffix of rule.mx ?? []) {
        for (const m of mx) if (hostMatches(m, suffix)) deps.add(vendorDep(v, rule.layer), { kind: "mx", value: normalizeHost(m) });
      }
      for (const inc of rule.spf ?? []) {
        for (const rec of txt.map((t) => t.join(""))) {
          if (!rec.toLowerCase().startsWith("v=spf1")) continue;
          for (const m of rec.matchAll(/include:([^\s]+)/gi)) {
            if (hostMatches(m[1], inc)) deps.add(vendorDep(v, rule.layer), { kind: "spf", value: `include:${m[1]}` });
          }
        }
      }
      if (page) {
        for (const hr of rule.headers ?? []) {
          const hit = headerMatches(page.headers, hr);
          if (hit) deps.add(vendorDep(v, rule.layer), { kind: "header", value: hit });
        }
      }
      if (issuer) {
        for (const iss of rule.tlsIssuer ?? []) {
          if (issuer.toLowerCase().includes(iss.toLowerCase())) deps.add(vendorDep(v, rule.layer), { kind: "tls-issuer", value: issuer });
        }
      }
    }
  }

  // Page third parties.
  const pageHosts = page ? extractHosts(page.html, page.finalUrl) : { tagHosts: [], inlineHosts: [] };
  const thirdParty = (list: string[]) => list.filter((h) => !isFirstParty(h, domain));
  for (const [list, inline] of [[thirdParty(pageHosts.tagHosts), false], [thirdParty(pageHosts.inlineHosts), true]] as const) {
    for (const h of list) {
      for (const v of vendors) {
        for (const rule of v.detect) {
          if ((rule.scriptHosts ?? []).some((s) => hostMatches(h, s))) {
            deps.add(vendorDep(v, rule.layer), { kind: "script", value: inline ? `inline:${h}` : h });
            recognizedHosts.add(h);
          }
        }
      }
    }
  }

  // IP-level evidence: ASN fingerprints and published cloud ranges.
  const ipOwners: { ip: string; host: string }[] = [];
  for (const h of hostDns) for (const ip of h.ips) if (!ipOwners.some((o) => o.ip === ip)) ipOwners.push({ ip, host: h.host });
  if (ipOwners.length > MAX_IPS) ipOwners.length = MAX_IPS;

  const asnResults = await Promise.all(ipOwners.map((o) => safe(`ASN lookup for ${o.ip}`, () => p.asn(o.ip), undefined)));
  const unknownAsnHosts: { host: string; ip: string; asn: number; name?: string }[] = [];

  ipOwners.forEach((o, i) => {
    const isApexLike = o.host === domain || o.host === `www.${domain}`;
    const range = lookupIp(ranges, o.ip);
    if (range) {
      const c = CLOUD_NAMES[range.provider];
      if (range.provider === "aws" && range.service === "CLOUDFRONT") {
        deps.add({ layer: "cdn", vendorId: "aws-cloudfront", vendorName: "Amazon CloudFront", company: "aws" }, { kind: "cloud-range", value: `${o.host} ${o.ip} (CLOUDFRONT)` });
      } else {
        const region = range.region && range.region !== "GLOBAL" ? range.region : undefined;
        deps.add(
          { layer: "hosting", vendorId: range.provider, vendorName: c.name, company: c.company, region },
          { kind: "cloud-range", value: `${o.host} ${o.ip} (${range.service}${region ? ", " + region : ""})` },
        );
      }
    }
    const a = asnResults[i];
    if (!a) return;
    let matched = !!range;
    for (const v of vendors) {
      for (const rule of v.detect) {
        if (rule.asn?.includes(a.asn)) {
          deps.add(vendorDep(v, rule.layer), { kind: "asn", value: `${o.host} ${o.ip} → AS${a.asn}` });
          matched = true;
        }
      }
    }
    if (!matched && isApexLike) unknownAsnHosts.push({ ...o, ...a });
  });

  // Unknown network serving the site: still a dependency, named after its ASN.
  if (!deps.has("cdn") && !deps.has("hosting")) {
    for (const u of unknownAsnHosts) {
      deps.add(
        { layer: "hosting", vendorId: `as${u.asn}`, vendorName: u.name ?? `AS${u.asn}`, company: `as${u.asn}` },
        { kind: "asn", value: `${u.host} ${u.ip} → AS${u.asn}` },
      );
    }
  }

  // Unknown DNS provider: group nameservers by base domain.
  if (!deps.has("dns") && ns.length) {
    for (const n of ns) {
      const b = baseDomain(n);
      deps.add({ layer: "dns", vendorId: `ns-${b}`, vendorName: b, company: b }, { kind: "ns", value: normalizeHost(n) });
    }
  }

  if (deps.has("cdn") && !deps.has("hosting")) {
    w("origin hidden behind the CDN: hosting provider not visible from outside (try --deep in a future version)");
  }

  const unrecognized = [...new Set(thirdParty(pageHosts.tagHosts).filter((h) => !recognizedHosts.has(h)))].sort();
  const dependencies = deps.list();
  const { findings, scenarios, score, grade } = evaluate(dependencies, vendors);

  return {
    domain,
    scannedAt: new Date().toISOString(),
    dependencies,
    unrecognized,
    findings,
    scenarios,
    score,
    grade,
    warnings,
  };
}
