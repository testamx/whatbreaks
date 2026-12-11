import type { Vendor } from "./fingerprints.js";
import { CRITICAL_LAYERS, LAYER_INFO, type Dependency, type Finding, type Layer, type ScanResult, type Scenario } from "./types.js";

/** Points lost when a whole layer hangs on one company. */
const SPOF_PENALTY = 10;
/** Extra points lost for every additional critical layer held by the same company. */
const CORRELATION_PENALTY = 8;
const SINGLE_REGION_PENALTY = 6;
/** Points lost for each cloud a provider silently runs on (an extra, hidden way to fail). */
const HIDDEN_UPSTREAM_PENALTY = 4;
/** Layers where a second provider can take over when one fails. */
const PARALLEL_LAYERS: Layer[] = ["dns", "cdn", "payments"];

const KNOWN_COMPANIES: Record<string, string> = {
  aws: "Amazon Web Services",
  google: "Google",
  microsoft: "Microsoft",
  cloudflare: "Cloudflare",
};

function companyName(company: string, deps: Dependency[], vendors: Vendor[]): string {
  const v = vendors.find((x) => x.company === company && x.companyName);
  if (v?.companyName) return v.companyName;
  if (KNOWN_COMPANIES[company]) return KNOWN_COMPANIES[company];
  return deps.find((d) => d.company === company)?.vendorName ?? company;
}

export function gradeOf(score: number): ScanResult["grade"] {
  if (score >= 80) return "A";
  if (score >= 65) return "B";
  if (score >= 50) return "C";
  if (score >= 35) return "D";
  return "F";
}

export function evaluate(deps: Dependency[], vendors: Vendor[]) {
  const findings: Finding[] = [];
  let score = 100;

  // Only trust medium/high confidence evidence for SPOF verdicts.
  const solid = deps.filter((d) => d.confidence !== "low");
  const companiesOn = (layer: Layer) => [...new Set(solid.filter((d) => d.layer === layer).map((d) => d.company))];

  /**
   * company → critical layers that break when that company goes down.
   * On "parallel" layers (DNS, CDN, payments) a second provider can take over, so a company
   * only breaks the layer when it is the only one. On "series" layers (hosting, login) every
   * provider is needed for its part of the site, so each one breaks it on its own.
   */
  const soleOwner = new Map<string, Layer[]>();
  const mark = (c: string, layer: Layer) => soleOwner.set(c, [...(soleOwner.get(c) ?? []), layer]);
  for (const layer of CRITICAL_LAYERS) {
    const companies = companiesOn(layer);
    if (companies.length === 0) continue;
    const info = LAYER_INFO[layer];
    const parallel = PARALLEL_LAYERS.includes(layer);
    if (parallel && companies.length > 1) continue;
    for (const c of companies) mark(c, layer);
    score -= SPOF_PENALTY * info.weight;
    const names = companies.map((c) => companyName(c, deps, vendors)).join(", ");
    findings.push({
      severity: info.weight >= 0.9 ? "high" : "medium",
      title: parallel || companies.length === 1 ? `${info.label}: single provider (${names})` : `${info.label}: each provider is required (${names})`,
      detail: `If ${companies.length === 1 ? "it" : "any of them"} goes down: ${info.impact}.`,
    });
  }

  for (const [c, layers] of soleOwner) {
    // CDN + hosting from one product (Netlify, Vercel…) is one service, not two correlated ones.
    const sameProduct =
      layers.includes("cdn") &&
      layers.includes("hosting") &&
      solid.some((a) => a.company === c && a.layer === "cdn" && solid.some((b) => b.layer === "hosting" && b.vendorId === a.vendorId));
    const distinct = layers.length - (sameProduct ? 1 : 0);
    if (distinct < 2) continue;
    score -= CORRELATION_PENALTY * (distinct - 1);
    findings.push({
      severity: "high",
      title: `${companyName(c, deps, vendors)} holds ${layers.length} critical layers`,
      detail: `${layers.map((l) => LAYER_INFO[l].label).join(" + ")} fail together: one outage hits all of them at once.`,
    });
  }

  const regions = [...new Set(solid.filter((d) => d.layer === "hosting" && d.region).map((d) => d.region!))];
  const hostingCompanies = companiesOn("hosting");
  if (regions.length === 1 && hostingCompanies.length === 1) {
    score -= SINGLE_REGION_PENALTY;
    findings.push({
      severity: regions[0] === "us-east-1" ? "high" : "medium",
      title: `Backend seen in one region only: ${regions[0]}`,
      detail:
        regions[0] === "us-east-1"
          ? "us-east-1 is the region behind the largest AWS outages (e.g. October 2025)."
          : "A regional outage would take the visible backend down with it.",
    });
  }

  for (const layer of PARALLEL_LAYERS) {
    const n = companiesOn(layer).length;
    if (n >= 2) {
      findings.push({ severity: "info", title: `${LAYER_INFO[layer].label}: ${n} providers`, detail: "Looks redundant from the outside." });
    }
  }

  // Hidden upstreams: a provider that itself runs on another company's cloud.
  const indirect = new Map<string, { layers: Set<Layer>; via: Set<string>; name: string; regions: Set<string> }>();
  for (const d of solid) {
    if (!d.runsOn?.length || !soleOwner.get(d.company)?.includes(d.layer)) continue;
    for (const u of d.runsOn) {
      if (u.company === d.company) continue;
      const e = indirect.get(u.company) ?? { layers: new Set(), via: new Set(), name: u.name, regions: new Set() };
      e.layers.add(d.layer);
      e.via.add(d.vendorName);
      if (u.region) e.regions.add(u.region);
      indirect.set(u.company, e);
    }
  }
  for (const [, e] of indirect) {
    score -= HIDDEN_UPSTREAM_PENALTY;
    const where = e.regions.size ? ` (${[...e.regions].join(", ")})` : "";
    findings.push({
      severity: "medium",
      title: `${[...e.via].join(", ")} runs on ${e.name}${where}`,
      detail: `A hidden dependency: an ${e.name} outage can take ${[...e.via].join(", ")}, and this site, down with it.`,
    });
  }

  const outcomeOf = (layers: Layer[]) =>
    layers.includes("dns") || layers.includes("cdn")
      ? "the site goes offline"
      : layers.includes("hosting")
        ? "the site loads partly, backend calls fail"
        : layers.map((l) => LAYER_INFO[l]!.impact).join("; ");

  const scenarios: Scenario[] = [...soleOwner.entries()].map(([c, layers]) => ({
    company: c,
    companyName: companyName(c, deps, vendors),
    layers,
    outcome: outcomeOf(layers),
  }));
  for (const [c, e] of indirect) {
    const existing = scenarios.find((s) => s.company === c);
    const layers = CRITICAL_LAYERS.filter((l) => e.layers.has(l) || existing?.layers.includes(l));
    const via = [...e.via];
    if (existing) {
      existing.layers = layers;
      existing.outcome = outcomeOf(layers);
      existing.via = via;
    } else {
      scenarios.push({ company: c, companyName: e.name, layers, outcome: outcomeOf(layers), via });
    }
  }
  scenarios.sort((a, b) => b.layers.length - a.layers.length || Number(!!a.via) - Number(!!b.via));

  score = Math.max(0, Math.min(100, Math.round(score)));
  return { findings, scenarios, score, grade: gradeOf(score) };
}
