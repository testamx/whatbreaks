import pc from "picocolors";
import { REPO_URL } from "./meta.js";
import { LAYER_INFO, type ScanResult } from "./types.js";

const MAX_URL = 7_500;

function issueUrl(template: string, params: Record<string, string>): string {
  const q = new URLSearchParams({ template, ...params });
  let url = `${REPO_URL}/issues/new?${q}`;
  if (url.length > MAX_URL) url = url.slice(0, MAX_URL);
  return url;
}

export function dependencySummary(r: ScanResult): string {
  return r.dependencies
    .map((d) => `${d.layer}: ${d.vendorName}${d.region ? ` (${d.region})` : ""}${d.runsOn?.length ? ` on ${d.runsOn.map((u) => u.name + (u.region ? " " + u.region : "")).join(", ")}` : ""} [${d.confidence}] ← ${d.evidence.map((e) => e.value).join("; ")}`)
    .join("\n");
}

/** Prefilled GitHub issue to report a wrong or missing detection. */
export function wrongDetectionUrl(r: ScanResult): string {
  return issueUrl("wrong-detection.yml", {
    title: `Wrong detection: ${r.domain}`,
    domain: r.domain,
  });
}

/** Prefilled GitHub issue asking to fingerprint unknown third-party hosts. */
export function newVendorUrl(r: ScanResult): string {
  return issueUrl("new-vendor.yml", {
    title: `Unrecognized third parties on ${r.domain}`,
    hosts: r.unrecognized.join("\n"),
    seen_on: r.domain,
  });
}

const GRADE_COLOR: Record<ScanResult["grade"], (s: string) => string> = {
  A: pc.green,
  B: pc.green,
  C: pc.yellow,
  D: pc.red,
  F: pc.red,
};

export function renderText(r: ScanResult): string {
  const out: string[] = [];
  const g = GRADE_COLOR[r.grade];
  out.push("");
  out.push(`${pc.bold("whatbreaks")} · ${pc.bold(r.domain)}`);
  out.push(`Fragility grade: ${g(pc.bold(` ${r.grade} `))}  ${pc.dim(`(${r.score}/100, higher is sturdier)`)}`);
  out.push("");

  if (r.dependencies.length) {
    out.push(pc.bold("Depends on"));
    const w = Math.max(...r.dependencies.map((d) => LAYER_INFO[d.layer].label.length));
    for (const d of r.dependencies) {
      const label = LAYER_INFO[d.layer].label.padEnd(w);
      const region = d.region ? pc.cyan(` ${d.region}`) : "";
      const conf = d.confidence === "high" ? "" : pc.dim(` (${d.confidence} confidence)`);
      out.push(`  ${pc.dim(label)}  ${d.vendorName}${region}${conf}`);
      out.push(`  ${" ".repeat(w)}  ${pc.dim("↳ " + d.evidence.slice(0, 2).map((e) => e.value).join(", "))}`);
      for (const u of d.runsOn ?? []) {
        out.push(`  ${" ".repeat(w)}  ${pc.dim("↳ runs on ")}${u.name}${u.region ? pc.cyan(" " + u.region) : ""}`);
      }
    }
    out.push("");
  }

  if (r.scenarios.length) {
    out.push(pc.bold("What breaks if…"));
    for (const s of r.scenarios) {
      const layers = s.layers.map((l) => LAYER_INFO[l].label).join(" + ");
      const via = s.via?.length ? pc.dim(` via ${s.via.join(", ")}`) : "";
      out.push(`  ${pc.red("✖")} ${pc.bold(s.companyName)} goes down → ${s.outcome}${via} ${pc.dim(`(${layers})`)}`);
    }
    out.push("");
  }

  const notable = r.findings.filter((f) => f.severity !== "info");
  const good = r.findings.filter((f) => f.severity === "info");
  if (notable.length || good.length) {
    out.push(pc.bold("Findings"));
    for (const f of notable) {
      const icon = f.severity === "high" ? pc.red("●") : f.severity === "medium" ? pc.yellow("●") : pc.dim("●");
      out.push(`  ${icon} ${f.title}`);
      out.push(`    ${pc.dim(f.detail)}`);
    }
    for (const f of good) out.push(`  ${pc.green("●")} ${f.title} ${pc.dim(f.detail)}`);
    out.push("");
  }

  if (r.warnings.length) {
    out.push(pc.bold("Not visible from outside"));
    for (const w of r.warnings) out.push(`  ${pc.dim("· " + w)}`);
    out.push("");
  }

  if (r.unrecognized.length) {
    const n = r.unrecognized.length;
    out.push(`${pc.bold(`${n} third ${n === 1 ? "party" : "parties"} we don't recognize yet:`)} ${pc.dim(r.unrecognized.slice(0, 6).join(", "))}${r.unrecognized.length > 6 ? pc.dim(", …") : ""}`);
    out.push(`  Help classify them (30 seconds): ${pc.underline(newVendorUrl(r))}`);
    out.push("");
  }

  out.push(pc.dim(`Something wrong? Report it: ${wrongDetectionUrl(r)}`));
  out.push(pc.dim(`(attach the output of: npx whatbreaks ${r.domain} --json)`));
  out.push("");
  return out.join("\n");
}
