#!/usr/bin/env node
import { parseArgs } from "node:util";
import pc from "picocolors";
import { loadVendors } from "./fingerprints.js";
import { VERSION, REPO_URL } from "./meta.js";
import { liveProbes } from "./probes/index.js";
import { renderText } from "./report.js";
import { scan } from "./scan.js";
import type { ScanResult } from "./types.js";

const HELP = `
${pc.bold("whatbreaks")} — what breaks if Cloudflare (or AWS, or Stripe…) dies?

Usage
  npx whatbreaks <domain> [<domain>...] [options]

Options
  --json               machine-readable output
  --dns <ip,ip>        DNS servers to use (default: system resolver)
  --fail-under <A-F>   exit with code 2 if any grade is worse (for CI)
  -v, --version        print version
  -h, --help           show this help

Examples
  npx whatbreaks example.com
  npx whatbreaks shop.example.it --json > report.json

Only public information is read: DNS records, the homepage HTML and headers,
the TLS certificate. Nothing is attacked or stressed.
${REPO_URL}
`;

const GRADES = ["A", "B", "C", "D", "F"] as const;

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: "boolean", default: false },
      dns: { type: "string" },
      "fail-under": { type: "string" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.version) {
    console.log(VERSION);
    return 0;
  }
  if (values.help || positionals.length === 0) {
    console.log(HELP);
    return positionals.length === 0 && !values.help ? 1 : 0;
  }
  const failUnder = values["fail-under"]?.toUpperCase();
  if (failUnder && !GRADES.includes(failUnder as any)) {
    console.error(`--fail-under must be one of ${GRADES.join(", ")}`);
    return 1;
  }

  const vendors = loadVendors();
  const servers = values.dns?.split(",").map((s) => s.trim()).filter(Boolean);

  const results: ScanResult[] = [];
  let failed = false;
  for (const domain of positionals) {
    if (!values.json) process.stderr.write(pc.dim(`Scanning ${domain}…\n`));
    try {
      const r = await scan(domain, vendors, liveProbes(() => {}, servers), () => {});
      results.push(r);
      if (!values.json) console.log(renderText(r));
    } catch (e) {
      failed = true;
      console.error(pc.red(`✖ ${domain}: ${(e as Error).message}`));
    }
  }

  if (values.json) console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
  if (failed) return 1;
  if (failUnder && results.some((r) => GRADES.indexOf(r.grade) > GRADES.indexOf(failUnder as (typeof GRADES)[number]))) return 2;
  return 0;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(pc.red(`✖ ${(e as Error).message}`));
    process.exit(1);
  },
);
