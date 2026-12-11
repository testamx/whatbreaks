import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/** One published IP range of a cloud provider. */
export interface CloudRange {
  start: number;
  end: number;
  prefixLen: number;
  provider: "aws" | "gcp";
  region: string;
  /** e.g. EC2, CLOUDFRONT, S3 for AWS; "Google Cloud" for GCP. */
  service: string;
}

export function ipv4ToInt(ip: string): number | undefined {
  const parts = ip.split(".");
  if (parts.length !== 4) return undefined;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return undefined;
    const v = Number(p);
    if (v > 255) return undefined;
    n = n * 256 + v;
  }
  return n;
}

export function parseCidr(cidr: string): { start: number; end: number; prefixLen: number } | undefined {
  const [ip, lenStr] = cidr.split("/");
  const base = ipv4ToInt(ip);
  const len = Number(lenStr);
  if (base === undefined || !Number.isInteger(len) || len < 0 || len > 32) return undefined;
  const size = 2 ** (32 - len);
  const start = Math.floor(base / size) * size;
  return { start, end: start + size - 1, prefixLen: len };
}

export function parseAwsRanges(json: any): CloudRange[] {
  const out: CloudRange[] = [];
  for (const p of json?.prefixes ?? []) {
    const c = parseCidr(p.ip_prefix);
    if (c) out.push({ ...c, provider: "aws", region: p.region, service: p.service });
  }
  return out;
}

export function parseGcpRanges(json: any): CloudRange[] {
  const out: CloudRange[] = [];
  for (const p of json?.prefixes ?? []) {
    if (!p.ipv4Prefix) continue;
    const c = parseCidr(p.ipv4Prefix);
    if (c) out.push({ ...c, provider: "gcp", region: p.scope, service: p.service ?? "Google Cloud" });
  }
  return out;
}

/**
 * Finds the most specific range containing `ip`. AWS lists the same block under the
 * generic "AMAZON" service and a specific one (EC2, CLOUDFRONT…); the specific one wins.
 */
export function lookupIp(ranges: CloudRange[], ip: string): CloudRange | undefined {
  const n = ipv4ToInt(ip);
  if (n === undefined) return undefined;
  let best: CloudRange | undefined;
  for (const r of ranges) {
    if (n < r.start || n > r.end) continue;
    if (
      !best ||
      r.prefixLen > best.prefixLen ||
      (r.prefixLen === best.prefixLen && best.service === "AMAZON" && r.service !== "AMAZON")
    ) {
      best = r;
    }
  }
  return best;
}

const SOURCES = [
  { name: "aws", url: "https://ip-ranges.amazonaws.com/ip-ranges.json", parse: parseAwsRanges },
  { name: "gcp", url: "https://www.gstatic.com/ipranges/cloud.json", parse: parseGcpRanges },
];

const CACHE_DIR = join(homedir(), ".cache", "whatbreaks");
const DAY_MS = 24 * 60 * 60 * 1000;

async function fetchJsonCached(name: string, url: string): Promise<unknown> {
  const file = join(CACHE_DIR, `ranges-${name}.json`);
  try {
    if (Date.now() - statSync(file).mtimeMs < DAY_MS) return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    /* no cache yet */
  }
  const res = await fetch(url, { signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  const text = await res.text();
  try {
    mkdirSync(CACHE_DIR, { recursive: true });
    writeFileSync(file, text);
  } catch {
    /* cache is best effort */
  }
  return JSON.parse(text);
}

/** Downloads (or reads from a 24h cache) the published AWS and GCP ranges. */
export async function loadCloudRanges(warn: (msg: string) => void): Promise<CloudRange[]> {
  const all: CloudRange[] = [];
  await Promise.all(
    SOURCES.map(async (s) => {
      try {
        all.push(...s.parse(await fetchJsonCached(s.name, s.url)));
      } catch (e) {
        warn(`could not load ${s.name.toUpperCase()} IP ranges (${(e as Error).message}); region detection limited`);
      }
    }),
  );
  return all;
}
