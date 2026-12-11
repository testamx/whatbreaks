import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { parse } from "yaml";
import type { Layer } from "./types.js";

export interface HeaderRule {
  name: string;
  /** Optional case-insensitive regex the header value must match. */
  value?: string;
}

export interface DetectRule {
  layer: Layer;
  ns?: string[];
  cname?: string[];
  mx?: string[];
  spf?: string[];
  scriptHosts?: string[];
  headers?: HeaderRule[];
  asn?: number[];
  tlsIssuer?: string[];
}

export interface Vendor {
  id: string;
  name: string;
  company: string;
  companyName?: string;
  website?: string;
  /** Free-text caveat shown to contributors, e.g. "runs on top of AWS". */
  note?: string;
  detect: DetectRule[];
}

const VALID_LAYERS = new Set<Layer>([
  "dns", "cdn", "hosting", "auth", "payments", "email", "tls",
  "analytics", "support", "monitoring", "other",
]);

export const DEFAULT_VENDOR_DIR = fileURLToPath(new URL("../fingerprints/vendors/", import.meta.url));

/** Validates one parsed YAML document and returns a Vendor, or throws with a contributor-friendly message. */
export function validateVendor(raw: unknown, source: string): Vendor {
  const v = raw as Partial<Vendor>;
  const fail = (msg: string): never => {
    throw new Error(`${source}: ${msg}`);
  };
  if (!v || typeof v !== "object") fail("file is empty or not a YAML mapping");
  if (!v.id || !/^[a-z0-9][a-z0-9-]*$/.test(v.id)) fail("`id` must be lowercase letters, digits and dashes");
  if (!v.name) fail("`name` is required");
  if (!v.company) fail("`company` is required (use the same value for products of one company, e.g. aws)");
  if (!Array.isArray(v.detect) || v.detect.length === 0) fail("`detect` must be a non-empty list");
  for (const rule of v.detect!) {
    if (!VALID_LAYERS.has(rule.layer)) fail(`unknown layer "${rule.layer}"`);
  }
  return v as Vendor;
}

export function loadVendors(dir: string = DEFAULT_VENDOR_DIR): Vendor[] {
  const files = readdirSync(dir).filter((f) => f.endsWith(".yaml") || f.endsWith(".yml")).sort();
  const vendors = files.map((f) => validateVendor(parse(readFileSync(join(dir, f), "utf8")), f));
  const seen = new Set<string>();
  for (const v of vendors) {
    if (seen.has(v.id)) throw new Error(`duplicate vendor id "${v.id}"`);
    seen.add(v.id);
  }
  return vendors;
}

export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

/**
 * True when `host` equals `suffix` or is a subdomain of it.
 * A pattern written as /regex/ is matched as a case-insensitive regex instead
 * (needed for names like ns-123.awsdns-45.org).
 */
export function hostMatches(host: string, suffix: string): boolean {
  const h = normalizeHost(host);
  if (suffix.length > 2 && suffix.startsWith("/") && suffix.endsWith("/")) {
    return new RegExp(suffix.slice(1, -1), "i").test(h);
  }
  const s = normalizeHost(suffix);
  return h === s || h.endsWith("." + s);
}

/** Matches a script host, optionally followed by a path prefix on a segment boundary. */
export function scriptHostMatches(target: string, pattern: string): boolean {
  const targetSlash = target.indexOf("/");
  const host = targetSlash === -1 ? target : target.slice(0, targetSlash);
  if (pattern.length > 2 && pattern.startsWith("/") && pattern.endsWith("/")) {
    return hostMatches(host, pattern);
  }
  const patternSlash = pattern.indexOf("/");
  if (patternSlash === -1) return hostMatches(host, pattern);
  const patternHost = pattern.slice(0, patternSlash);
  const patternPath = pattern.slice(patternSlash);
  const path = targetSlash === -1 ? "/" : target.slice(targetSlash);
  const pathPrefix = patternPath.endsWith("/") ? patternPath : patternPath + "/";
  return hostMatches(host, patternHost) && (path === patternPath || path.startsWith(pathPrefix));
}

export function headerMatches(headers: Record<string, string>, rule: HeaderRule): string | undefined {
  const value = headers[rule.name.toLowerCase()];
  if (value === undefined) return undefined;
  if (rule.value && !new RegExp(rule.value, "i").test(value)) return undefined;
  return `${rule.name.toLowerCase()}: ${value}`;
}
