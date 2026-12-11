import { normalizeHost } from "../fingerprints.js";
import { REPO_URL, VERSION } from "../meta.js";

export interface PageSnapshot {
  finalUrl: string;
  status: number;
  /** Lower-cased header names. */
  headers: Record<string, string>;
  html: string;
}

const MAX_HTML = 2 * 1024 * 1024;
export const USER_AGENT = `whatbreaks/${VERSION} (+${REPO_URL})`;

export async function fetchPage(domain: string): Promise<PageSnapshot> {
  const res = await fetch(`https://${domain}/`, {
    redirect: "follow",
    signal: AbortSignal.timeout(15_000),
    headers: { "user-agent": USER_AGENT, accept: "text/html,*/*" },
  });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
  const html = (await res.text()).slice(0, MAX_HTML);
  return { finalUrl: res.url, status: res.status, headers, html };
}

function hostOf(url: string, base: string): string | undefined {
  try {
    const u = new URL(url.replace(/&amp;/g, "&"), base);
    return u.protocol === "http:" || u.protocol === "https:" ? normalizeHost(u.hostname) : undefined;
  } catch {
    return undefined;
  }
}

export interface PageHosts {
  /** Hosts referenced by script/link/iframe tags: real third-party loads. */
  tagHosts: string[];
  /** Hosts that only appear as absolute URLs inside inline scripts (lower confidence). */
  inlineHosts: string[];
}

const TAG_RE = /<(script|link|iframe)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>/gi;
const INLINE_SCRIPT_RE = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
const ABS_URL_RE = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi;

export function extractHosts(html: string, baseUrl: string): PageHosts {
  const tag = new Set<string>();
  const inline = new Set<string>();
  for (const m of html.matchAll(TAG_RE)) {
    const h = hostOf(m[2], baseUrl);
    if (h) tag.add(h);
  }
  for (const m of html.matchAll(INLINE_SCRIPT_RE)) {
    for (const u of m[1].matchAll(ABS_URL_RE)) inline.add(normalizeHost(u[1]));
  }
  for (const h of tag) inline.delete(h);
  return { tagHosts: [...tag].sort(), inlineHosts: [...inline].sort() };
}

/** Rough first-party check: same registrable-ish domain (strips a leading www.). */
export function isFirstParty(host: string, domain: string): boolean {
  const d = normalizeHost(domain).replace(/^www\./, "");
  const h = normalizeHost(host);
  return h === d || h.endsWith("." + d);
}
