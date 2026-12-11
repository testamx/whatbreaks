import { Resolver } from "node:dns/promises";
import { connect } from "node:tls";
import { lookupAsn, type AsnInfo } from "./asn.js";
import { fetchPage, type PageSnapshot } from "./page.js";
import { loadCloudRanges, type CloudRange } from "./cloudRanges.js";

/**
 * Everything the scanner needs from the outside world. Swappable so tests
 * (and a future web worker) can run the scanner on recorded data.
 */
export interface Probes {
  resolveNs(name: string): Promise<string[]>;
  resolveCname(name: string): Promise<string[]>;
  resolve4(name: string): Promise<string[]>;
  resolveMx(name: string): Promise<string[]>;
  resolveTxt(name: string): Promise<string[][]>;
  asn(ip: string): Promise<AsnInfo | undefined>;
  page(domain: string): Promise<PageSnapshot>;
  tlsIssuer(host: string): Promise<string | undefined>;
  cloudRanges(): Promise<CloudRange[]>;
}

const EMPTY_CODES = new Set(["ENODATA", "ENOTFOUND", "ENOENT"]);

/** DNS "no such record" is an answer, not an error. */
async function orEmpty<T>(p: Promise<T[]>): Promise<T[]> {
  try {
    return await p;
  } catch (e) {
    if (EMPTY_CODES.has((e as NodeJS.ErrnoException).code ?? "")) return [];
    throw e;
  }
}

function tlsIssuer(host: string): Promise<string | undefined> {
  return new Promise((resolve) => {
    const socket = connect({ host, port: 443, servername: host, timeout: 10_000 }, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      const issuer = cert?.issuer;
      resolve(issuer ? String(issuer.O ?? issuer.CN ?? "") || undefined : undefined);
    });
    socket.on("error", () => resolve(undefined));
    socket.on("timeout", () => {
      socket.destroy();
      resolve(undefined);
    });
  });
}

export function liveProbes(warn: (msg: string) => void, servers?: string[]): Probes {
  const r = new Resolver({ timeout: 5_000, tries: 2 });
  if (servers?.length) r.setServers(servers);
  let ranges: Promise<CloudRange[]> | undefined;
  return {
    resolveNs: (n) => orEmpty(r.resolveNs(n)),
    resolveCname: (n) => orEmpty(r.resolveCname(n)),
    resolve4: (n) => orEmpty(r.resolve4(n)),
    resolveMx: async (n) => (await orEmpty(r.resolveMx(n))).sort((a, b) => a.priority - b.priority).map((m) => m.exchange),
    resolveTxt: (n) => orEmpty(r.resolveTxt(n)),
    asn: (ip) => lookupAsn(ip, (n) => orEmpty(r.resolveTxt(n))),
    page: fetchPage,
    tlsIssuer,
    cloudRanges: () => (ranges ??= loadCloudRanges(warn)),
  };
}
