import type { Probes } from "../src/probes/index.js";
import type { PageSnapshot } from "../src/probes/page.js";
import { parseAwsRanges, type CloudRange } from "../src/probes/cloudRanges.js";

export interface FakeWorld {
  ns?: Record<string, string[]>;
  cname?: Record<string, string>;
  a?: Record<string, string[]>;
  mx?: Record<string, string[]>;
  txt?: Record<string, string[][]>;
  asn?: Record<string, { asn: number; name?: string }>;
  page?: PageSnapshot | Error;
  issuer?: string;
  ranges?: CloudRange[];
}

export const AWS_FIXTURE = parseAwsRanges({
  prefixes: [
    { ip_prefix: "3.80.0.0/12", region: "us-east-1", service: "AMAZON" },
    { ip_prefix: "3.80.0.0/12", region: "us-east-1", service: "EC2" },
    { ip_prefix: "13.32.0.0/15", region: "GLOBAL", service: "AMAZON" },
    { ip_prefix: "13.32.0.0/15", region: "GLOBAL", service: "CLOUDFRONT" },
    { ip_prefix: "18.184.0.0/15", region: "eu-central-1", service: "EC2" },
  ],
});

export function fakeProbes(w: FakeWorld): Probes {
  return {
    resolveNs: async (n) => w.ns?.[n] ?? [],
    resolveCname: async (n) => (w.cname?.[n] ? [w.cname[n]] : []),
    resolve4: async (n) => w.a?.[n] ?? [],
    resolveMx: async (n) => w.mx?.[n] ?? [],
    resolveTxt: async (n) => w.txt?.[n] ?? [],
    asn: async (ip) => w.asn?.[ip],
    page: async () => {
      if (!w.page) throw new Error("connection refused");
      if (w.page instanceof Error) throw w.page;
      return w.page;
    },
    tlsIssuer: async () => w.issuer,
    cloudRanges: async () => w.ranges ?? AWS_FIXTURE,
  };
}
