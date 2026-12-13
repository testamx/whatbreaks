import { describe, expect, it } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hostMatches, headerMatches, loadVendors, scriptHostMatches } from "../src/fingerprints.js";
import { parseCidr, lookupIp, parseGcpRanges } from "../src/probes/cloudRanges.js";
import { cymruOriginQuery, parseCymruOrigin, parseCymruName, lookupAsn } from "../src/probes/asn.js";
import { extractHosts, isFirstParty } from "../src/probes/page.js";
import { AWS_FIXTURE } from "./helpers.js";

describe("fingerprint matching", () => {
  it("matches suffixes on label boundaries only", () => {
    expect(hostMatches("lola.ns.cloudflare.com.", "ns.cloudflare.com")).toBe(true);
    expect(hostMatches("ns.cloudflare.com", "ns.cloudflare.com")).toBe(true);
    expect(hostMatches("evilns.cloudflare.com.attacker.io", "ns.cloudflare.com")).toBe(false);
    expect(hostMatches("notcloudfront.net", "cloudfront.net")).toBe(false);
  });

  it("supports /regex/ patterns", () => {
    expect(hostMatches("ns-1234.awsdns-56.co.uk", "/^ns-\\d+\\.awsdns-\\d+\\./")).toBe(true);
    expect(hostMatches("ns1.example.com", "/^ns-\\d+\\.awsdns-\\d+\\./")).toBe(false);
  });

  it("matches optional script paths on segment boundaries", () => {
    expect(scriptHostMatches("www.google.com/recaptcha/api.js", "www.google.com/recaptcha")).toBe(true);
    expect(scriptHostMatches("www.google.com/recaptcha/enterprise.js", "google.com/recaptcha")).toBe(true);
    expect(scriptHostMatches("www.google.com/maps/api.js", "www.google.com/recaptcha")).toBe(false);
    expect(scriptHostMatches("www.google.com/recaptcha-enterprise/api.js", "www.google.com/recaptcha")).toBe(false);
    expect(scriptHostMatches("cdn.auth0.com/js/auth0.js", "auth0.com")).toBe(true);
  });

  it("matches headers by name and optional value", () => {
    expect(headerMatches({ server: "cloudflare" }, { name: "Server", value: "^cloudflare" })).toBe("server: cloudflare");
    expect(headerMatches({ server: "nginx" }, { name: "server", value: "^cloudflare" })).toBeUndefined();
    expect(headerMatches({ "x-vercel-id": "fra1::abc" }, { name: "x-vercel-id" })).toBe("x-vercel-id: fra1::abc");
  });
});

describe("vendor files", () => {
  it("all bundled fingerprints load and validate", () => {
    const vendors = loadVendors();
    expect(vendors.length).toBeGreaterThan(80);
    for (const v of vendors) for (const r of v.detect) for (const p of [...(r.ns ?? []), ...(r.cname ?? [])]) hostMatches("x.example", p);
  });

  it("rejects a broken contribution with a helpful message", () => {
    const dir = mkdtempSync(join(tmpdir(), "wb-"));
    writeFileSync(join(dir, "bad.yaml"), "id: Bad Vendor\nname: Bad\ncompany: bad\ndetect: []\n");
    expect(() => loadVendors(dir)).toThrow(/bad.yaml: `id` must be lowercase/);
    writeFileSync(join(dir, "bad.yaml"), "id: bad\nname: Bad\ncompany: bad\ndetect:\n  - layer: dnss\n");
    expect(() => loadVendors(dir)).toThrow(/unknown layer "dnss"/);
  });
});

describe("cloud ranges", () => {
  it("parses CIDRs", () => {
    expect(parseCidr("10.0.0.0/8")).toEqual({ start: 167772160, end: 184549375, prefixLen: 8 });
    expect(parseCidr("10.0.0.5/24")!.start).toBe(167772160);
    expect(parseCidr("nope/8")).toBeUndefined();
  });

  it("prefers the specific AWS service over AMAZON", () => {
    expect(lookupIp(AWS_FIXTURE, "3.85.10.10")).toMatchObject({ service: "EC2", region: "us-east-1" });
    expect(lookupIp(AWS_FIXTURE, "13.32.0.1")).toMatchObject({ service: "CLOUDFRONT" });
    expect(lookupIp(AWS_FIXTURE, "8.8.8.8")).toBeUndefined();
  });

  it("parses GCP ranges and skips IPv6", () => {
    const r = parseGcpRanges({ prefixes: [{ ipv4Prefix: "34.0.0.0/15", scope: "europe-west8", service: "Google Cloud" }, { ipv6Prefix: "2600::/32", scope: "x" }] });
    expect(r).toHaveLength(1);
    expect(lookupIp(r, "34.1.2.3")!.region).toBe("europe-west8");
  });
});

describe("Team Cymru ASN lookup", () => {
  it("builds and parses queries", () => {
    expect(cymruOriginQuery("93.184.216.34")).toBe("34.216.184.93.origin.asn.cymru.com");
    expect(cymruOriginQuery("2001:db8::1")).toBeUndefined();
    expect(parseCymruOrigin("13335 | 104.16.0.0/13 | US | arin | 2014-03-28")).toBe(13335);
    expect(parseCymruOrigin("16509 14618 | 3.80.0.0/12 | US | arin |")).toBe(16509);
    expect(parseCymruName("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US")).toBe("CLOUDFLARENET - Cloudflare, Inc., US");
  });

  it("resolves through a TXT resolver", async () => {
    const txt = async (n: string) =>
      n === "1.1.16.104.origin.asn.cymru.com" ? [["13335 | 104.16.0.0/13 | US | arin | 2014-03-28"]] : n === "AS13335.asn.cymru.com" ? [["13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"]] : [];
    expect(await lookupAsn("104.16.1.1", txt)).toEqual({ asn: 13335, name: "CLOUDFLARENET - Cloudflare, Inc., US" });
    expect(await lookupAsn("192.0.2.1", txt)).toBeUndefined();
  });
});

describe("page parsing", () => {
  it("separates tag loads from inline mentions and resolves relative URLs", () => {
    const html = `<script src="//cdn.example.net/a.js"></script><link rel=preconnect href='https://fonts.gstatic.com'>
      <iframe src="https://js.stripe.com/v3/m"></iframe><script src="/local.js"></script>
      <script>fetch("https://api.segment.io/v1"); load("https://js.stripe.com/x")</script>`;
    const h = extractHosts(html, "https://shop.example.com/");
    expect(h.tagHosts).toEqual(["cdn.example.net", "fonts.gstatic.com", "js.stripe.com", "shop.example.com"]);
    expect(h.tagTargets).toEqual([
      "cdn.example.net/a.js",
      "fonts.gstatic.com/",
      "js.stripe.com/v3/m",
      "shop.example.com/local.js",
    ]);
    expect(h.inlineHosts).toEqual(["api.segment.io"]);
  });

  it("recognizes first-party hosts", () => {
    expect(isFirstParty("static.shop.it", "www.shop.it")).toBe(true);
    expect(isFirstParty("shop.it.evil.com", "shop.it")).toBe(false);
  });
});
