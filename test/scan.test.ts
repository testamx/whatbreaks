import { stripVTControlCharacters } from "node:util";
import { describe, expect, it } from "vitest";
import { loadVendors } from "../src/fingerprints.js";
import { scan, normalizeDomain } from "../src/scan.js";
import { renderText, wrongDetectionUrl, newVendorUrl } from "../src/report.js";
import { fakeProbes } from "./helpers.js";
import { parseAwsRanges } from "../src/probes/cloudRanges.js";

const vendors = loadVendors();

const SHOP_HTML = `<!doctype html><html><head>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
<script src="https://js.stripe.com/v3/"></script>
<script src="https://cdn.auth0.com/js/auth0-spa-js/2.0/auth0-spa-js.production.js"></script>
<script src="/static/app.js"></script>
<script src="https://static.shop-example.it/bundle.js"></script>
<script src="https://widget.unknown-vendor.io/embed.js"></script>
<script>window.cfg = { pay: "https://m.stripe.network/inner.html" }</script>
</head><body></body></html>`;

/** A typical small e-commerce: Cloudflare in front, backend API on AWS us-east-1. */
const shop = fakeProbes({
  ns: { "shop-example.it": ["lola.ns.cloudflare.com", "rob.ns.cloudflare.com."] },
  a: {
    "shop-example.it": ["104.16.1.1"],
    "www.shop-example.it": ["104.16.1.1"],
    "api.shop-example.it": ["3.85.10.10"],
  },
  mx: { "shop-example.it": ["aspmx.l.google.com", "alt1.aspmx.l.google.com"] },
  txt: { "shop-example.it": [["v=spf1 include:_spf.google.com ", "include:sendgrid.net ~all"], ["google-site-verification=x"]] },
  asn: {
    "104.16.1.1": { asn: 13335, name: "CLOUDFLARENET - Cloudflare, Inc., US" },
    "3.85.10.10": { asn: 14618, name: "AMAZON-AES - Amazon.com, Inc., US" },
  },
  page: {
    finalUrl: "https://www.shop-example.it/",
    status: 200,
    headers: { "cf-ray": "8a1b2c3d4e5f-MXP", server: "cloudflare" },
    html: SHOP_HTML,
  },
  issuer: "Google Trust Services",
});

describe("scan: Cloudflare + AWS us-east-1 shop", async () => {
  const r = await scan("https://Shop-Example.it/path?x=1", vendors, shop);
  const find = (layer: string, id: string) => r.dependencies.find((d) => d.layer === layer && d.vendorId === id);

  it("normalizes the domain", () => {
    expect(r.domain).toBe("shop-example.it");
  });

  it("detects every layer", () => {
    expect(find("dns", "cloudflare")?.confidence).toBe("high");
    expect(find("cdn", "cloudflare")?.evidence.map((e) => e.kind).sort()).toEqual(["asn", "header", "header"]);
    expect(find("hosting", "aws")?.region).toBe("us-east-1");
    expect(find("auth", "auth0")).toBeDefined();
    expect(find("payments", "stripe")).toBeDefined();
    expect(find("email", "google-workspace")).toBeDefined();
    expect(find("email", "sendgrid")).toBeDefined();
    expect(find("tls", "google-trust-services")).toBeDefined();
    expect(find("analytics", "google-analytics")).toBeDefined();
  });

  it("merges script and inline evidence for one vendor", () => {
    expect(find("payments", "stripe")!.evidence.map((e) => e.value)).toEqual(["js.stripe.com", "inline:m.stripe.network"]);
  });

  it("lists unknown third parties but not first-party hosts", () => {
    expect(r.unrecognized).toEqual(["widget.unknown-vendor.io"]);
  });

  it("explains what breaks", () => {
    const cf = r.scenarios.find((s) => s.company === "cloudflare")!;
    expect(cf.layers).toEqual(["dns", "cdn"]);
    expect(cf.outcome).toBe("the site goes offline");
    expect(r.scenarios.find((s) => s.company === "aws")!.outcome).toMatch(/backend calls fail/);
    expect(r.findings.some((f) => f.title === "Cloudflare holds 2 critical layers")).toBe(true);
    expect(r.findings.some((f) => f.title.includes("us-east-1") && f.severity === "high")).toBe(true);
  });

  it("scores it as fragile", () => {
    // 100 - 10 dns - 10 cdn - 9 hosting - 7 auth - 6 payments - 8 correlation - 6 region
    expect(r.score).toBe(44);
    expect(r.grade).toBe("D");
  });

  it("renders a readable report with prefilled issue links", () => {
    const text = stripVTControlCharacters(renderText(r));
    expect(text).toContain("Cloudflare goes down → the site goes offline");
    const wrong = new URL(wrongDetectionUrl(r));
    expect(wrong.pathname).toBe("/testamx/whatbreaks/issues/new");
    expect(wrong.searchParams.get("template")).toBe("wrong-detection.yml");
    expect(wrong.searchParams.get("domain")).toBe("shop-example.it");
    expect(new URL(newVendorUrl(r)).searchParams.get("hosts")).toBe("widget.unknown-vendor.io");
  });
});

describe("scan: path-specific script fingerprints", () => {
  it("detects the reCAPTCHA path without matching unrelated Google scripts", async () => {
    const scanPage = (scriptUrl: string) =>
      scan(
        "forms.example",
        vendors,
        fakeProbes({
          page: {
            finalUrl: "https://forms.example/",
            status: 200,
            headers: {},
            html: `<script src="${scriptUrl}"></script>`,
          },
        }),
      );

    const recaptcha = await scanPage("https://www.google.com/recaptcha/api.js");
    expect(recaptcha.dependencies.find((d) => d.vendorId === "google-recaptcha")).toBeDefined();

    const maps = await scanPage("https://www.google.com/maps/api.js");
    expect(maps.dependencies.find((d) => d.vendorId === "google-recaptcha")).toBeUndefined();
  });
});

describe("scan: redundancy and unknown providers", () => {
  it("treats two DNS companies as redundant", async () => {
    const r = await scan(
      "multi.example",
      vendors,
      fakeProbes({
        ns: { "multi.example": ["ns-12.awsdns-01.com", "ns-900.awsdns-40.net", "a1-1.akam.net"] },
        a: { "multi.example": ["18.184.1.1"] },
        page: { finalUrl: "https://multi.example/", status: 200, headers: {}, html: "" },
      }),
    );
    expect(r.dependencies.filter((d) => d.layer === "dns").map((d) => d.vendorId).sort()).toEqual(["akamai", "aws-route53"]);
    expect(r.findings.some((f) => f.title === "DNS: 2 providers")).toBe(true);
    expect(r.scenarios.find((s) => s.company === "aws")!.layers).toEqual(["hosting"]);
    expect(r.dependencies.find((d) => d.vendorId === "aws")!.region).toBe("eu-central-1");
  });

  it("names unknown DNS and hosting after nameservers and ASN", async () => {
    const r = await scan(
      "piccolo.example",
      vendors,
      fakeProbes({
        ns: { "piccolo.example": ["ns1.tinyhost.example", "ns2.tinyhost.example"] },
        a: { "piccolo.example": ["192.0.2.10"] },
        asn: { "192.0.2.10": { asn: 64500, name: "TINYHOST-AS - Tiny Host Srl, IT" } },
      }),
    );
    expect(r.dependencies.find((d) => d.layer === "dns")!.vendorName).toBe("tinyhost.example");
    expect(r.dependencies.find((d) => d.layer === "hosting")!.vendorName).toBe("TINYHOST-AS - Tiny Host Srl, IT");
    expect(r.warnings).toContain("homepage fetch failed: connection refused");
  });

  it("spots CloudFront from published AWS ranges and warns the origin is hidden", async () => {
    const r = await scan(
      "cf.example",
      vendors,
      fakeProbes({
        ns: { "cf.example": ["ns-1.awsdns-1.org"] },
        cname: { "www.cf.example": "d111111abcdef8.cloudfront.net" },
        a: { "cf.example": ["13.32.1.1"], "www.cf.example": ["13.32.1.2"] },
      }),
    );
    const cdn = r.dependencies.find((d) => d.layer === "cdn")!;
    expect(cdn.vendorId).toBe("aws-cloudfront");
    expect(cdn.evidence.map((e) => e.kind)).toContain("cname");
    expect(r.dependencies.some((d) => d.layer === "hosting")).toBe(false);
    expect(r.warnings.some((w) => w.startsWith("origin hidden behind the CDN"))).toBe(true);
    expect(r.scenarios[0]).toMatchObject({ company: "aws", layers: ["dns", "cdn"] });
  });

  it("fails clearly on a domain that does not exist", async () => {
    await expect(scan("nope.invalid", vendors, fakeProbes({}))).rejects.toThrow(/could not resolve nope.invalid/);
  });

  it("strips scheme, path, port and trailing dot", () => {
    expect(normalizeDomain(" HTTPS://www.Example.com:8443/a/b?c#d ")).toBe("www.example.com");
    expect(normalizeDomain("example.com.")).toBe("example.com");
  });
});

describe("scan: Netlify site given as www. (regression from the first real-world test)", async () => {
  const r = await scan(
    "www.maidmath.online",
    vendors,
    fakeProbes({
      ns: { "maidmath.online": ["dns1.registrar-servers.com", "dns2.registrar-servers.com"] },
      cname: { "www.maidmath.online": "maidmath.netlify.app" },
      a: { "www.maidmath.online": ["63.176.8.218", "35.157.26.135"] },
      page: {
        finalUrl: "https://www.maidmath.online/",
        status: 200,
        headers: { "x-nf-request-id": "01M9J9ECZC2MVQKSASHEXTDVZC", server: "Netlify" },
        html: `<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">`,
      },
      issuer: "Let's Encrypt",
      ranges: parseAwsRanges({
        prefixes: [
          { ip_prefix: "35.156.0.0/14", region: "eu-central-1", service: "EC2" },
          // Real-world case: the second IP sits in a range published without a region.
          { ip_prefix: "63.176.0.0/15", region: "GLOBAL", service: "AMAZON" },
        ],
      }),
    }),
  );

  it("finds DNS on the parent zone", () => {
    expect(r.domain).toBe("www.maidmath.online");
    expect(r.dependencies.find((d) => d.layer === "dns")?.vendorName).toBe("Namecheap");
  });

  it("attributes AWS IPs to Netlify instead of a separate backend", () => {
    expect(r.dependencies.some((d) => d.vendorId === "aws")).toBe(false);
    const netlify = r.dependencies.find((d) => d.vendorId === "netlify" && d.layer === "cdn")!;
    expect(netlify.runsOn).toEqual([
      { company: "aws", name: "Amazon Web Services", region: "eu-central-1", evidence: "www.maidmath.online 35.157.26.135 (EC2, eu-central-1)" },
    ]);
    expect(r.findings.map((f) => f.title)).toContain("Netlify runs on Amazon Web Services (eu-central-1)");
  });

  it("does not double count Netlify CDN + hosting as correlated", () => {
    expect(r.findings.some((f) => f.title.includes("holds"))).toBe(false);
    expect(r.findings.some((f) => f.title.includes("each provider is required"))).toBe(false);
  });

  it("explains the indirect AWS scenario", () => {
    const aws = r.scenarios.find((s) => s.company === "aws")!;
    expect(aws).toMatchObject({ layers: ["cdn", "hosting"], outcome: "the site goes offline", via: ["Netlify"] });
    expect(stripVTControlCharacters(renderText(r))).toContain("Amazon Web Services goes down → the site goes offline via Netlify");
  });

  it("scores it", () => {
    // 100 - 10 dns - 10 cdn - 9 hosting - 4 hidden upstream
    expect(r.score).toBe(67);
    expect(r.grade).toBe("B");
  });
});
