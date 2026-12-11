# Contributing

Thanks for helping! The most valuable contributions are **fingerprints** (teaching whatbreaks a new provider) and **reports of wrong detections**.

## Add or fix a provider (5 minutes)

1. Create `fingerprints/vendors/<id>.yaml`:

```yaml
id: examplecdn            # lowercase, digits, dashes; must be unique
name: Example CDN         # shown in reports
company: examplecdn       # same value for every product of one company (aws, google, microsoft…)
website: https://examplecdn.com
detect:
  - layer: cdn            # dns | cdn | hosting | auth | payments | email | tls | support | analytics | monitoring | other
    cname: [examplecdn.net]           # CNAME targets (suffix match)
    headers:
      - name: x-examplecdn-id         # header present…
      - name: server
        value: "^ExampleCDN"          # …optionally matching a regex
    asn: [64500]                      # networks the provider owns
  - layer: dns
    ns: [ns.examplecdn.net]           # nameservers
```

Other keys: `mx` and `spf` (email), `scriptHosts` (hosts or host/path prefixes loaded by the page), `tlsIssuer` (substring of the certificate issuer). Any host pattern written as `/regex/` is matched as a regular expression.

2. Run `npm test`: it validates every YAML file.
3. Open a pull request and mention a public site where the provider shows up.

### Rules of thumb

- **`company` drives the "correlated failure" finding.** CloudFront and Route 53 are both `aws`, so a site using both is flagged. Get this right.
- Prefer signals the provider controls (CNAME targets, nameservers, its own headers) over generic ones (`server: nginx`).
- Pick the layer by what breaks for users: a CAPTCHA is `auth` because login stops working without it.

## Development

```bash
npm install
npm test          # unit tests, no network
npm run build
node dist/cli.js example.com
```

Scanning logic lives in `src/scan.ts`, scoring in `src/score.ts`. Network access is behind the `Probes` interface (`src/probes/index.ts`), so tests run on recorded data.

## Be nice to the sites you scan

whatbreaks only reads public DNS records, one homepage and one TLS certificate per scan. Keep it that way: no crawling, no load, no probing of non-public paths.
