# whatbreaks

**What breaks if Cloudflare dies? Or AWS us-east-1? Or Stripe?**

`whatbreaks` X-rays any website from the outside and shows the providers it silently depends on (DNS, CDN, cloud and region, login, payments, email) and what happens to the site when each one goes down.

```bash
npx whatbreaks example.com
```

```
whatbreaks · shop-example.it
Fragility grade:  D   (44/100, higher is sturdier)

Depends on
  DNS              Cloudflare
  CDN / edge       Cloudflare
  Hosting / cloud  Amazon Web Services us-east-1
  Login            Auth0 (Okta)
  Payments         Stripe
  Email            Google Workspace

What breaks if…
  ✖ Cloudflare goes down → the site goes offline (DNS + CDN / edge)
  ✖ Amazon Web Services goes down → the site loads partly, backend calls fail
  ✖ Auth0 (Okta) goes down → nobody can sign in
  ✖ Stripe goes down → checkout stops working

Findings
  ● Cloudflare holds 2 critical layers
    DNS + CDN / edge fail together: one outage hits all of them at once.
  ● Backend seen in one region only: us-east-1
```

*(Example from recorded test data, not a real site.)*

## Why

When one AWS region or one Cloudflare config file breaks, a third of the internet goes down with it, and most teams only find out which of their providers mattered during the outage. `whatbreaks` tells you before.

## How it works

Everything is read from public information, the same things your browser sees. Nothing is attacked, load-tested or brute-forced.

| Layer | Signals |
|---|---|
| DNS | NS records |
| CDN / edge | CNAME chains, response headers (`cf-ray`, `x-amz-cf-pop`, `x-vercel-id`…), IP → ASN via [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) |
| Hosting + region | IPs of the site and of common subdomains (`api.`, `app.`, `auth.`…) matched against the published AWS and Google Cloud IP ranges |
| Login, payments, support, analytics | `<script>`, `<link>` and `<iframe>` hosts loaded by the homepage |
| Email | MX records and SPF includes |
| TLS | Certificate issuer |

Providers are described by small YAML files in [`fingerprints/vendors/`](fingerprints/vendors). There are 97 today, and adding one is a 5-line pull request.

### The score

Starts at 100 and loses points for:

- **single points of failure** on critical layers (DNS, CDN, hosting, login, payments), weighted by how badly the site breaks;
- **correlated failures**: one company holding several critical layers (e.g. Cloudflare for DNS *and* CDN), because one outage hits all of them;
- **one-region backends**, especially `us-east-1`.

A second DNS or CDN provider counts as redundancy. A second login provider does not: each one is needed for its part of the site.

Grades: **A** ≥ 80 · **B** ≥ 65 · **C** ≥ 50 · **D** ≥ 35 · **F** below.

### What it cannot see

From the outside you only see the edge. A backend hidden behind a CDN, internal databases and queues, or a failover region that is never exposed stay invisible, and the report says so instead of guessing. Every detection comes with its evidence and a confidence level.

## Options

```
npx whatbreaks <domain> [<domain>...]
  --json              machine-readable output
  --dns 1.1.1.1       use specific DNS servers
  --fail-under C      exit code 2 if the grade is worse than C (CI gate)
```

## Got a wrong result?

Every report ends with a link that opens a prefilled issue. Wrong detections are the most useful contribution: they are how the fingerprints get better.

## Contributing

The fastest way in is to add or fix a provider fingerprint, see [CONTRIBUTING.md](CONTRIBUTING.md). Issues labelled [`good first issue`](https://github.com/testamx/whatbreaks/labels/good%20first%20issue) are small and self-contained.

## Roadmap

- [ ] Web version with a shareable report card
- [ ] "What if X dies?": reverse view over the most popular sites
- [ ] README badge (`fragility: B`) and GitHub Action
- [ ] Headless-browser mode to catch scripts loaded at runtime
- [ ] IPv6, Azure and Oracle Cloud ranges, subdomains from certificate transparency logs

## License

MIT
