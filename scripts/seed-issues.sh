#!/usr/bin/env bash
# Creates the labels and the starter issues on GitHub. Run once, after the first push:
#   gh auth login && ./scripts/seed-issues.sh
set -euo pipefail
REPO="${REPO:-testamx/whatbreaks}"

label() { gh label create "$1" --repo "$REPO" --color "$2" --description "$3" --force >/dev/null; }
label "fingerprint" "0e8a16" "Teach whatbreaks a new provider"
label "detection" "d93f0b" "Wrong or missing detection"
label "good first issue" "7057ff" "Small and self-contained"
label "help wanted" "008672" "Extra attention is needed"
label "web" "1d76db" "Web version"

issue() { # title, labels, body
  gh issue create --repo "$REPO" --title "$1" --label "$2" --body "$3" >/dev/null
  echo "created: $1"
}

issue "Fingerprints: Italian hosting providers" "fingerprint,good first issue" \
"Add YAML files in \`fingerprints/vendors/\` for Italian providers that host a large share of .it sites: **SiteGround, Serverplan, Seeweb, Netsons, Keliweb**.

Useful signals: nameservers, ASN, \`server\` header. Aruba and Register.it are already there (\`aruba.yaml\`, \`register-it.yaml\`) and can be used as templates. One PR per provider is perfect."

issue "Fingerprints: more CDNs (Gcore, CDN77, KeyCDN, Imperva, Edgio)" "fingerprint,good first issue" \
"Each CDN needs a CNAME suffix and ideally a header and an ASN. See \`fastly.yaml\` as a template."

issue "Fingerprints: more payment providers (Mollie, Checkout.com, Square, Worldline)" "fingerprint,good first issue" \
"Add \`scriptHosts\` for the JS each provider loads at checkout. See \`stripe.yaml\`."

issue "Fingerprints: more login providers (WorkOS, Stytch, Firebase Auth, Keycloak SaaS)" "fingerprint,good first issue" \
"Layer \`auth\`. Mind the \`company\` field: Firebase Auth is \`google\`."

issue "IPv6 support for ASN lookup" "help wanted,good first issue" \
"\`src/probes/asn.ts\` only handles IPv4. Team Cymru supports IPv6 through \`origin6.asn.cymru.com\` with reversed nibbles. Add AAAA resolution in \`src/scan.ts\` too, plus tests in \`test/units.test.ts\`."

issue "Azure IP ranges with regions" "help wanted" \
"AWS and GCP ranges are matched today (\`src/probes/cloudRanges.ts\`). Microsoft publishes Azure ranges as the weekly *Service Tags* JSON, with regions. The download URL changes weekly, so this needs a small discovery step and caching."

issue "Oracle Cloud IP ranges" "help wanted,good first issue" \
"Oracle publishes ranges with regions at a stable URL. Add a parser next to \`parseGcpRanges\` with a test."

issue "Find more origins through certificate transparency logs" "help wanted" \
"Today we only probe a fixed list of subdomains (\`api.\`, \`app.\`, \`auth.\`…). CT logs list the real ones, and some of them bypass the CDN and reveal the hosting region. Keep it polite: cap the number of names resolved."

issue "Headless-browser mode (--browser) for scripts loaded at runtime" "help wanted" \
"Single-page apps load login and payment scripts after JavaScript runs, so the static HTML misses them. Add an optional mode using Playwright that records network requests. It must stay optional so \`npx whatbreaks\` stays fast and light."

issue "Detect reCAPTCHA loaded from www.google.com/recaptcha" "good first issue" \
"Host-only matching can't tell \`www.google.com/recaptcha/api.js\` from any other Google URL. Add optional path matching to \`scriptHosts\` rules (e.g. \`www.google.com/recaptcha\`)."

issue "Public-suffix-aware domain handling" "good first issue" \
"\`baseDomain()\` keeps the last two labels, so \`ns1.host.co.uk\` becomes \`co.uk\`. Use the Public Suffix List (e.g. the \`tldts\` package)."

issue "--markdown output" "good first issue" \
"A Markdown report to paste into issues, PRs and postmortems. Reuse the data from \`renderText\`."

issue "README badge: fragility grade" "help wanted,web" \
"A shields.io endpoint returning \`{schemaVersion: 1, label: 'fragility', message: 'B', color: ...}\` so projects can show their grade."

issue "GitHub Action" "help wanted" \
"\`uses: testamx/whatbreaks@v1\` with \`domain:\` and \`fail-under:\` inputs, failing the build when a change makes the site more fragile."

issue "Web version with shareable report card" "help wanted,web" \
"Paste a domain, get the report and a PNG card to share (OpenGraph image). The scanner already runs behind the \`Probes\` interface, so it can run in a small server function."

echo "done"
