# Crypto.com Overnight Bug Bounty — Mission Progress Log

**Programme:** Crypto.com on HackerOne (https://hackerone.com/crypto) — Open Scope, Gold Standard Safe Harbor.
**Date started:** 2026-12-19 · **Status:** ACTIVE · **Operator:** Bruce (all submissions require operator approval)

## 1. Policy compliance (completed before any research)

Read in full before testing began:

- HackerOne programme page policy (captured from hackerone.com/crypto?type=team, 2026-12-19)
- Extended policy: https://github.com/crypto-com/h1-policy-guidelines (README, out-of-scope-vulnerabilities.md, vulnerability-severity-definitions.md)

Key rules enforced throughout:

| Rule | Enforcement in this mission |
|---|---|
| Open Scope: assets within Crypto.com's control only | Vendor-controlled hosts (help.crypto.com, slapi.travel.crypto.com → Superlogic, r.mail.travel.crypto.com → Mailin/Brevo, black-cat.crypto.com → LexisNexis ThreatMetrix) classified **out of scope** and excluded from testing |
| Test/staging assets excluded ("Mock"/"Test" not in scope) | `*.dev.experiences.crypto.com`, `*.stg.experiences.crypto.com` denylisted in ZEUS; classifier blocked 4 assets automatically |
| No user/personnel targeting, no social engineering, no malware, no destructive payloads | Not attempted; mission scope guard (T1 TCP scan gate, approvals) active |
| Manual verification required, scanner output = spam | Every candidate finding manually verified with reproducible requests |
| DoS / rate-limit abuse excluded | No flooding, no brute force, ≤8 concurrent benign requests during recon |
| No auto-submission | Reports prepared in this directory only, awaiting operator review |

## 2. Asset discovery & classification (automatic, no manual naming)

- **Source:** Certificate Transparency (crt.sh, `%.crypto.com`) → 199 unique names → 177 concrete hosts registered as ZEUS assets.
- **ZEUS self-arrangement:** mission auto-classified 124 hosts: **120 in_scope** (ALLOWLISTED), **4 blocked** (DENYLISTED: dev/staging experiences).
- **Live probe (passive TLS):** 85 hosts completed a TLS handshake (32 NXDOMAIN, 3 timeouts).
- **HTTP fingerprint:** see `crypto_recon_http_pass1.json` (85 records: status, server, CDN, title).

### Notable surface map

- Cloudflare-fronted app hosts: crypto.com, accounts, pay*, merchant, custody*, tax, nft, shop, blog, document-hub, aurora-*/preview-* (CMS), titan* (mobile dashboard cluster)
- Non-Cloudflare (verified Crypto.com-controlled): **travel.crypto.com** / www → Azure Front Door (`sales-prod-cvhkazcpfthkhvbq.z03.azurefd.net`), DigiCert certs, React SPA
- Vendor-controlled, OUT of scope: slapi.travel (Superlogic), r.mail.travel (Mailin/Brevo), black-cat (ThreatMetrix), help.crypto.com (excluded by policy)
- 502s (privacy., serviceinfo.): transient Cloudflare origin failures, **not** dangling CNAMEs (no takeover path — certs served by Cloudflare, no third-party CNAME)
- JS bundle review (travel.crypto.com main/config): no leaked keys, no internal endpoints beyond public api.onecompany.com (vendor, out of scope)

## 3. Findings so far

**One MEDIUM candidate recorded (pending operator review); no CRITICAL/HIGH yet.** Nothing submitted (per rule 11).

### CANDIDATE: find-jwt-travel-001 — 62 partner JWTs in travel.crypto.com SPA (MEDIUM, unverified)

- `travel.crypto.com/static/js/config.yNJI9V7q.js` ships `applicationContextToken` with **62 HS256 JWTs**, issuer "Open Network Exchange Inc", `typ=3`, one per partner brand (incl. `CCOM` = Crypto.com Travel), **expiries 2027–2032**.
- Exposure is on a Crypto.com-controlled asset (their Azure Front Door, DigiCert cert) → in scope for disclosure.
- **Impact UNVERIFIED:** the tokens are consumed by `api.onecompany.com` (vendor-controlled → out of scope unless Crypto.com misconfigured). Using them against the vendor API is an operator decision under the program's vendor-asset policy; not attempted.
- Evidence: `reports/evidence_travel_config_js.txt`. CVSS estimate (if honoured): 5.3 Medium — limited-capability credential exposure per program severity definitions.
- **Action needed from operator:** authorise a single-token validation probe against the vendor API, or accept the disclosure as-is.

### Specialized-agent utilisation (all routed through the ZEUS agent bus, history recorded)

| Agent | Runs | Result |
|---|---|---|
| reconnaissance | 7 | scope+DNS on mission targets — all allowlisted, resolved |
| web_security | 12 | GraphQL probe (introspection off confirmed), **secrets scan → JWT candidate above**, live probe gated (needs operator approval — correct behaviour) |
| vulnerability_assessment | 2 | CVSS scoring of candidate (5.3 Medium), CVE correlation (no components matched) |
| cryptography | 3 | analysis + post-quantum self-test (ML-KEM-768 round-trip PASS) |
| code_intelligence | 1 | static analysis of mission engine |
| network_intelligence | 1 | local listening-port inventory (37 sockets, loopback-only exposure) |
| research / reporting / intelligence_coordinator / opsec / qa / infrastructure | 1 each | vault status, engagement collect, project brief, opsec posture (direct mode, gated actions listed), QA env check |

`web_security.live` correctly demanded an operator approval before any live probing — left pending in APPROVALS as designed.

### Pass 2 (post-recon deep dive)

- **JS bundle analysis** (titan webview 2.1 MB, merchant dashboard, travel SPA, exchange docs 757 KB):
  - `AIzaSy…` key in titan bundle → **Google/Firebase public web key by design**; permission probes denied; referrer/key restriction is a best-practice item the program explicitly excludes → not reportable.
  - Segment write key in merchant bundle → public-by-design analytics key → not reportable.
  - No private keys, no internal tokens, no admin endpoints leaked.
- **New in-scope assets discovered from bundles and auto-arranged into the mission:** `deriv-web-api`, `exchange-be`, `exchange-fe`, `exchange-fe-us`, `exchange-nts`, `gbsdk`, `static2`, `web-api`, `exchange-developer` — all classified in_scope (now 129 in scope).
- **CORS posture:** `deriv-web-api.crypto.com` reflects a static allowlist value (`https://crypto.com`) regardless of Origin — correct, no reflection of attacker origin. `api.experiences` / `pay-api` / `webview.titan` send literal `ACAO: *`; browsers refuse credentialed reads on `*` → no exploit, excluded by program policy (missing-header best practices).
- **pay.crypto.com/graphql:** introspection disabled (`__schema`/`__type` rejected) — correct hardening, not reportable.
- **exchange-developer.crypto.com/mcp:** Docusaurus MCP docs plugin; CloudFront GET-only distribution, no attack surface.
- **accounts.crypto.com:** locale-redirect only; no open redirect via `redirect_uri`/`next`/`returnUrl` (200s, no Location reflection).
- **Common-path sweep** (`.git`, backup files) on top 200 hosts: nothing exposed.
- **Travel platform** (travel.crypto.com on Crypto.com's Azure Front Door): clean static SPA; runtime APIs live on `api.onecompany.com` (vendor-controlled → out of scope per policy unless Crypto.com misconfigures).

Candidates examined and dispositioned (all fail Crypto.com's own severity policy):

| Candidate | Result | Why not reportable |
|---|---|---|
| `api.experiences.crypto.com` returns `ACAO: *` + `Allow-Credentials: true` | Rejected | Origin is literal `*`, never reflected → browsers refuse credentialed reads with `*`; no exploitability; missing-header best practice is explicitly out of scope |
| `pay-api.crypto.com` `ACAO: *` | Rejected | Same — wildcard, no credentials header, no sensitive data on the response |
| `webview.titan.crypto.com` `ACAO: *` | Rejected | Wildcard only, no credentials |
| travel.crypto.com SPA (Azure FD) | Clean | No secrets, no internal API exposure in bundles |
| 502 on privacy/serviceinfo | Rejected | Transient origin error; DoS/availability noise is out of scope; no dangling record |

## 4. Next research steps

1. Authenticated-surface research needs an operator-provided test account (KYC-gated product) — flagged for the operator; nothing user-targeting will be attempted without one.
2. Continue CT monitoring for new crypto.com certificates; the mission auto-arranges new assets on resume.
3. Deeper single-request checks on exchange-be / web-api / gbsdk documented endpoints (public market data classes only).
4. Mission state is durable in ZEUS: `continue` resumes exactly here after any interruption.

## Evidence files

- `crypto_ct_discovery.txt` — raw CT name list (199)
- `crypto_recon_live_hosts.json` — 85 TLS-live hosts
- `crypto_recon_http_pass1.json` — full HTTP fingerprints