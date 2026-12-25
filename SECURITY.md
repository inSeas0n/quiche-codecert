# Security & Defensive Disclosure Policy (`quiche-codecert`)

This repository (`quiche-codecert`) is an independent personal formal verification and defensive regression-testing artifact targeting the already-patched release **`cloudflare/quiche` `0.30.2`** (commit `39247d722b59b470723cc4dad51ed2bad9f63d46`, released `2026-12-18`).

## Scope & Status

- **Upstream Security Advisories Formalized (`H1`–`H6`):** All six historical vulnerabilities modeled in `lean/QuicheCodeCert/BugInjection/Historical/` (`CVE-2025-7054`, `CVE-2026-12707`, `CVE-2026-12708`, `CVE-2026-12523`, `CVE-2025-4820`, `CVE-2026-11941`) were **already disclosed and patched upstream** prior to `0.30.2`.
- **Live Upstream Audit Status:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched live defects, `auto_embargo_latched = false`, `zero_day_embargo_triggered = false`).
- **Zero Exploit Payloads:** `BugInjection/` witnesses and `rust/tests/` tests execute strictly in-memory loopback unit verification and static verifier checks; no weaponized network exploit or remote DoS tooling is authored or distributed.

## Coordinated Disclosure Latch for Any Newly Discovered Defect

If running this verification suite against any pinned or newer `cloudflare/quiche` revision uncovers an unpatched vulnerability or parity mismatch (`auto_embargo_latched == true` or `zero_day_embargo_triggered == true`):

1. **Do NOT publish** exploit payloads, public GitHub issues, or uncoordinated disclosures.
2. **Report privately to upstream Cloudflare `quiche` maintainers** via GitHub Security Advisories:
   - Official advisory portal: `https://github.com/cloudflare/quiche/security/advisories/new`
   - Upstream repository: `https://github.com/cloudflare/quiche`
   - Cloudflare vulnerability disclosure program: `https://www.cloudflare.com/disclosure/`
3. **Hold all local artifacts under strict local embargo** (`0` remotes, `0` `git push`) until coordinated upstream remediation concludes.

## Independence Statement

Authored by **Jordan D. Endres** (`jdendres93@gmail.com`, ORCID `https://orcid.org/0009-0007-1081-324X`, `https://jordanendres.com`) with AI assistance from Antigravity (`Gemini 4 Neon (XHigh)`). Independent personal research; not affiliated with, endorsed by, or sponsored by Cloudflare, Inc., the IETF, Google LLC, or Alphabet Inc.
