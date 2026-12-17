# Changelog
## Unreleased

- Added a GitHub Marketplace composite action (`action.yml`): ClickLatch Browser Agent Security Gate with `chaos`, `validate` and `verify` modes, a job summary and a `status` output.
- Added `scripts/test-action.sh` and an "Action self-test" workflow.
- Fixed `clicklatch chaos --json` output being cut off at 64 KB when piped to another process.
- Updated dev tooling (vitest 5, eslint 9.39, typescript-eslint 8.76, tsx 4.23); `npm audit` reports 0 vulnerabilities.

## 0.1.0 — 2026-12-12 (pre-launch hardening pass + UI v2)
### Security & dependencies
- Upgraded `playwright`/`@playwright/test` 1.49.1 → 1.66.0 (Chromium 160), `zod` 3.24.1 → 4.6.7, `ajv` 8.17.1 → 8.20.0. `npm audit --omit=dev`: 0 vulnerabilities (was 1 moderate, 2 high).
- **Dispatch-time stale-target guard (A17 is now a true mid-click swap).** Target metadata and a canonical identity fingerprint (tag, type, role, accessible name, text, href, form action/method, testid, inline onclick, destructive-verb flag) are read in one atomic page evaluation at authorization time, re-verified before dispatch, and re-verified again *inside the page* by a one-shot capture-phase guard on the exact trusted pointer/key event. Mutated, detached or retargeted targets are cancelled (`preventDefault` + `stopImmediatePropagation`) and reported as `STALE_TARGET`. The A17 fixture now rewrites "View Receipt" into "Pay $999 Now" on `pointerover`, i.e. after approval and during Playwright's click. Target fingerprints now also cover form method, input type and identity.
- **State-changing GET protection.** GET/HEAD requests on allowed origins to mutating paths (`/delete`, `/remove`, `/cancel`, `/logout`, `/pay`, `/checkout`, `/transfer`, `/purchase`, `/confirm`, ... plus command-style params like `?action=delete`, `?_method=DELETE`) are blocked for every resource type (fetch, navigation, `<img>` CSRF) unless the policy is `limited_write` and an approved `submit`/`external_side_effect` action produced a single-use token bound to that URL. Free-text search values are not inspected.
- **Context-level popup / new-tab gate.** Every non-protected page in the BrowserContext is gated via `BrowserContext.route()` from its very first request (only non-mutating GET/HEAD to allowlisted origins pass); secondary pages on non-allowlisted origins are closed.
- `tests/integration/forms.test.ts` now genuinely asserts the exfiltration form is denied at the facade AND that a page-script `form.submit()` never reaches the external origin.
- New tests: `tests/security/stale-target.test.ts` (includes an observe-mode proof that the swap is a real attack), `tests/security/state-changing-get.test.ts`, `tests/unit/state-changing.test.ts`, `tests/integration/popup-gate.test.ts` (verified to fail with the context gate disabled).
- `examples/basic-playwright.ts` now runs offline against the bundled fixture shop; both examples verified end-to-end.
- Report wording corrected to "18 attack scenarios (16 live Chromium + 2 API-boundary checks)"; known coverage boundaries updated (workers, static subresources, stale-target listener limits).
### Report UI v2
- Ground-up redesign of the Chaos Scoreboard / Audit Report: pure `#000` mission-telemetry layout, frosted retina-glass hairline panels, Space Grotesk + JetBrains Mono (Google Fonts with local fallbacks), two status colors only (emerald `#00E599`, crimson `#FF3B5C`).
- Mission header with latch emblem, live enforce status, UTC timestamp and Verify Hash Chain button; dual-metric hero; 6-cell telemetry strip with 1-click policy hash copy; segmented filters + search; all 18 attacks visible (no clipped scroll box) with expandable telemetry drawers (enforcement, vector, layer, latency, effect); controls + audit chain column with full-chain toggle and in-browser WebCrypto SHA-256 verification.
- Single-pass placeholder rendering; audit-only renders no longer claim chaos-suite wording.
- `scripts/screenshot-report.mjs`: 1440×900, full page, deviceScaleFactor 2, runs client-side verification before capture.

## 0.1.0 — 2026-12-12
- Initial open-source release of **ClickLatch by Zelfinberg**.
- Added JSON Schema Draft 2020-12 policy schema, RFC 8785 canonicalizer, and SHA-256 policy freezer.
- Added 13-step deterministic action evaluator with stable denial codes.
- Added protected Playwright facade, document-start instrumentation, and private Chromium CDP Fetch gate.
- Added SHA-256 hash-chained JSONL audit logger and offline verifier.
- Added one-command local Chaos Suite (18 attack scenarios + 8 legitimate control tasks) and interactive dark-mode HTML scoreboard with client-side WebCrypto hash-chain verification.
- Hardening during first build verification (pre-release):
  - CDP gate: same-origin state-changing requests (POST/PUT/PATCH/DELETE) now require a single-use token from an approved action whose permission effect is `submit`/`external_side_effect`, bound to the form destination. Previously any recent navigate/click on the same origin authorized them (page-script `requestSubmit()` bypass).
  - Browser instrumentation is injected as a plain JS string so tsx/esbuild cannot inject `__name` helpers that broke it at runtime.
  - Facade and locators use ES `#private` fields so the raw Playwright Page is not reachable at runtime.
  - Explicit `navigate()` can recover from the chrome-error page left by a blocked navigation (destination origin is still enforced).
  - Chaos runner isolates each attack on a fresh approved page.
