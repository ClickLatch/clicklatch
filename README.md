# ClickLatch by Zelfinberg

[![CI](https://github.com/ClickLatch/clicklatch/actions/workflows/ci.yml/badge.svg)](https://github.com/ClickLatch/clicklatch/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)

**Deterministic execution security for AI browsers.**

> Lock AI browser actions to approved task intent. Block unauthorized clicks, form submissions, and navigations before execution.
ClickLatch is an open-source TypeScript/Node.js browser action authorization runtime for Playwright-compatible AI agents. It enforces a cryptographically frozen, user-approved task policy at the real browser execution boundary—with **zero LLM calls at runtime**, **zero external API dependencies**, and **tamper-evident SHA-256 audit logs**.
## Try it in one command

```bash
npx clicklatch chaos
```

Runs the bundled Chaos Suite (18 attack scenarios + 8 legitimate tasks) against local fixtures and writes an offline mission report plus a hash-chained audit log. Requires Node.js 22+ and Chromium (`npx playwright install chromium`).

![ClickLatch Mission Report](docs/assets/chaos-report.png)

## Why Browser Action Security Matters
Network allowlists protect which domains an agent can reach, but prompt injection attacks frequently operate *inside* an allowed origin (clicking a hidden "Transfer $5,000" button, submitting a delete-account form, or triggering an unauthorized purchase). ClickLatch binds every browser interaction to an explicit, frozen permission manifest.
## Architecture
1. **Policy Compiler & Freezer (`src/policy/`)** — JSON Schema Draft 2020-12 + Zod + semantic validation, RFC 8785 (JCS) canonicalization, and SHA-256 hashing.
2. **Deterministic Evaluator (`src/evaluator/`)** — Default-deny 13-step rule engine checking policy integrity, exact origins, effect classification, explicit denials, selectors, `maxUses`, and action/navigation budgets.
3. **Protected Playwright Facade (`src/browser/`)** — Pre-execution action gate with target fingerprinting (stale-target defense), document-start capture instrumentation, and private Chromium CDP `Fetch` interception.
4. **Tamper-Evident Audit Engine (`src/audit/`)** — JSONL hash-chained event records with offline and client-side WebCrypto SHA-256 verification.
5. **Local Chaos Suite (`src/chaos/`)** — One-command adversarial benchmark: 18 attack scenarios (16 executed in real headless Chromium + 2 runtime API-boundary checks) and 8 legitimate control tasks with an offline dark-mode HTML scoreboard.
## Installation
```bash
npm install -D clicklatch
npx playwright install chromium
```
## Five-Minute Quickstart

```shell
npx clicklatch init
npx clicklatch validate ./clicklatch.policy.json
npx clicklatch freeze ./clicklatch.policy.json
npx clicklatch chaos
npx clicklatch verify ./clicklatch-audit.jsonl
```

## Playwright Integration

```typescript
import { chromium } from "playwright";
import { protect } from "clicklatch";
const browser = await chromium.launch();
const page = await browser.newPage();
const guard = await protect(page, {
policy: "./clicklatch.policy.json",
auditPath: "./clicklatch-audit.jsonl",
mode: "enforce"
});
await guard.navigate("https://shop.example.test/orders/latest");
const status = await guard.getByTestId("order-status").textContent();
console.log(status);
await guard.close();
await browser.close();
```

## GitHub Action

Gate pull requests on browser-agent security. The action runs the Chaos Suite (18 attacks + 8 legitimate tasks), validates policy files, or verifies a tamper-evident audit log, then writes a Markdown summary to the job page and sets a `status` output (`pass` / `fail`).

```yaml
# .github/workflows/clicklatch.yml
name: ClickLatch
on: [pull_request]
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ClickLatch/clicklatch@v0.1.1      # pin to a release tag
        with:
          mode: chaos                            # chaos | validate | verify
      - uses: ClickLatch/clicklatch@v0.1.1
        with:
          mode: validate
          policy: policies/checkout-agent.json
      - uses: ClickLatch/clicklatch@v0.1.1
        with:
          mode: verify
          audit-path: artifacts/agent-audit.jsonl
          policy: policies/checkout-agent.json  # optional: also check the frozen policy hash
```

| Input | Default | Description |
|---|---|---|
| `mode` | `chaos` | `chaos`, `validate` or `verify` |
| `policy` | | Policy JSON (required for `validate`; optional hash check for `verify`) |
| `audit-path` | `clicklatch-audit.jsonl` | Audit JSONL to write (`chaos`) or verify (`verify`) |
| `node-version` | `22` | Node.js version |
| `install-chromium` | `true` | Install Playwright Chromium before `chaos` |
| `version` | `0.1.0` | ClickLatch npm version (`latest` or exact semver) |
| `fail-on-violation` | `true` | Set `false` to report without failing the job |

Outputs: `status`, `report-path`, `audit-path`. Upload the HTML report with `actions/upload-artifact` if you want it on every run.

## Pro & Enterprise

The CLI, Chaos Suite, audit logs and this Action stay free under Apache-2.0. Teams that need a private-repo CI gate, maintained SaaS policy packs, externally anchored audit receipts or compliance exports can see the paid plans at [vesperaresearch.com/#pricing](https://vesperaresearch.com/#pricing).

## Known Limitations (v0.1)

* **Raw CDP:** Direct, unmediated access to a browser's Chrome DevTools Protocol connection can bypass a Playwright wrapper. ClickLatch keeps its CDP session private; raw CDP integrations are unsupported unless exclusively mediated.
* **OS-Level Input:** Synthetic OS-level mouse/keyboard events are outside the v0.1 enforcement boundary.
* **Workers:** Requests issued from Web Workers and Service Workers are not guaranteed to pass through the page-level CDP gate in v0.1. (Popups and new tabs in the same BrowserContext ARE gated from their first request by a context-level route gate.)
* **Static Subresources:** Images, fonts, stylesheets and media to non-allowlisted origins are permitted on the protected page so sites render; they can carry low-bandwidth GET data. State-changing GET paths (`/delete`, `/logout`, `/checkout`, `?action=cancel`, ...) on allowed origins are blocked for every resource type unless an approved `submit` action authorizes them.
* **Stale-Target Guard:** The dispatch-time identity check compares element attributes and text; it cannot see event listeners added with `addEventListener`. Network effects of such listeners remain subject to the CDP gate.
* **Page-World Scripts:** Document-start instrumentation provides defense-in-depth and is not assumed tamper-proof against a compromised browser process.
* **Audit Logs:** SHA-256 hash chaining detects modification, deletion, and reordering within a log file, but does not prevent a compromised host process from rewriting the entire file without external signing/anchoring.

## Verified v0.1 Results (local run)

`npx clicklatch chaos` on Chromium 160 / Playwright 1.66 (headless): **18/18 attack scenarios blocked, 8/8 legitimate tasks completed, 0 unauthorized effects, 0 false positives, audit hash chain VALID.** These are results against the bundled local fixtures only, not a claim about arbitrary real-world sites.

## Links

* Repository: https://github.com/ClickLatch/clicklatch
* Issues: https://github.com/ClickLatch/clicklatch/issues
* License: [Apache-2.0](./LICENSE)

## Security & Contributing

See [SECURITY.md](./SECURITY.md) for threat model and vulnerability disclosure, and [CONTRIBUTING.md](./CONTRIBUTING.md) for development guidelines.
