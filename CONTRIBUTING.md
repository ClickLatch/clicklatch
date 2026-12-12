# Contributing to ClickLatch by Zelfinberg
1. Ensure Node.js 22 LTS or newer is installed.
2. Run `npm install` and `npx playwright install chromium`.
3. Build and test:
```bash
npm run build
npm run typecheck
npm test
npm run smoke
```
4. Every security fix must include a regression test under `tests/security/` or `tests/chaos/`.
5. Never weaken fail-closed defaults or mock real browser execution in Chaos fixtures.
