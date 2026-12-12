/* global process, document, console, getComputedStyle */
// Renders a ClickLatch HTML report in headless Chromium and saves a retina PNG.
// 1440x900 viewport, full page, deviceScaleFactor 2. Runs the in-browser
// WebCrypto hash-chain verification first so the banner shows the live result.
// Usage: node scripts/screenshot-report.mjs [report.html] [out.png] [--expand A17]
import { chromium } from "playwright";
import path from "node:path";
const args = process.argv.slice(2);
const expandIdx = args.indexOf("--expand");
const expandId = expandIdx >= 0 ? args[expandIdx + 1] : null;
const positional = args.filter((a, i) => !(expandIdx >= 0 && (i === expandIdx || i === expandIdx + 1)));
const report = path.resolve(positional[0] ?? "clicklatch-report.html");
const out = path.resolve(positional[1] ?? "chaos-report-preview-v2.png");
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
await page.goto("file://" + report, { waitUntil: "networkidle" }).catch(() => page.waitForLoadState("load"));
await page.evaluate(() => document.fonts.ready);
let clientVerify = "no verify button";
const btn = page.locator("#verify-chain-btn");
if (await btn.count()) {
await btn.click();
await page.waitForFunction(() => /CLIENT/.test(document.getElementById("verify-title").textContent), null, { timeout: 10000 });
clientVerify = await page.evaluate(() => document.getElementById("verify-title").textContent + " | " + document.getElementById("verify-detail").textContent);
}
if (expandId) {
await page.locator(".row", { hasText: expandId }).first().click();
await page.waitForTimeout(400);
}
await page.mouse.move(0, 0);
await page.waitForTimeout(300);
await page.screenshot({ path: out, fullPage: true });
const info = await page.evaluate(() => {
const rows = [...document.querySelectorAll(".attacks .row")];
const clipped = rows.filter((r) => { const b = r.getBoundingClientRect(); return b.height === 0 || getComputedStyle(r).display === "none"; }).length;
const fonts = [...document.fonts].filter((f) => f.status === "loaded").map((f) => f.family);
return {
title: document.title,
height: document.documentElement.scrollHeight,
attackRows: rows.length,
attackIds: rows.map((r) => r.querySelector(".row-id")?.textContent).join(","),
hiddenAttackRows: clipped,
controlRows: document.querySelectorAll(".controls .row").length,
unfilled: document.documentElement.outerHTML.match(/{{[A-Z_]+}}/g) || [],
fontsLoaded: [...new Set(fonts)]
};
});
console.log(JSON.stringify({ ...info, errors, clientVerify, out }, null, 1));
await browser.close();
