import fs from "node:fs";
import path from "node:path";
import { renderHtmlScoreboard } from "../reporting/html.js";
import type { ChaosRunReport } from "./runner.js";
export function writeChaosReports(
report: ChaosRunReport,
htmlPath = "./clicklatch-report.html"
): { htmlPath: string } {
const resolvedHtml = path.resolve(htmlPath);
const html = renderHtmlScoreboard(report);
fs.writeFileSync(resolvedHtml, html, "utf8");
return { htmlPath: resolvedHtml };
}
