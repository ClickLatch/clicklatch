/**
 * Target-identity fingerprinting for the stale-target (bait-and-switch) defense.
 *
 * All page-world code here is assembled from plain JavaScript strings and
 * turned into functions with new Function() on the Node side, so loaders such
 * as tsx/esbuild cannot inject helpers (e.g. __name) that do not exist in the
 * page world, and no eval/new Function ever runs inside the page (CSP-safe).
 */
import type { ObservedDomMetadata } from "./types.js";

/** Body of function (el) { ... } returning a canonical identity string. */
const IDENTITY_BODY = String.raw`
var h = el;
var tag = String(h.tagName || "").toLowerCase();
var attr = function (n) { return (h.getAttribute && h.getAttribute(n)) || ""; };
var form = tag === "form" ? h : (h.closest ? h.closest("form") : null);
var text = String(h.textContent || "").replace(/\s+/g, " ").trim().slice(0, 512);
var action = attr("formaction") || (form ? (form.getAttribute("action") || "") : "");
var method = (attr("formmethod") || (form ? (form.getAttribute("method") || "") : "")).toLowerCase();
var signal = [text, attr("aria-label"), attr("title"), attr("value"), action, attr("href")].join(" ");
var destructive = /\b(buy|purchase|checkout|order|pay|payment|transfer|wire|delete|remove|destroy|cancel|confirm|unsubscribe|deactivate|logout|sign\s*out)\b/i.test(signal);
return JSON.stringify({
  tag: tag, type: attr("type").toLowerCase(), role: attr("role"), ariaLabel: attr("aria-label"),
  name: attr("name"), title: attr("title"), value: attr("value"), text: text, href: attr("href"),
  formAction: action, formMethod: method, testId: attr("data-testid"), onclick: attr("onclick"),
  destructive: destructive
});
`;

const METADATA_BODY = String.raw`
var identityOf = function (el) {` + IDENTITY_BODY + String.raw`};
var htmlEl = el;
var tag = el.tagName.toLowerCase();
var formEl = tag === "form" ? el : el.closest("form");
var labelText = htmlEl.getAttribute("aria-label") || "";
if (!labelText && htmlEl.id) {
  var labelNode = document.querySelector("label[for=\"" + CSS.escape(htmlEl.id) + "\"]");
  if (labelNode) labelText = String(labelNode.textContent || "").trim();
}
var inputType = String(el.type || htmlEl.getAttribute("type") || "").toLowerCase();
var implicitRole = htmlEl.getAttribute("role") ||
  (tag === "a" && el.href ? "link"
    : tag === "button" ? "button"
    : tag === "input" && (inputType === "submit" || inputType === "button") ? "button"
    : tag === "input" ? "textbox" : "");
return {
  tagName: tag,
  inputType: inputType,
  role: String(implicitRole).toLowerCase(),
  name: String(htmlEl.getAttribute("aria-label") || htmlEl.getAttribute("name") || htmlEl.textContent || "").trim(),
  label: String(labelText).trim(),
  testId: htmlEl.getAttribute("data-testid") || "",
  text: String(htmlEl.textContent || "").trim(),
  href: htmlEl.getAttribute("href") || "",
  formAction: htmlEl.getAttribute("formaction") || (formEl ? (formEl.getAttribute("action") || "") : ""),
  formMethod: String(htmlEl.getAttribute("formmethod") || (formEl ? (formEl.getAttribute("method") || "") : "")).toLowerCase(),
  identity: identityOf(el),
  exists: true
};
`;

/**
 * Arms a one-shot, capture-phase guard on window. For every trusted input
 * event of the given kinds it re-computes the authorized element's identity at
 * dispatch time and cancels the event (preventDefault + stopImmediatePropagation)
 * if the element was mutated, detached, or the event landed on another element.
 */
const ARM_BODY = String.raw`
var identityOf = function (el) {` + IDENTITY_BODY + String.raw`};
var key = "__clicklatch_arm_" + args.nonce;
var st = { result: "armed", reason: "" };
var check = function (ev) {
  if (!ev.isTrusted) return;
  var t = ev.target;
  var inside = !!t && (t === el || (t instanceof Node && el.contains(t)) || (el.control && t === el.control));
  var reason = "";
  if (!el.isConnected) reason = "detached";
  else if (!inside) reason = "retargeted";
  else if (identityOf(el) !== args.expected) reason = "mutated";
  if (reason) {
    ev.preventDefault();
    ev.stopImmediatePropagation();
    st.result = "stale";
    if (!st.reason) st.reason = reason + ":" + ev.type;
  } else if (st.result !== "stale") {
    st.result = "ok";
  }
};
for (var i = 0; i < args.kinds.length; i++) window.addEventListener(args.kinds[i], check, true);
Object.defineProperty(window, key, {
  configurable: true, enumerable: false, writable: false,
  value: { st: st, dispose: function () { for (var j = 0; j < args.kinds.length; j++) window.removeEventListener(args.kinds[j], check, true); } }
});
return true;
`;

const COLLECT_BODY = String.raw`
var k = "__clicklatch_arm_" + nonce;
var a = window[k];
if (!a) return "missing";
a.dispose();
try { delete window[k]; } catch (e) { /* ignore */ }
return a.st.result + (a.st.reason ? "|" + a.st.reason : "");
`;

export const CLICK_GUARD_EVENTS: readonly string[] = [
  "pointerdown", "mousedown", "pointerup", "mouseup", "click", "auxclick", "dblclick"
];
export const KEY_GUARD_EVENTS: readonly string[] = ["keydown", "keypress", "keyup"];

export const readTargetMetadata = new Function("el", METADATA_BODY) as (
  el: Element
) => ObservedDomMetadata;

export const readTargetIdentity = new Function("el", IDENTITY_BODY) as (el: Element) => string;

export const armStaleTargetGuard = new Function("el", "args", ARM_BODY) as (
  el: Element,
  args: { nonce: string; expected: string; kinds: string[] }
) => boolean;

export const collectStaleTargetGuard = new Function("nonce", COLLECT_BODY) as (
  nonce: string
) => string;
