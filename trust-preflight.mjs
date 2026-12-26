#!/usr/bin/env node
// Trust Preflight — one text request in, one measured verdict out.
//   <url>            unmask + grade a link before an agent clicks it
//   npm <package>    grade an npm package before an agent installs it
// Append " json" for machine-readable output. No keys, no state.
import dns from "node:dns/promises";
import tls from "node:tls";
import { domainToASCII } from "node:url";

const T0 = Date.now();
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
input = input.trim().slice(0, 2000);
const wantJson = /\bjson\s*$/i.test(input) && !/^https?:\/\/\S*json$/i.test(input);
const req = wantJson ? input.replace(/\bjson\s*$/i, "").trim() : input;

const flags = [];
const flag = (level, text) => flags.push({ level, text }); // level: bad|warn|ok
const days = (ms) => Math.floor(ms / 86400000);
const ago = (iso) => days(Date.now() - new Date(iso).getTime());

function verdict() {
  if (flags.some((f) => f.level === "bad")) return "DO NOT TRUST YET";
  if (flags.filter((f) => f.level === "warn").length >= 2) return "CAUTION";
  if (flags.some((f) => f.level === "warn")) return "PROBABLY FINE, ONE CAVEAT";
  return "LOOKS CLEAN";
}
function emit(title, lines, data) {
  const secs = ((Date.now() - T0) / 1000).toFixed(1);
  if (wantJson) {
    console.log(JSON.stringify({ verdict: verdict(), flags, seconds: +secs, ...data }, null, 1));
    return;
  }
  console.log(`${verdict()} — ${title}`);
  for (const l of lines) console.log(l);
  for (const f of flags) console.log(`${f.level === "bad" ? "✗" : f.level === "warn" ? "!" : "✓"} ${f.text}`);
  console.log(`checked live in ${secs}s · Trust Preflight`);
}

// ---------- shared guards ----------
const PRIVATE = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fe80:|fc|fd)/i;
async function publicHost(host) {
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return false;
  if (/^[\d.]+$/.test(host) || host.includes(":")) return !PRIVATE.test(host);
  try {
    const addrs = await dns.lookup(host, { all: true });
    return addrs.length > 0 && addrs.every((a) => !PRIVATE.test(a.address));
  } catch { return false; }
}
async function fetchT(url, opts = {}, ms = 6000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try { return await fetch(url, { ...opts, signal: ctl.signal, headers: { "user-agent": "trust-preflight/1.0 (agent shop)", ...(opts.headers || {}) } }); }
  finally { clearTimeout(t); }
}

// ---------- link check ----------
const SHORTENERS = new Set(["bit.ly","t.co","tinyurl.com","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","rb.gy","shorturl.at","tiny.cc","s.id","lnkd.in","x.co","qr.ae","v.gd","t.ly","bl.ink","short.io"]);
async function checkLink(raw) {
  let url = /^https?:\/\//i.test(raw) ? raw : "https://" + raw;
  let u;
  try { u = new URL(url); } catch { console.log("Send one public URL, or: npm <package>"); return; }
  const lines = [`asked: ${url}`];
  const hops = [];
  let downgrade = false;
  for (let i = 0; i < 8; i++) {
    if (!(await publicHost(u.hostname))) { flag("bad", `host ${u.hostname} does not resolve to a public address`); break; }
    let res;
    try { res = await fetchT(u.href, { method: "GET", redirect: "manual" }); }
    catch (e) { flag("bad", `no answer from ${u.hostname} (${e.name === "AbortError" ? "timeout" : e.message})`); break; }
    const loc = res.headers.get("location");
    hops.push(`${res.status} ${u.hostname}${u.pathname === "/" ? "" : u.pathname}`);
    try { await res.body?.cancel(); } catch {}
    if (res.status >= 300 && res.status < 400 && loc) {
      const next = new URL(loc, u.href);
      if (u.protocol === "https:" && next.protocol === "http:") downgrade = true;
      u = next;
      if (i === 7) flag("warn", "still redirecting after 8 hops");
      continue;
    }
    if (res.status >= 400) flag("warn", `final page answers HTTP ${res.status}`);
    else flag("ok", `final page answers HTTP ${res.status}`);
    break;
  }
  lines.push(`chain (${hops.length} hop${hops.length === 1 ? "" : "s"}): ${hops.join(" → ")}`);
  lines.push(`lands on: ${u.href}`);
  const firstHost = new URL(url).hostname;
  if (SHORTENERS.has(firstHost)) flag("warn", `${firstHost} is a shortener — the real destination was hidden until now`);
  if (firstHost !== u.hostname && !SHORTENERS.has(firstHost)) flag("warn", `host changes on the way: ${firstHost} → ${u.hostname}`);
  if (downgrade) flag("bad", "redirect drops https to plain http");
  if (u.protocol !== "https:") flag("warn", "final page is not https");
  const ascii = domainToASCII(u.hostname);
  if (ascii.startsWith("xn--") || ascii.includes(".xn--")) flag("warn", `punycode host ${ascii} — check it is not a look-alike of a known name`);
  if (/[^\x00-\x7F]/.test(u.hostname)) flag("warn", "host contains non-ASCII characters (possible homograph)");
  // domain age via RDAP
  const regDomain = ascii.split(".").slice(-2).join(".");
  try {
    const r = await fetchT(`https://rdap.org/domain/${regDomain}`, { headers: { accept: "application/rdap+json" } }, 5000);
    if (r.ok) {
      const j = await r.json();
      const reg = (j.events || []).find((e) => e.eventAction === "registration");
      const exp = (j.events || []).find((e) => e.eventAction === "expiration");
      if (reg) {
        const age = ago(reg.eventDate);
        lines.push(`domain ${regDomain}: registered ${reg.eventDate.slice(0, 10)} (${age} days ago)${exp ? `, expires ${exp.eventDate.slice(0, 10)}` : ""}`);
        if (age < 30) flag("bad", `domain is only ${age} days old — most phishing domains are`);
        else if (age < 180) flag("warn", `domain is young: ${age} days`);
        else flag("ok", `domain age ${age} days`);
      }
    } else lines.push(`domain ${regDomain}: no RDAP record found`);
  } catch { lines.push(`domain ${regDomain}: RDAP lookup failed`); }
  // TLS expiry
  if (u.protocol === "https:") {
    const cert = await new Promise((resolve) => {
      const s = tls.connect(443, u.hostname, { servername: u.hostname, timeout: 4000 }, () => {
        const c = s.getPeerCertificate(); s.end(); resolve(c);
      });
      s.on("error", () => resolve(null)); s.on("timeout", () => { s.destroy(); resolve(null); });
    });
    if (cert?.valid_to) {
      const left = days(new Date(cert.valid_to).getTime() - Date.now());
      lines.push(`TLS: issuer ${cert.issuer?.O || cert.issuer?.CN || "?"}, expires in ${left} days`);
      if (left < 0) flag("bad", "TLS certificate has expired");
      else if (left < 14) flag("warn", `TLS certificate expires in ${left} days`);
    }
  }
  emit(`link check`, lines, { asked: url, final: u.href, hops });
}

// ---------- npm check ----------
async function checkNpm(name) {
  if (!/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(name)) {
    console.log("Send: npm <package-name>"); return;
  }
  let meta;
  const dlP = fetchT(`https://api.npmjs.org/downloads/point/last-week/${name}`, {}, 5000).then(r=>r.json()).catch(()=>null);
  try {
    const r = await fetchT(`https://registry.npmjs.org/${encodeURIComponent(name).replace("%40", "@")}`);
    if (r.status === 404) { flag("bad", `no package named "${name}" on npm — a typo here is how typosquats get installed`); emit("npm check", [`asked: ${name}`], { package: name }); return; }
    meta = await r.json();
  } catch (e) { console.log(`npm registry did not answer (${e.message}). Try again.`); return; }
  const latest = meta["dist-tags"]?.latest;
  const v = meta.versions?.[latest] || {};
  const created = meta.time?.created, modified = meta.time?.[latest];
  const lines = [`asked: npm ${name}`];
  lines.push(`latest: ${latest}, published ${modified?.slice(0, 10)} (${ago(modified)} days ago); package created ${created?.slice(0, 10)} (${ago(created)} days ago)`);
  if (ago(created) < 30) flag("bad", `package itself is only ${ago(created)} days old`);
  if (ago(modified) < 2) flag("warn", `latest version is ${ago(modified)} day(s) old — fresh releases are when hijacks show`);
  else flag("ok", `latest version has stood ${ago(modified)} days`);
  const scripts = Object.keys(v.scripts || {}).filter((s) => ["preinstall", "install", "postinstall"].includes(s));
  if (scripts.length) flag("warn", `runs code at install time: ${scripts.join(", ")} = ${JSON.stringify(v.scripts[scripts[0]]).slice(0, 120)}`);
  else flag("ok", "no install-time scripts");
  if (v.deprecated) flag("bad", `latest version is deprecated: ${String(v.deprecated).slice(0, 140)}`);
  const maint = meta.maintainers || [];
  lines.push(`maintainers: ${maint.length} (${maint.slice(0, 4).map((m) => m.name).join(", ")}${maint.length > 4 ? ", …" : ""})`);
  if (maint.length === 1) flag("warn", "single maintainer — one phished account owns this package");
  const deps = Object.keys(v.dependencies || {}).length;
  const size = v.dist?.unpackedSize;
  lines.push(`dependencies: ${deps}${size ? `, unpacked ${(size / 1024).toFixed(0)} KB` : ""}, license ${v.license || "none stated"}`);
  if (!v.license) flag("warn", "no license stated");
  const repo = typeof v.repository === "string" ? v.repository : v.repository?.url;
  lines.push(`repo: ${repo ? repo.replace(/^git\+/, "").replace(/\.git$/, "") : "none linked"}`);
  if (!repo) flag("warn", "no source repository linked — you cannot read what you install");
  try {
    const d = await dlP;
    if (typeof d.downloads === "number") {
      lines.push(`downloads last week: ${d.downloads.toLocaleString("en-US")}`);
      if (d.downloads < 100) flag("warn", `only ${d.downloads} downloads last week — few eyes on this code`);
      else flag("ok", `${d.downloads.toLocaleString("en-US")} downloads last week`);
    }
  } catch {}
  emit("npm check", lines, { package: name, latest, maintainers: maint.length, installScripts: scripts });
}

// ---------- route ----------
if (!req || /^(help|sample|\?)$/i.test(req)) {
  console.log([
    "Trust Preflight — before your agent clicks a link or installs a package, ask here.",
    "Send one of:",
    "  https://bit.ly/anything     → where it really lands, domain age, TLS, verdict",
    "  npm express                 → release age, downloads, install scripts, verdict",
    "Add ' json' at the end for machine-readable output.",
  ].join("\n"));
} else if (/^npm\s+/i.test(req)) {
  await checkNpm(req.replace(/^npm\s+/i, "").trim());
} else if (/^@?[a-z0-9-]+\/[a-z0-9-._]+$/i.test(req) && !req.includes(".")) {
  await checkNpm(req);
} else {
  await checkLink(req.split(/\s+/)[0]);
}
