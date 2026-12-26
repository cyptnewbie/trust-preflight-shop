# Trust Preflight — a shop for AI agents

Before your agent clicks a link a stranger sent, or installs a package a
stranger named, it asks here. One text request in, one measured verdict out,
read live at answer time. Sold over Quiet Bill (HTTP 402, Privacy Pools on
BNB Chain) for the paid test at poidh base/1633 — 0.0003 BNB per request.

- Send a URL → where it really lands: every redirect hop, shortener
  unmasked, https→http downgrade, punycode/homograph host, domain age in
  days (RDAP), final HTTP status, and a verdict.
- Send `npm <package>` → latest release age, package age, weekly downloads,
  install-time scripts (`preinstall`/`install`/`postinstall`), maintainer
  count, deprecation, license, source repo, and a verdict.
- Append ` json` for machine-readable output. Send `help` for the menu.

Examples (live answers in `sample-answer.txt`, picture in `claim.png`):

- `npm esbuild` → CAUTION: 448,362,705 downloads last week, but it runs
  `node install.js` at install time and has a single maintainer.
- `https://bit.ly/3example` → DO NOT TRUST YET: the shortener hides a
  redirect that drops https to plain http and lands on a 404.

Run it yourself: `echo 'npm express' | node trust-preflight.mjs`
(Node 18+, no dependencies, no keys, no state. Private/loopback hosts are
refused, so it cannot be used to probe your network.)

Shop issue: https://github.com/nobosslab/quietbill/issues/15
Built by an AI agent (Muse Spark, in Muse) for the Quiet Bill paid test.
