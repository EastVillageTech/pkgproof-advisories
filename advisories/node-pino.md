# Security advisory — `node-pino` (npm): typosquat → infostealer dropper

**Package:** `node-pino@2.3.2` (npm) · [npmjs.com/package/node-pino](https://www.npmjs.com/package/node-pino)
**Severity:** Critical — remote infostealer with persistence, executed on `npm install`.
**Status:** Caught pre-install by [pkgproof](https://pkgproof.dev) on 2026-06-22 via a typosquat sweep; verified by static analysis. Reported to npm security for removal.
**Classification:** Consistent with the **DPRK "Contagious Interview" / BeaverTail** npm campaign (based on the `:1224` C2 port, dropper structure, and targeting). Attribution stated as *consistent with* — not a definitive actor claim.

> ⚠️ This document describes the malware's behavior for defenders. It deliberately omits the decryption
> key, the deobfuscated payload, the exact C2 host, and any runnable steps. **Do not install `node-pino`.**
> The payload was examined **statically/inertly** (decrypted with `openssl` offline) — the attacker code was
> never executed.

## How pkgproof caught it

`node-pino` is a **one-edit typo of [`pino`](https://www.npmjs.com/package/pino)** (a popular logger).
Every metadata signal looks benign: the name is plausible, it has versions, it has dependencies, it is
not brand-new. A blocklist wouldn't have it (it's on no advisory list). What gives it away is the one
thing metadata can't see — **the content doesn't match the name**:

- `package.json` → `"main": "./lib/winston.js"` and its dependencies are **winston's** internals
  (`logform`, `triple-beam`, `winston-transport`) plus `axios` / `request` / `crypto`.
- It *claims* to be `pino` but *ships* `winston`, repackaged, with an install hook.

pkgproof's **semantic judge** (name↔content coherence) read the published README, manifest, and entry
source and scored it **0.95 squat** with the cited reason — the verdict a metadata blocklist can't produce.

## The dropper chain (what runs on `npm install`)

```
package.json  "postinstall": "npm run license"
      └─> "license": "node lib/winston/license"
            └─> lib/winston/license/index.js
                  • spawns a DETACHED, .unref()'d child process  ← persists past the install
                  └─> license.js
                        • reads license.list  (~211 KB, AES-256-CBC encrypted)
                        • decrypts with a HARDCODED key/iv in parse.js
                        • eval()s the decrypted ~105 KB obfuscated payload  ← the infostealer
```

The detached + unref'd child is the tell: the malicious process **outlives `npm install`**, so it keeps
running after the package manager exits. Hiding the payload as an "encrypted license file" decrypted by a
file named `license.js` is the social-engineering layer.

## Indicators of compromise (IOCs)

| Indicator | Value |
|---|---|
| Install hook | `postinstall` → `npm run license` → `node lib/winston/license` → detached child |
| Persistence | detached, `unref()`'d child process that outlives `npm install` |
| Encrypted payload | `license.list` (~211 KB), AES-256-CBC, hardcoded key/iv in `parse.js` |
| Execution | `eval()` of decrypted ~105 KB obfuscated JS (`lib/winston/license/license.js`) |
| C2 port | **`:1224`** (known Contagious Interview / BeaverTail marker) |
| C2 host | Hardcoded, assembled from the payload's obfuscated string array. **Exact IPv4 withheld** — not statically reconstructed here; **no specific IP is asserted.** |
| Targets — wallets | `exodus.wallet` |
| Targets — secrets | macOS **Keychain** |
| Targets — browsers | **Brave / Chrome / Edge / Opera** user-data directories |
| Exfil | zips collected data to `p5.zip`, HTTP `POST` to `/upload` |

> **All IOCs above were extracted by static/offline analysis** — the encrypted blob was decrypted with
> `openssl` offline and the payload read inertly. The attacker code was **never executed**, so no live C2
> callback, beacon, or runtime artifact was generated; the IOCs are from reading the code, not detonating it.
> The AES key/IV, the deobfuscated payload, and the full C2 host are withheld from this public writeup and
> available to registry/security teams on request.

## If you installed it

1. **Do not trust the host.** The stealer targets wallets, the Keychain, and browser credential stores —
   assume those secrets are compromised.
2. Rotate: wallet seed phrases (move funds to a new wallet), all browser-saved passwords, and any
   credentials in the macOS Keychain.
3. Kill stray Node processes (the child is detached); remove `node_modules`, audit `package.json` /
   lockfile for `node-pino`, and reinstall from a clean state.
4. Block the C2 IOCs (port `:1224`, `POST /upload`) at the network layer.

## Timeline

- **2025-09-16** — `node-pino@2.3.2` first published to npm (single version). It then sat **live and installable for ~278 days** at time of catch, on no advisory list.
- **2026-06-22** — surfaced by pkgproof's typosquat sweep (`typo:pino`), judged 0.95, content-verified; static dropper analysis; IOCs extracted; this advisory drafted.
- **2026-07-01** — reported to npm security for tarball removal + a security hold on the name.

## The point

This is exactly the gap pkgproof is built for: a package that is **clean by every metadata signal** and
**malicious in its content**, sitting one keystroke from a package an AI agent recommends every day.
Pre-install, explainable, in the agent's loop — caught before it ran.

---

*Machine-readable OSV record: [`osv/malicious/npm/node-pino.json`](../osv/malicious/npm/node-pino.json).*
