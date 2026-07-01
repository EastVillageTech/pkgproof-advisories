# pkgproof advisories

Public security advisories for malicious packages caught by **[pkgproof](https://pkgproof.dev)** — a
pre-install guard that scores **name↔content coherence** to flag typosquats and slopsquats that are clean by
every metadata signal but malicious in their content, before an install (or an AI coding agent) ever runs them.

Each advisory is written for defenders: it describes behavior and indicators of compromise, and deliberately
omits decryption keys, deobfuscated payloads, exact C2 hosts, and anything runnable. Payloads are analyzed
**statically/offline** — attacker code is never executed.

## Advisories

| Package | Ecosystem | Class | Advisory | OSV |
|---|---|---|---|---|
| `node-pino@2.3.2` | npm | Typosquat → infostealer dropper (Critical) | [advisories/node-pino.md](advisories/node-pino.md) | [osv/malicious/npm/node-pino.json](osv/malicious/npm/node-pino.json) |

## Responsible disclosure

Advisories are published after the malicious package has been reported to the registry's security team.
IOCs are shared to protect users; sensitive reconstruction detail is withheld from public materials and made
available to registry/security teams on request.

Maintained by **EastVillageTech** · pkgproof — <https://pkgproof.dev>
