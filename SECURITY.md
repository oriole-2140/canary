# Security

Canary is a devnet prototype. It has not been audited, and its ML-DSA dependency is an educational implementation without constant-time guarantees. Do not use it to protect real value.

## Reporting a vulnerability

Please open a GitHub security advisory on this repository (Security → Report a vulnerability) rather than a public issue.

## Breaking an alarm-ladder rung

A rung is a public bounty, not a vulnerability. If you can solve one, claim it on-chain with the commit-then-reveal procedure described in Section 5.2 of the whitepaper. Publishing the solution before committing lets others copy it.

## Author messages

Statements from the author are valid only if signed by the key behind address
`cnry1bd3ca0277a561f410d967f885c839f42bb3ec26e884280ae7a82a152089d25efb2a80d91`. Check with `python scripts/author.py verify`.
