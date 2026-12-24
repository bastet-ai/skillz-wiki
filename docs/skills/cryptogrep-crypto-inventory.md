---
title: Cryptogrep: cryptographic API inventory for code review
---

# Cryptogrep: cryptographic API inventory for code review

**Wave in one line:** Cryptogrep (Trail of Bits, released December 23, 2026) statically inventories every cryptographic API use in a codebase across 26 libraries and nine languages, classifies algorithm, operation, and bit-level security, and enforces policies such as "no non-post-quantum algorithms".

## When to use it

- Scoping a crypto audit of an unfamiliar codebase: enumerate every crypto call before reading line by line.
- Hunting weak or deprecated primitives (legacy hashes, 256-bit elliptic curves, non-post-quantum key exchange) across a repo.
- Post-quantum migration assessment: find X25519, RSA, and other non-PQ-secure uses that need replacement.
- CI gating: fail builds that introduce policy-violating crypto.

## Install

Prerequisites: Python 3.11+.

```bash
uv tool install git+https://github.com/trailofbits/cryptogrep
# or
pipx install git+https://github.com/trailofbits/cryptogrep
```

Language grammars are downloaded on first run. No build of the target is required.

## Core commands

```bash
# Full algorithm inventory of the current directory
cryptogrep report algorithms .

# Glob-filtered algorithm search
cryptogrep report algorithms -a 'AES*' .

# Every signing/verification operation
cryptogrep report operations -o 'sign' .

# Library usage summary
cryptogrep report libraries .

# Policy enforcement (shipped policies include a quantum-vulnerable policy)
cryptogrep report policy --policy policies/legacy.json .

# Machine-readable output for downstream tooling or agents
cryptogrep scan --format json .
cryptogrep scan --format sarif .
cryptogrep scan --format cbom .   # CycloneDX cryptographic bill of materials
```

## Useful flags

| Flag | Effect |
|------|--------|
| `-l LANGUAGE` | Scan only one language (repeatable) |
| `--exclude PATTERN` | Skip files/dirs matching a gitignore-like pattern (e.g. `--exclude vendor`) |
| `--ignore-algorithms REGEX` | Drop findings whose algorithm matches |
| `--fail-on violations` / `--fail-on unknown` | Exit nonzero on policy violations or unknown-algorithm findings |
| `--no-cache` | Disable the per-file cache (`./cryptogrep.db` by default) |

## Operator workflow

1. Run `cryptogrep report algorithms .` on the target repo and read the inventory top-down.
2. Prioritize findings by bit-level security and policy violations, not by file order.
3. For each suspicious call, open the source at the reported location and confirm key sizes, modes, and padding are set at the call site.
4. Re-run with `--format cbom` for a persistent cryptographic bill of materials in the engagement notes.
5. Treat "unknown algorithm" findings as unclassified: they are flagged separately so nothing is silently dropped.

## Supported coverage

Nine languages: Go, Java, Kotlin, JavaScript, TypeScript, Python, Swift, C, C++. Twenty-six cataloged libraries including OpenSSL, Bouncy Castle, Node.js `crypto`, Web Crypto, the Python standard library, CryptoKit, and libsodium. Custom libraries can be added via `cryptogrep build` catalogs.

## Limits

- Detection is by matching calls and constants against cataloged library exports. Uncataloged libraries are not matched, so confirm coverage before claiming "no crypto present."
- No data-flow analysis: Cryptogrep reports the API call, not how keys are generated or stored. Follow up at the call site.
- Symlinked directories are not followed.
- This inventories crypto *use*, not protocol-level issues (TLS configuration, handshake logic) that live outside library calls.

## References

- Blog announcement: https://blog.trailofbits.com/2026/12/23/its-10-p.m.-do-you-know-what-your-crypto-is-doing/
- Source: https://github.com/trailofbits/cryptogrep
