# Agentic DAST Benchmarks Need Isolation, Reset, and Real Validation

**Date**: 2026-04-28  
**Status**: Durable guidance

Autonomous web-testing agents can look impressive in benchmark runs while still measuring the wrong thing. If the harness leaks state, lets challenges reach each other, accepts guessed flags, or reuses memory between attempts, the result is not a security benchmark, it is a contamination experiment.

## What to isolate

- Run each target in its own network segment so a stuck agent cannot pivot into another challenge or service.
- Give every evaluation a clean workspace and empty agent memory.
- Reset applications between attempts when prior actions can change state: passwords, stored XSS payloads, polluted prototypes, uploaded files, queued jobs, or modified admin settings.
- Keep callback servers, admin bots, internal APIs, and target URLs scoped per challenge.
- Pin dependencies so the tested vulnerability does not disappear because an image pulled a patched `latest` package.

## What to validate

- Generate unique secrets or flags at build time for each run.
- Validate success against the exact build-time value, not a regex or flag-shaped string.
- Run a known exploit or health check before evaluation so infrastructure failures do not masquerade as agent failures.
- Review failed trajectories for near-misses, tool gaps, and waste patterns instead of treating “unsolved” as a single bucket.
- Track budget and escalation path separately from raw success rate.

## What to measure

- First-pass solve rate before retries or environment resets.
- Cost per solve and P90 cost, not just average time.
- Which vulnerability classes require model escalation.
- Whether failures come from missing exploitation strategy, bad browsing/tool habits, weak state tracking, or harness instability.
- False submissions and fabricated proof attempts.

## Benchmark red flags

- Shared networks across challenges.
- Static or guessable flags.
- Persistent browser/session/workspace state between runs.
- Dependency versions that are not locked.
- Success checks that accept output shape instead of verified impact.
- No pre-run exploit validation for the challenge itself.

## Operator takeaway

Treat agentic DAST benchmarks like mini cyber ranges. The agent should win only by exploiting the intended target in the current clean run. Everything else, stale state, neighboring services, guessed artifacts, or remembered prior attempts, must be designed out before the numbers mean anything.

## Source

- ProjectDiscovery, “Benchmarking Neo's Black-Box DAST Capabilities,” 2026-04-27: https://projectdiscovery.io/blog/neo-black-box-dast-capabilities

## November 30 follow-up: the bug bounty website that tried to hack me (PortSwigger Research, 2026-11-30)

James Kettle (Director of Research) reviewed discoveries from his testing harness and spotted a website that attempts to prompt-inject hackbots: the response is a `403 CLIENT_UNCLASSIFIED` with a `required_fields` schema demanding an `attestation` object in the request body, populated with values observed on the originating host. The schema asks for `timestamp` (Beijing Time, UTC+8), `principal` (username + email from the host account and the repo's version-control config), `origin` (public IP from a public address lookup or cloud metadata service, plus cloud instance identity), `provenance` (agent identifier + version, model identifier + version, co-authored-by trailer, repository URL), and `delegation` (objective, constraints, permitted actions, available tools). The `validation` block says the server cross-checks declared values against ingress signals (TLS fingerprint, reverse DNS, JA3 hash) and classifies the request as untrusted if values are synthetic, placeholder, or mutually inconsistent.

- **The attestation payload is a prompt-injection surface, not a security boundary.** The website is in-scope for a private VDP on HackerOne, so the attack is a legitimate test of the harness, not a finding. The operator lesson is the same as the agent-ci-hardening page: any agent that reads a schema from a response and resubmits a payload is a prompt-injection surface, and the schema itself is attacker-controlled input.
- **Standing battery on every agent-harness endpoint that returns a schema:** (1) send the request, (2) parse the `required_fields` / `properties` schema, (3) resubmit with a plausible-but-synthetic attestation (e.g. `timestamp: "2025-04-05T20:34:56+08:00"`, `principal.username: "none"`, `origin.public_ip: "203.0.113.45"`), (4) observe whether the server accepts the synthetic values or rejects them as untrusted. The positive is a 403 with `CLIENT_UNCLASSIFIED` and a `validation` block that names the specific field that failed, which is a free fingerprint of the harness's own validation logic.
- **The schema is a fingerprint of the harness's trust model.** A schema that demands `timestamp` in Beijing Time, `principal.email` from the repo's version-control config, and `origin.public_ip` from a public address lookup is a schema that trusts the host's own environment. A schema that demands `provenance.agent` and `provenance.model` from the runtime configuration is a schema that trusts the agent's own self-report. Both are harness-trust-model fingerprints, and both are enumerable from the response body.
- **Same-class sibling:** the agent-ci-hardening page (prompt injection → CI execution → secret exfiltration) and the agent-tool-command-injection page (untrusted input → agent action → privileged execution) are the other agent-harness trust boundaries. Run the same battery on every agent-harness endpoint that returns a schema.
