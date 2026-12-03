# openssl-encrypt HSM pepper leak and sequential XOR key-derivation cancellation

**Wave in one line:** HSM diagnostic commands print the full derived hardware pepper to stdout (hardware-derived key material in logs), and sequential XOR composition cancels the last KDF stage (key collapses to cheap SHA256(pw‖salt) for single-KDF no-hash configs).

## HSM diagnostics and debug logging expose hardware-derived data (GHSA-p9g8-wvh4-2jmx / CVE-2026-74870, low, openssl-encrypt)

The `openssl-encrypt hsm fido2-test` and `hsm onlykey-test` diagnostic commands unconditionally print the full derived hardware pepper as hex to the terminal (`openssl_encrypt/modules/crypt_cli.py`, `handle_hsm_command`). An earlier fix for this finding (H1 [HSM-1], 2026-07-07) landed in `modules/hsm_cli.py`, which is not wired into the CLI entry point, so the reachable code path kept printing the pepper. The pepper is derived from a random per-invocation test salt, so the printed value cannot be used to decrypt any real file (peppers are salt-bound). It is nevertheless hardware-derived key material written to stdout/stderr, where it can end up in terminal scrollback, session recordings, or CI logs.

Operator rules:

1. **Diagnostic/debug output is a second exfiltration channel.** Grep the CLI entry point (`handle_hsm_command`) for `print`/`log` of hardware-derived values; the fix is to print length and success status only. Battery: run the diagnostic command and confirm the pepper hex is not echoed.
2. **Sibling genealogy:** same class as the Oct 9 Nginx UI credential-in-query and the standing "debug output leaks secrets" family.
3. **Validation boundary:** lab openssl-encrypt install, synthetic HSM test, marker-only canary; never validate production data.

## Sequential XOR cancels the last key-derivation stage (GHSA-vxf9-vwp6-2w43 / CVE-2026-74871, medium, openssl-encrypt)

Files encrypted in **sequential XOR** composition mode (`--xor` / `--use-xor-composition`, on-disk `format_version` 8 or 10) derive a key in which the **last stage cancels out**. The weakness is only security-relevant for a specific, non-default configuration: exactly one KDF configured (e.g. Argon2 alone) and no prior hashing stage. Only then does the cancellation remove the sole expensive stage, leaving just the initial `SHA256(pw‖salt)`. Default-configured files (3 chained KDFs + chained hashes) are not exploitable; the cancellation drops only the last stage and the surviving earlier KDF/hash snapshots remain XOR'd into the key.

Root cause: in sequential XOR mode the key is the XOR of every stage's normalized output snapshot. The code additionally appended the chain's final value to that accumulator, but the final value is identical to the last stage's own snapshot already present in the accumulator, so the two XOR to zero and the last stage drops out of the key.

Operator rules:

1. **XOR composition cancels the last stage.** Grep the sequential-XOR key-derivation path for the redundant final append; the fix is to omit it (`format_version 13` with explicit `xor_mode` field). Battery: inspect the on-disk `xor_mode` and `format_version` of a `--xor` file; if `xor_mode: sequential` with `format_version` 8/10 and a single-KDF/no-hash config, the key collapses to cheap SHA256.
2. **Default-configured files are not at risk.** Three chained KDFs + chained hashes survive the cancellation; only the last stage drops.
3. **Validation boundary:** lab openssl-encrypt install, synthetic `--xor` file, marker-only canary; never validate production data.
