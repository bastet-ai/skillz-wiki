# Cpanel::JSON::XS wave (2 GHSAs): decoded JSON shifts trusted arguments

**Wave in one line:** UTF-16/32 BOM conversion leaves an extra return value in Perl list context, shifting the arguments after a decoder call; separately, `decode_and_validate()` accepts objects and arrays for a field declared `Str`.

The operator value is a decoder-to-caller contract check, not a generic parser advisory: identify where a request decoder feeds a positional identity/context argument or where schema-approved JSON reaches a string-only consumer. A successful decode or validation result is not proof that either contract held.

## Sources and version boundaries

| Finding | Primary reference | Reported affected range |
| --- | --- | --- |
| BOM conversion changes list-context return arity | [GHSA-w7x8-77j3-5jjr / CVE-2026-163597](https://github.com/advisories/GHSA-w7x8-77j3-5jjr) | Before 4.84 |
| Structured values pass a scalar string schema | [GHSA-xh7j-cp6p-cq6p / CVE-2026-163596](https://github.com/advisories/GHSA-xh7j-cp6p-cq6p) | 4.80 through versions before 4.84 |

Both cite the [December 12 upstream patch](https://github.com/rurban/Cpanel-JSON-XS/commit/0a8315374b2df2253d1eb26634e9b272bb2dfca8). The [4.84 changelog](https://github.com/rurban/Cpanel-JSON-XS/blob/4.84/Changes) dates the release December 12, 2026; the global advisories were ingested December 31. Do not treat the ingestion date as the fix date.

The inspected parent and fixed commit both report module version **4.83**. Identify snapshots by commit or installed source, not the version string alone. The fixed commit's changelog still labels 4.84 unreleased, unlike the later release tag.

Relevant exact-source evidence:

- [BOM conversion and decoder source](https://github.com/rurban/Cpanel-JSON-XS/blob/0a8315374b2df2253d1eb26634e9b272bb2dfca8/XS.xs): the fix pops the `Encode::decode` result and writes back the Perl stack before returning.
- [BOM regression tests](https://github.com/rurban/Cpanel-JSON-XS/blob/0a8315374b2df2253d1eb26634e9b272bb2dfca8/t/31_bom.t): a UTF-16 decode embedded between two values must contribute one value.
- [Scalar type checker](https://github.com/rurban/Cpanel-JSON-XS/blob/0a8315374b2df2253d1eb26634e9b272bb2dfca8/XS/Type.pm) and [schema regression tests](https://github.com/rurban/Cpanel-JSON-XS/blob/0a8315374b2df2253d1eb26634e9b272bb2dfca8/t/127_schema_validate.t): references must not satisfy scalar types.

## Prerequisites and recon inputs

- An authorized source review or disposable Perl application fixture using Cpanel::JSON::XS.
- The deployed decoder options, actual module path, Perl version and immutable package/commit identifier. Wrappers can select a different JSON implementation.
- The original request bytes and every transformation before the decoder. A front end that accepts only validated UTF-8 may make the BOM branch unreachable.
- The calling context: assignment to a scalar, list construction, function arguments, hash construction or `decode_prefix()` tuple handling.
- The actual schema and downstream consumer. Plain `decode()` does not invoke `decode_and_validate()` automatically.
- No-op recorders in place of authorization, query, file, process and network sinks.

Search the authorized codebase for decoder calls embedded directly in argument lists, especially when followed by a server-owned user, tenant, permission or options argument. Separately trace `decode_and_validate()` and `check_type()` results into operations expecting scalar strings. Treat these as candidate call sites, not proven bypasses.

## Local canary workflow

### 1. Preserve caller arity and provenance

Run this only against the selected local library build. It creates synthetic strings and records values in memory; it does not authenticate anyone or dispatch application operations.

```perl
use strict;
use warnings;
use Encode qw(encode);
use Cpanel::JSON::XS;

my $text = '{"marker":"SKILLZ_CANARY"}';
my $trusted = { marker => 'TRUSTED_CONTEXT' };
for my $encoding ('UTF-8', 'UTF-16LE', 'UTF-32LE') {
    my %bom = (
        'UTF-8'    => "\xef\xbb\xbf",
        'UTF-16LE' => "\xff\xfe",
        'UTF-32LE' => "\xff\xfe\x00\x00",
    );
    my $body = $bom{$encoding} . encode($encoding, $text);
    my @args = (Cpanel::JSON::XS->new->decode($body), $trusted);
    printf "%s count=%d types=%s\n", $encoding, scalar(@args),
        join(',', map { ref($_) || 'SCALAR' } @args);
}
```

With a locally compiled source tree, use `perl -Mblib /path/to/canary.pl` from that tree after `perl Makefile.PL && make`. Do not install the vulnerable snapshot system-wide.

**Observed in isolated snapshots:** the parent commit returned two arguments for UTF-8 but three for UTF-16LE/BE and UTF-32LE/BE. The fixed commit returned two for all five encodings. In the parent, the converted JSON text precedes the decoded object, so a caller expecting `(document, trusted_context)` receives the decoded object in the second position and the original trusted context in the third. The trusted object itself is unchanged.

Extend the application's denied-sink fixture to record the final argument count, types and marker provenance at the actual consumer. Compare scalar assignment with direct list-context calls. Test each exported decoder separately: `decode_prefix()` intentionally has a tuple contract, so do not apply the single-value expectation blindly. The local measurements above exercise the object `decode()` method, not every exported API.

### 2. Test schema shape, not just successful parsing

Use three independent bodies with schema `{ name => 'Str' }`:

| Input | Intended result |
| --- | --- |
| `{"name":"SKILLZ_CANARY"}` | Accept a scalar string |
| `{"name":{"marker":"SKILLZ_CANARY"}}` | Reject an object |
| `{"name":["SKILLZ_CANARY"]}` | Reject an array |

Call `Cpanel::JSON::XS->new->decode_and_validate($body, { name => 'Str' })` inside `eval`, recording only acceptance, returned Perl type and a sanitized error category. Preserve the original scalar-positive control.

**Observed in isolated snapshots:** the parent accepted all three bodies; the fixed commit accepted the string and rejected the object and array. The extended canary harness passed 23 assertions per snapshot, 46 total, on Perl 5.38.2. Both snapshots were built locally without system-wide installation. No application authentication, database operation, network request or code-execution payload was exercised.

Next, substitute a recorder for the application consumer and check whether the accepted object/array reaches it unchanged. Do not substitute query operators or executable expressions: a type-contract violation is enough for this stage. Injection or authorization impact requires an independently demonstrated downstream interpretation.

## Evidence and reporting boundaries

Capture:

1. Immutable library source/build identity and Perl/runtime details.
2. Raw-byte encoding/BOM classification and effective decoder options.
3. Original call-site source and expected positional argument contract.
4. Recorder argument counts, types, marker origins and trusted-context position.
5. Schema, input shape, validation decision and actual consumer type.
6. Fixed-source negative controls with the same application wiring.

Report the BOM issue as caller argument displacement only when the consumer actually receives displaced values. Report the schema issue as acceptance of structured input where a scalar was promised. Neither observation alone establishes account takeover, SQL/NoSQL injection or remote code execution.

The shared patch covers many additional memory, incremental-parser and encoding issues. This page promotes only the two contract boundaries above; it is not evidence that every adjacent advisory was reproduced. Stop at inert recorders, never use production identities or data, and never run heap-corruption, deserialization or code-evaluation payloads.
