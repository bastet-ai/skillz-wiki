# MIME::Lite wave (2 GHSAs): displayed recipients diverge from mail delivery

MIME::Lite integrations expose two distinct trust boundaries: address display versus envelope extraction, and application-controlled MIME attributes versus serialized mail headers. For authorized testing, compare what the application approves, what the message displays, and what the transport actually receives. Do not infer delivery from a screenshot of the To field.

## Confirmed scope

| Advisory | Affected boundary | Required context |
| --- | --- | --- |
| [GHSA-xjrr-8f67-9g3v](https://github.com/advisories/GHSA-xjrr-8f67-9g3v), CVE-2026-118509 | The fallback address extractor can select an address inside a quoted display name instead of the intended mailbox | MIME::Lite before 3.039; Mail::Address unavailable or the fallback selected through `$MIME::Lite::PARANOID`; caller-controlled address display text reaches extraction |
| [GHSA-mjq6-w2g7-h2xg](https://github.com/advisories/GHSA-mjq6-w2g7-h2xg), CVE-2026-118507 | MIME attributes can escape into additional message headers | MIME::Lite before 3.039; untrusted Filename, Type, Id, or Disposition reaches serialization; added-recipient impact additionally depends on the transport |

The [upstream release history](https://github.com/rjbs/MIME-Lite/blob/master/Changes) dates 3.039 to December 25, 2026. These global GitHub entries were ingested December 26. Ingestion time is not the original release date.

The [address fix](https://github.com/rjbs/MIME-Lite/commit/e1b68b1b096b1a87120630025dc855f89bbd737b) retains the parsed mailbox rather than re-extracting angle-bracket content from the formatted address. Its test change also matters: setting PARANOID after module initialization did not exercise the fallback when Mail::Address was installed. The repaired tests explicitly cover both extractors.

The [attribute fix](https://github.com/rjbs/MIME-Lite/commit/d5de92413cccf03acc2937c8d8e9dccc76b16a07) changes a CR/LF counting operation into deletion and escapes quotes and backslashes in quoted parameters. The patch identifies sendmail `-t` as a transport where an injected recipient header affects delivery. Do not generalize that consequence to every SMTP integration.

## Prerequisites and inputs

- Written authorization for the application and a disposable worker or local mail-generation harness.
- An affected version and a 3.039-or-later negative control, with identical application settings.
- Two synthetic identities and a mail capture sink that cannot relay externally.
- Module load order, optional dependency state, selected transport, and the fields exposed to the caller.
- Harmless body markers, synthetic attachment names, and disposable output files only. Never use password resets, actual OTPs, customer mail, or production attachments.

Read-only inventory commands in the approved application environment:

```sh
perl -MMIME::Lite -e 'print "$MIME::Lite::VERSION\n"'
perl -MMail::Address -e 'print "$Mail::Address::VERSION\n"'
```

A missing Mail::Address command is useful dependency evidence, not proof that the application takes the vulnerable path. Keep its exit status and stderr. A version check also does not establish downstream backport status.

## Proposed lab replay

These are validation instructions, not a claim that this scan executed a vulnerable mailer.

1. **Trace field ownership.** Map display name, mailbox, upload filename, MIME type, and attachment metadata from request to mail constructor. Record which values the application constructs itself versus accepting from a user.
2. **Capture the baseline without delivery.** Serialize a benign message and record its headers separately from mocked transport arguments. Disable real sendmail and SMTP egress before exercising any send path.
3. **Compare address parsers.** In a disposable process, compare a plain display name against a quoted display-name canary containing a second synthetic mailbox. Keep the intended mailbox constant. Compare application validation, displayed To, extracted recipient list, and mocked envelope commands. Also check sender extraction if the integration derives its envelope sender from the same input.
4. **Prove the selected branch.** Run fresh processes for dependency-present and fallback cases. Set initialization-sensitive options before loading the module, or instrument the extractor actually invoked. A flag changed after import is not branch evidence.
5. **Compare attribute serialization.** Change one synthetic attribute at a time using line-ending, quote, and backslash canaries. First look only for a harmless additional `X-Lab-Marker` header. Preserve raw message bytes and the header/body split. Do not add real recipients or invoke an installed production mail agent.
6. **Separate syntax from delivery impact.** A new serialized header proves a header boundary failure. Additional-recipient impact requires a separate mocked transport decision or a no-relay lab capture showing that header-derived addressing is used. An explicit SMTP recipient list may behave differently from sendmail `-t`.
7. **Repeat the controls.** Run the same cases on the fixed version, with the same dependencies, initialization order, field mapping, and transport. Keep ordinary quoted-name and backslash filenames as functionality controls.

## Evidence and reporting

| Capture | Establishes | Does not establish |
| --- | --- | --- |
| Header and envelope mismatch | Different recipient interpretations | Real account takeover or secret delivery |
| Recorded fallback invocation | Vulnerable branch is reachable | Reachability through a particular public form |
| Extra marker header in raw bytes | Attribute-to-header injection | Additional SMTP recipients on every transport |
| Fixed-version negative control | Version-sensitive behavior under matched conditions | Safety of unrelated mail paths |

Report the smallest demonstrated boundary crossing. Include dependency availability, process initialization order, caller-controlled fields, mail transport, and sanitized before/after decisions. Keep raw synthetic captures private to the test bundle; publish no addresses, message bodies, tokens, or customer data.

**Reusable heuristic:** mail identity is a pipeline, not a string. Validate application approval, structured parsing, header serialization, and envelope selection independently, including optional-dependency fallbacks that ordinary regression tests may never exercise.
