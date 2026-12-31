# haproxy-auth-request wave (1 GHSA): omitted identity headers retain client authority

**Operator finding:** a successful authentication check is not proof that every identity header reaching the application came from the authentication service. Test the absent-header branch separately from an explicitly empty value.

## Confirmed boundary and scope

The [upstream advisory GHSA-m2qw-33rx-xv2p](https://github.com/TimWolla/haproxy-auth-request/security/advisories/GHSA-m2qw-33rx-xv2p), published December 28, 2026, describes `auth-intercept` retaining a caller's header when that name matches its success-copy configuration but is absent from a successful authentication response. The backend application can mistake the retained value for an authenticated assertion. An explicitly empty response header already overwrites the caller's value and is not the vulnerable branch.

Affected revisions begin at `d1c9239699d8fa84f2889f5df58ccd3635d36872`; the [fix is a6dada1861607d529bde087999d9541ac358ae3f](https://github.com/TimWolla/haproxy-auth-request/commit/a6dada1861607d529bde087999d9541ac358ae3f). The [global ingestion GHSA-6q2g-rg5m-6g22](https://github.com/advisories/GHSA-6q2g-rg5m-6g22) appeared December 31 UTC and assigns CVE-2026-162897. These are two records for one finding, not two independent defects or a new December 31 vendor disclosure.

**Preconditions:** the deployed Lua integration uses success-header copying, the authentication service sometimes omits a configured field, the client can supply that field through the ingress, and the protected application trusts it. Do not report HAProxy generally vulnerable or infer unauthenticated access from this behavior alone.

## Inputs and lab preparation

Use an owned reverse-proxy lab with:

- The exact deployed Lua revision and its success-copy field list.
- A mock authentication service, one disposable authenticated principal and an application that records only synthetic header values.
- A fixed-version comparison using the same configuration.
- Two marker fields, such as `x-lab-user` and `x-lab-group`, plus an unrelated control field.

Configure the recording application to return a harmless marker rather than expose any real account. Set the authentication service to return a successful response while omitting only one of the configured fields. Keep ordinary authentication checks enabled.

## Proposed validation matrix

Run the following cases against both revisions. For each request, record the client input, authentication response, application-visible fields and access decision.

| Case | Mock authentication response | Question |
| --- | --- | --- |
| Baseline | Both synthetic identity fields present | Does the application receive the service's values? |
| Omission | User present, group absent | Does a caller-supplied group marker survive? |
| Empty control | User present, group explicitly empty | Is empty distinguished from absent? |
| Both absent | Successful response without either field | Do both caller markers reach the application? |
| Unrelated field | Same omission, extra unconfigured marker | Can the recorder distinguish targeted stripping from wholesale header removal? |
| Denied control | Authentication denied | Is the application still unreachable under the real deny policy? |

A lab request pattern, with no production credentials:

```sh
curl --silent --show-error --dump-header lab-response.headers \
  --header 'x-lab-user: client-user-marker' \
  --header 'x-lab-group: client-group-marker' \
  --header 'x-lab-control: unrelated-marker' \
  --output lab-response.txt \
  http://127.0.0.1:18080/lab/header-marker
```

Supply any required disposable authentication through the lab's existing test client; do not put live cookies or tokens in command history or reports. The URL is illustrative and requires the prepared lab.

## Patch and upstream regression evidence

The fix removes incoming fields matching the success-copy list before processing authentication results. Its [regression fixture](https://github.com/TimWolla/haproxy-auth-request/blob/a6dada1861607d529bde087999d9541ac358ae3f/test/headers_succeed_missing.vtc) covers omitted, partially returned, empty and denied-response cases. The fixture deliberately does not enforce denial so that it can inspect headers after a failed check; that is test instrumentation, not a deployment recommendation. The updated documentation also warns that using `*` for the success-copy list strips almost all client headers.

## Reporting and stopping point

Report the configured field, its actual consumer and the exact omission condition. Separate retained bytes from demonstrated identity or role impact: an echo alone proves provenance failure, not privilege escalation. For stronger impact, use a synthetic role-gated marker available only to the disposable lab role. Stop there; do not impersonate real users or access tenant data.

**Validation status:** advisory, exact patch and upstream regression fixture reviewed. The matrix above is a proposed replay, not a claim that a vulnerable proxy was executed locally.
