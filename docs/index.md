---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**Your checkpoint loader is the RCE: thirteen coordinated advisories on PyTorch and DeepSpeed turn model files into code, covering `torch.load` paths, DCP readers, format converters, PT2 archives, and AOTInductor packages that both traverse directories and inject commands at load time, so any service that auto-imports a third-party model has no human in the precondition (13 GHSAs)**](alerts/2026-11-24-pytorch-deepspeed-checkpoint-loader-wave-model-files-as-code-ghsa.md)
- [**The installer that never closed on a second front: Joomla kept its web installer fully usable on installed sites whenever the `installation/` folder survived deployment, so an anonymous visitor could rewrite the site configuration for takeover, while a loose comparison let a numeric username become the emergency super user and media custom-field parameters escaped into the generated form XML for RCE (59 GHSAs, bands through 5.4.10 / 6.2.0)**](alerts/2026-11-24-joomla-core-coordinated-wave-open-installer-numeric-superuser-form-xml-rce-and-log-write-traversal-ghsa.md)
- [**One lowercase header outranked the signature: prepend a lowercase `from:` before the real `From:` and Thunderbird displayed a different sender than the one the OpenPGP signature verified, so anyone whose key you accepted could mail you appearing validly signed by anyone else, alongside a crafted email that injected arbitrary IMAP commands into the client's own authenticated session and leaked CardDAV credentials to an authenticating proxy (6 GHSAs, fixed 161 / 153.8)**](alerts/2026-11-24-thunderbird-email-trust-wave-signed-sender-spoof-imap-session-injection-and-proxy-credential-forward-ghsa.md)
- [**The experiment script is the skimmer: Optimizely Web Experimentation's signup flow let an attacker impersonate existing customer accounts with zero stolen credentials, write malicious JavaScript into victim Projects, and have it delivered through the trusted cdn.optimizely.com snippet to every visitor of the affected customer websites, harvesting card fields typed on the page and crypto transfers, strong CSP the only thing that stopped it (KEV, four-hour exposure window Nov 16)**](alerts/2026-11-24-optimizely-web-experimentation-signup-impersonation-sitewide-js-snippet-skimming-kev.md)
- [**The installer never closed: Drupal Core ships `install.php` on every site, and under specific conditions an anonymous attacker can drive it to reinstall a live site, taking it over or executing code, exploited on live sites within a day of disclosure, and only some exploit paths die when the web server cannot write `settings.php` (highly critical 20/25, KEV, before 10.6.22 / 11.3.22 / 11.4.13)**](alerts/2026-08-26-clipbucket-installer-shell-and-bluez-eir-overflow-ghsa.md)
- [**The safe deserialization flag is a type denylist: flop decoded pagination cursors with `binary_to_term` `:safe`, structs of any module pass, and Ecto's cast-failure error message inspected the value, so a crafted cursor nesting a `DBConnection.Stream` executed its module, function, and args, unauthenticated request parameter to code execution (critical, before 0.26.7 / 0.27.3 / 0.28.1 / 0.29.2)**](alerts/2026-08-25-grpc-erlang-wire-deserialization-and-transcoding-boundary-batch-ghsa.md)
- [**The helper you pip install carries the tar slip: fastcore's `untar_dir` handed untrusted archives to `shutil.unpack_archive` with no filter, no member checks, no containment, so on Python before 3.14 absolute and `../` members write anywhere the process writes, config and importable code overwrite to code execution (critical 8.1, through 2.2.44)**](alerts/2026-05-06-archive-and-file-extraction-boundary-batch-ghsa.md)
- [**The exempt prefix is the traversal door: Pangolin's public-path matcher split on literal slashes only, no percent-decode, no dot-segment resolution, so `/public%2F..%2Fadmin` passed the gate as a public child while the backend decoded and served the protected admin path (critical, before 1.21.0)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**Your own Google account can carry the victim's email unverified: Fider's OAuthToken handler linked identities on email match alone with `email_verified` never checked, so an attacker-held unverified copy of a tenant admin's address bound to their account and minted a persistent session, zero victim interaction (critical, before 0.40.0)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**The admin page the WAF never sees: Symfony's fixed path-info strip accepted `/index.phpadmin` as `/admin` when the script name was only a segment prefix, so nginx `location /admin` blocks and WAF rules were walked past, while `//evil.example/public/index.php/login` made the app POST its own login form to the attacker host and `x://` prefixes blinded `Path::isBasePath` for cross-directory writes (3 GHSAs, fixed 7.4.23 / 8.1.11)**](methodology/canonicalization-differentials-at-security-gates.md)









