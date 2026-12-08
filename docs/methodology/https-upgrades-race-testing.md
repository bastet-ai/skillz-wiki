# HTTPS-Upgrades Race Testing

**Date**: 2026-12-08

**Sources**: PortSwigger Research, *Racing past HTTPS-First* (Gareth Heyes, December 8, 2026)

**Status**: Durable offensive operator workflow

## Overview

Since Chrome 154, "Always Use Secure Connections" is on by default. Chrome upgrades every `http://` navigation to `https://`. If that fails, it shows an "ask before HTTP" warning instead of quietly falling back. That breaks the official solution to the CORS vulnerability with trusted insecure protocols lab, which needs the victim to load an XSS on an HTTP-only subdomain.

The bug is a mismatch between two checks in Chrome's HTTPS-Upgrades code. The interceptor (`HttpsUpgradesInterceptor::MaybeCreateLoaderOnHstsQueryCompleted`) decides whether to upgrade by checking whether the controller's **pending entry** is a back/forward navigation. The throttle (`HttpsUpgradesNavigationThrottle::WillStartRequest`) decides whether to show the warning by checking whether **this navigation** is back/forward. A pending entry is shared by every frame in the tab and can belong to a different navigation. The URL checked against `has_failed_upgrade` is the URL being requested, not the pending entry's URL.

## The bypass

The bypass needs:

1. A tab where `http://stock.LAB/?...XSS...` has already failed an upgrade. That just takes one blocked navigation to it.
2. A back/forward pending entry belonging to some other frame in that tab, e.g. an iframe doing `history.back()`.
3. An ordinary (link/script) main-frame navigation to the same `http://stock.LAB/?...XSS...` URL that reaches the interceptor while (2) is still pending.

In that state the interceptor skips the upgrade. The throttle sees a non-back/forward navigation and lets it through. Since there was no upgrade, there is no fallback redirect, so `WillRedirectRequest` never shows the warning either. The navigation loads over plain HTTP.

The race window is wide. The interceptor's check runs after an async HSTS lookup (a Mojo round trip). The iframe's back navigation stays pending for a full network round trip to the exploit server (~70 ms from the victim). In practice the very first attempt won.

## The full exploit

The exploit works as follows: `window.open(xss)` opens a popup to the stock XSS. Chrome blocks it, but records that this URL failed to upgrade in the popup's tab. After three seconds, the exploit page navigates the popup back to `/exploit?race`, so your script runs in that tab again. The popup loads an iframe and, once the page has loaded, navigates the iframe to a second URL. This gives the iframe a history entry to go back to. The popup then navigates itself to the XSS URL and immediately calls `history.back()` in the iframe. Chrome sees a pending back navigation for a URL that already failed, skips the HTTPS upgrade, and loads the stock page over HTTP. The XSS makes a credentialed request to `/accountDetails`. Because `http://stock.YOUR-LAB-ID.web-security-academy.net` is a trusted origin, it can read the response and send it to your exploit server's log.

## Impact beyond the lab

This bypass is not specific to the lab. Any page that can open (or already controls) a top-level browsing context can make Chrome load an arbitrary `http://` URL on port 80 without the HTTPS upgrade and without the "ask before HTTP" warning. The only setup is one blocked navigation to that URL in the same tab. That reopens the downgrade attacks HTTPS-First is meant to prevent: a network attacker can tamper with the HTTP response, and an HTTP-only origin regains a top-level context.

The fix is straightforward: the interceptor should check the navigation's own transition type, just as the throttle does, instead of `GetController().GetPendingEntry()`. A pending entry is shared by every frame in the tab and can belong to a different navigation.

## Operator rules

- **Pending-entry vs navigation-transition mismatch is a reusable fingerprint.** Any browser-side security gate that reads a shared per-tab state object (pending entry, history stack, navigation controller) instead of the current navigation's own transition type is a candidate for the same race. Grep for `GetPendingEntry`, `GetController()`, `GetPageTransition`, and similar shared-state reads in browser source or in any framework that tracks navigation state.
- **One blocked navigation is the setup cost.** The bypass needs a single failed upgrade to the target URL in the same tab. For an authorized lab or engagement, that is a cheap precondition: load the target over HTTP once, then race the upgrade.
- **The race window is an async round trip.** The interceptor's check runs after an async HSTS lookup (a Mojo round trip). The iframe's back navigation stays pending for a full network round trip. The window is tens of milliseconds and wide enough that the first attempt usually wins.
- **The downgrade attack is the real impact.** The bypass reopens the plain-HTTP top-level navigation that HTTPS-First was designed to close. A network attacker can tamper with the HTTP response, and an HTTP-only origin regains a top-level context. For bug hunters, this is a reminder that "the browser upgrades to HTTPS" is not a guarantee of HTTPS delivery.
- **The fix is a one-line change.** The interceptor should check the navigation's own transition type, just as the throttle does. This is a good example of a security gate that fails open because of a shared-state read, not because of a missing check.

## References

- PortSwigger Research: [Racing past HTTPS-First](https://portswigger.net/research/racing-past-https-first) (Gareth Heyes, December 8, 2026)
- PortSwigger: [CORS vulnerability with trusted insecure protocols](https://portswigger.net/web-security/cross-origin-resource-sharing-misconfiguration)
