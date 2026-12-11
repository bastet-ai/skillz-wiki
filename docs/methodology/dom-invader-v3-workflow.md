# DOM Invader v3 Workflow

PortSwigger Research, Gareth Heyes, 2026-12-11 (feed sha 9f0f9e63-class, head of PortSwigger Research RSS). DOM Invader v3 ships in Burp 2026.12.1 and replaces the original extension in Burp's browser. It is written in TypeScript, keeps every original feature (DOM sources and sinks, web messages, prototype pollution sources and gadgets), and adds new scans, memory search, CSP/Trusted Types verdicts, and a command API for AI agents.

## What v3 adds over the original

- Confirmation: opens the finding's exploit in a background tab and waits for the payload to run. The payload alert carries a run-unique number, so a confirmation cannot come from anything else. Findings are marked Confirmed, Not confirmed (may need a click, or the value is encoded or blocked), or Can't confirm.
- Defences verdict: every sink that can lead to script gets a verdict on what the frame's CSP and Trusted Types do to the canary: Not blocked, Restricted (possible with more work), Blocked (for example eval without unsafe-eval). Hover for reasons. The policy comes from response headers and tags; DOM Invader also records every violation the browser actually reports, and a sink blocked by the browser flips the verdict to Blocked (seen).
- Request sinks: URL parameters that choose where the page sends its API requests are flagged without the debugger: fetch, XMLHttpRequest, WebSocket, EventSource, navigator.sendBeacon, and the base URL of new URL(path, base). Each comes with a note on what to do next.
- Newer HTML sinks: setHTMLUnsafe on elements and shadow roots, a shadow root's own innerHTML, and srcdoc set through setAttribute. Newer URL sinks: object.data, embed.src, base.href.
- URL parameters: possible flows (the page's own URL parameters reaching sinks on a normal load, listed as possible flows, reloaded with the parameter set to the canary), and Scan URL parameters (tests every parameter at once, hidden frames, one parameter per frame; covers query and hash parameters plus URLSearchParams-requested parameters not present). Interesting sinks only (on by default) reports a parameter only where it reaches a script-capable sink or a URL with the parameter at the start. Follow the canary with '"<>\\: each parameter sent as canary, characters, canary; DOM Invader reports what became of each character (As it is / Encoded / Removed). The backslash comes last on purpose: a page that escapes quotes but forgets backslashes shows \\' escaped and \\ as it is, which is exactly the case where \\' can be turned into \\\\' to break out of a JavaScript string.
- Gadgets: three kinds in one Gadgets section at the top of the DOM tab. Prototype pollution sources and gadgets (eight built-in techniques plus custom templates such as x[__proto__][property]=value or config={"__proto__":{"property":"value"}}, tried in query string and hash, used by the gadget scan and exploits). DOM clobbering (only records which undefined globals the page reads, then clobbers them in hidden frames a few at a time; for each one that reaches a sink, Markup gives the element to inject). HTML attributes (new): records every attribute name the page reads and every attribute it looks for in a selector, then loads the page in hidden frames with those attributes set to the canary; where a selector finds nothing, it plants an element that matches; for each attribute that reaches a sink, Markup gives the element to inject, including the classes and attributes the selector needed and any prefix or suffix the selector checks for.
- JSON and XML: with Record JSON and XML on, the Data tab lists the JSON and XML the page reads (JSON.parse, Response.json(), DOMParser, responseXML), every property path with its type and a sample. Two ways to test: Scan (reloads the page in hidden frames, canary added to one property at a time, at the end of the value in one frame and the start in another, because a URL sink only matters when you control the start; the Sinks reached column shows the result) and Instrument (appends the canary to the chosen properties on every page of the site from the next load, following the data everywhere the application uses it).
- Memory tab: finds URLs the page holds in JavaScript memory (API endpoints, sockets, routes that may never appear in the DOM or the network log). Reads every live object's strings, the variables in the page's closures, and its scripts. Finds absolute URLs and relative paths resolved against the page, grouped by host. Find in memory searches the same places for the canary and shows where a value from a source went, even if it never reached a sink: into application state, a cache, a closure.
- Web messages: intercepted on more channels (BroadcastChannel, MessagePort from MessageChannel or a SharedWorker's port, dedicated workers, the page's service worker). Analyzed like window messages: the canary is injected, the sinks it reaches are found, and you can edit and resend them. Origin spoofing shows each listener a fake origin. All listeners uses the debugger to list every message listener on the window and on each channel, with its script and line, and flags the ones DOM Invader cannot intercept.
- Chrome debugger: where a page script cannot do something, DOM Invader can use Chrome's debugger as DevTools does: stack traces open each frame in the Sources panel, map to original sources through the page's source maps, break here pauses the page at a frame next time that line runs (even on a single-line minified bundle). For a finding from one of the hidden scan frames, it pauses in a scan frame instead. Three modes keep the debugger attached: Instrument workers (reports sinks inside the page's workers), Find the canary in requests (reports requests carrying the canary in their URL, body, or headers, which finds client-side path traversal), Fire real events (sends real, trusted clicks and key presses, for pages that ignore synthetic ones).
- One set of controls for every scan: parameter, prototype pollution, DOM clobbering, HTML attribute scans, and data scans all load the page again in hidden frames. Settings under the popup's Attacks section: Requests per second (5 by default, lower it for sites that rate-limit or block bursts), Removing Content-Security-Policy and X-Frame-Options (so the frames load on pages that refuse to be framed; the headers are only removed while a scan is on, and the popup says when they are being removed). The hidden frames are hidden from the page itself: they sit in a closed shadow root the page cannot see into, so a session recorder or an analytics script cannot copy, record, or interfere with them.

## Agent-driven workflow

Everything in the post can be done by an AI agent through the same command API the popup and panel use. An agent connects over the Chrome DevTools Protocol. The API tells it what to do: tasks.list gives the jobs DOM Invader does (DOM XSS, scanning URL parameters, prototype pollution, DOM clobbering, HTML attribute gadgets, web messages, JSON and XML, memory, and reading the code behind a finding). tasks.get gives a job's playbook: the settings it needs and the steps in order. Findings come with nextSteps: the commands that act on each one, best first.

```js
const api = (command, params) => worker.evaluate((c, p) => self.domInvader.call(c, p), command, params);
await api('settings.forTask', {task: 'dom-xss'});
await page.goto('https://target.example/?q=burpdomxss');
const [{tabId}] = await api('tabs.list', {url: page.url()});
await api('findings.wait', {tabId, until: 'complete'});
const {findings} = await api('findings.list', {tabId, interesting: true});
await api('findings.confirm', {tabId, findingId: findings[0].findingId});
```

An agent can also pause the page at a finding and read the code and variables there, without DevTools, to work out how to exploit it.

## Operator rules

- Treat URL parameters as state-changing input, not just display input: a parameter that chooses where the page sends its API requests is as dangerous as one that reaches innerHTML. Point it at your own server and you control the responses the page trusts, often well away from where any WAF is looking.
- Scan every parameter, not just the obvious ones: hidden frames with one parameter per frame cover query and hash parameters plus URLSearchParams-requested parameters that are not present.
- Follow the canary with '"<>\\: a page that escapes quotes but forgets backslashes is the case where \\' can be turned into \\\\' to break out of a JavaScript string.
- Prototype pollution gadgets: add your own techniques alongside the eight built in; they are tried in the query string and the hash and used by the gadget scan and exploits.
- HTML attribute gadgets: when HTML injection is sanitised (DOMPurify keeps data-* attributes) or cannot run script under CSP, you still control those attributes; they are script gadgets.
- JSON and XML data: a URL sink only matters when you control the start of the value, so scan with the canary at the start and at the end in separate frames.
- Memory tab: find URLs the page holds in JavaScript memory that never appear in the DOM or the network log; Find in memory shows where a value from a source went even if it never reached a sink.
- Web messages: intercept on BroadcastChannel, MessagePort, dedicated workers, and the service worker; origin spoofing shows each listener a fake origin; All listeners lists every message listener with its script and line.
- Hidden frames: set Requests per second low for rate-limited sites; CSP and X-Frame-Options are removed only while a scan is on, and the popup says when they are.
- Agent-driven: use settings.forTask to get the playbook, findings.list with interesting: true, findings.confirm to verify, and nextSteps for the commands that act on each finding. Burp AT shows the pattern: ask the question, and the agent works out how to use DOM Invader to answer it.

## Real-world bug pattern

While testing DOM Invader, the author found DOM XSS on two domains belonging to a well-known car manufacturer. It spotted the canary reaching innerHTML from a URL parameter, then uncovered something interesting: the parameter controlled where the site loaded its JSON files from. Pointing it at the author's own server let them inject malicious JSON, execute JavaScript, and bypass the WAF completely.

## References

- PortSwigger Research, DOM Invader v3 (2026-12-11): https://portswigger.net/research/dom-invader-v3
- DOM Invader test cases: https://portswigger.net/research/dom-invader-test-cases (linked from the post)
- Prototype pollution test cases: linked from the post
