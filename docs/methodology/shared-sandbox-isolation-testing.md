# Shared Multi-Tenant Sandbox Isolation Testing

Source: [Trail of Bits, Escaping the Lean web editor's sandbox](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/), published 2026-12-22 (Claire Wang). Primary artifact: Lean's `live.lean-lang.org` web editor, whose per-session Bubblewrap sandbox omitted the `--unshare-ipc` flag, so concurrent sessions inherited the same IPC namespace and could read and modify each other's System V message queues.

!!! warning "Authorized testing only"
    This page tests isolation between sessions on shared sandboxed infrastructure. Verify the exact sandbox launcher flags and namespace behavior on the deployment in scope before claiming a cross-session read or write.

## Why this matters

Proof validation, code execution, and notebook-style products increasingly run untrusted user code in containers on shared hosts. The sandbox boundary is only as strong as the namespace flags the launcher actually passes. A single missing flag can turn per-session isolation into per-host sharing, and the vulnerable surface is the launcher config, not the sandboxed code.

## When to use this playbook

Use it when the target runs multiple tenants, users, or ephemeral sessions on shared sandboxed infrastructure:

- Browser- or API-driven sandboxes that spin a container per user or session (online editors, sandboxed notebook kernels, AI code-execution runners).
- Container runtimes that isolate only a subset of Linux namespaces.
- Products where one user's session state (IPC objects, sockets, temp dirs, shared files) should not be visible to another.

## Operator workflow

1. **Fingerprint the launcher.** Identify the sandbox mechanism (Bubblewrap, `firejail`, Docker/Podman, gVisor, E2B-style providers) and read the exact launcher script or CLI invocation. List every namespace flag the sandbox does and does not create.
2. **Build the namespace checklist.** For each of PID, network, IPC, mount, user, and cgroup namespaces, record whether the sandbox separates it. Compare against the product's stated isolation guarantees.
3. **Plant a canary in session A.** Create an IPC object (message queue, shared memory segment, unix socket) or temp artifact in one session with a distinctive key or name. Prefer inert markers (a fixed magic value) over live data.
4. **Probe from session B.** Open a second session and check visibility of the canary: list namespace objects (`/proc/sysvipc/msg`, `/proc/sysvipc/sem`, `/proc/sysvipc/shm`), open the socket, or read the temp file.
5. **Verify the differential.** A positive result is B reading, peeking, or modifying A's IPC object or temp artifact. Record the exact flags that were present and absent at launch.
6. **Classify the impact honestly.** Cross-session IPC access is a session-isolation failure. Escalation to host access or privilege elevation requires a separate sink (mount, device, setuid) and must not be inferred from IPC access alone.

## Lean web editor case study

The Lean web editor launches a per-session Bubblewrap sandbox containing a Lean language server. Its launch script omitted `--unshare-ipc`:

- Session A created a System V message queue with key `0x4c574d32` (decimal `1280789810`) and owner-only read/write permissions.
- Session B listed `/proc/sysvipc/msg`, saw the queue, and read the message ` INTERCEPT_OK .`
- The queue remained readable and writable from B despite A's owner-only permissions, because both sessions shared one IPC namespace.

The fix was adding `--unshare-ipc` to the Bubblewrap invocation, giving each sandbox its own IPC namespace. Trail of Bits demonstrated cross-session IPC access only, not host or elevated-privilege access.

## Verification boundaries

- Treat IPC visibility as an isolation failure only when the product claims per-session isolation.
- Do not claim sandbox escape to the host from IPC access alone.
- Test each namespace independently; a launcher that unshares PID but not IPC fails differently than one that unshares neither.
- When the launcher config is not readable (hosted sandboxes), use behavior-only probes: canary objects in A, visibility checks in B.

## Reporting

State the sandbox mechanism, the missing or present namespace flags, the canary object used, and the exact cross-session operation observed. Include the session-A and session-B evidence side by side.
