Below is a security implementation specification that you can pass directly to a coding agent. It consolidates our previous discussions into architectural requirements, security invariants, implementation constraints and acceptance tests.

The target is a **Linux-native, Rust-based, security-focused SOPS/age agent**, allowing a remote VPS to temporarily decrypt SOPS data keys through an SSH-forwarded Unix socket, without ever receiving the age private identity.

The central design principles are:

- Minimize the lifetime and exposure of plaintext private keys.
- Enforce authorization expiration independently of the network-facing application.
- Separate privileged cryptographic operations from untrusted protocol processing.
- Fail closed whenever a security invariant cannot be maintained.
- Use existing cryptographic libraries and Linux security primitives rather than inventing cryptography.

# SOPS/age Agent — Security Implementation Specification

## 1. Objective and threat model

Implement a Linux-native SOPS key service in Rust, supporting temporary remote decryption using locally stored age X25519 private identities.

Assume that:

- The remote VPS is potentially compromised.
- All incoming gRPC requests are untrusted.
- Other applications on the desktop are potentially hostile.
- The desktop kernel and privileged system administrator are trusted.
- The remote client may attempt to bypass authorization, extend its lifetime, submit malformed requests or exhaust resources.

The age private identity must never leave the desktop.

The remote client receives only decrypted SOPS data encryption keys (DEKs).

Expiration prevents new decryption operations but cannot revoke previously released DEKs or plaintext.

## 2. Process architecture

Separate the implementation into four components with distinct security responsibilities.

### gRPC frontend

- Implements the native SOPS key service protocol.
- Uses Tonic, Prost and Tokio.
- Handles untrusted requests, input validation and resource limits.
- Has no access to the private keyring or plaintext age identity.
- Communicates with the broker through a restricted local IPC channel.
- Never receives private identities or passphrases.

### Key broker

- Manages authorization state and private kernel keyrings.
- Controls the lifetime of decryption workers.
- Independently validates requests received from the frontend.
- Does not retain plaintext private identities in its userspace memory.
- Exposes only narrowly defined cryptographic operations.
- Enforces expiration and manual revocation.

### Disposable cryptographic worker

- Performs exactly one decryption operation before exiting.
- Retrieves the age identity directly from the kernel keyring.
- Uses the native Rust `age` library.
- Uses synchronous, preferably single-threaded execution.
- Does not depend on Tokio, Tonic or other network-facing libraries.
- Returns only the decrypted DEK.
- Terminates on success or failure.

### Local unlock utility

- Prompts locally for the identity passphrase.
- Decrypts the passphrase-protected age identity.
- Loads the identity into the dedicated kernel keyring.
- Configures the key's expiration and permissions.
- Discards sensitive buffers and terminates immediately.
- Is never exposed to the remote client.

Process isolation must be enforced using separate credentials, mandatory access controls or an equivalent verified OS security boundary. Merely using separate processes is insufficient.

## 3. Persistent key storage

- Store age identities in passphrase-encrypted age files.
- Use the existing age passphrase-encryption mechanism.
- Never implement custom encryption algorithms or password-based key derivation.
- Restrict identity files to mode `0600`.
- Restrict containing directories to mode `0700`.
- Use dedicated age identities for SOPS.
- Support separate identities and authorization scopes for different environments.
- Never persist an unlocked identity to disk.

## 4. Linux kernel keyring storage

Use the Linux kernel key retention service to store unlocked identities between decryption operations.

Requirements:

- Use the `user` key type.
- Use a dedicated anonymous session keyring.
- Never use the general user or user-session keyring.
- Ensure the gRPC frontend does not possess the private keyring.
- Establish keyring membership through controlled process inheritance.
- Do not expose keyring membership to unrelated child processes.
- Retrieve identities only when needed by disposable workers.
- Do not cache parsed identities across requests.
- Configure a kernel-enforced expiration with `KEYCTL_SET_TIMEOUT`.
- Treat missing, expired, revoked or inaccessible keys as authorization failures.
- Do not automatically reload an expired identity.

### Key permissions

After loading the identity and configuring its timeout, restrict its permission mask to:

`0x0B000000`

This grants the possessor only:

- `KEY_POS_VIEW`
- `KEY_POS_READ`
- `KEY_POS_SEARCH`

Do not grant:

- `WRITE`
- `LINK`
- `SETATTR`
- User, group or other permissions

This prevents ordinary key modification, relinking and TTL extension through the keyring API.

Restrict the containing keyring's permissions independently.

The implementation must verify the effective permissions after configuration. The frontend must never inherit the private keyring.

Manual revocation must remain possible through a trusted local control path, using invalidation or another explicitly authorized mechanism.

## 5. Sensitive memory management

Apply memory protections before requesting a passphrase or retrieving a private identity.

### Zeroization

Use:

- `zeroize::Zeroizing`
- `zeroize::Zeroize`
- `secrecy::SecretBox`
- `secrecy::SecretString`

Requirements:

- Minimize the number of copies of sensitive values.
- Prefer borrowed slices over owned strings.
- Avoid unnecessary cloning and serialization.
- Zeroize passphrases, private identities, intermediate buffers and DEKs wherever ownership permits.
- Do not derive `Debug`, `Display` or unrestricted serialization implementations for secret-containing structures.
- Audit dependencies for sensitive-memory handling.
- Do not assume that Rust ownership alone guarantees secure erasure.

Zeroization is defense in depth. Disposable process termination remains a primary mechanism for removing userspace key copies.

### Memory locking

Use:

`mlockall(MCL_CURRENT | MCL_FUTURE)`

for processes handling plaintext private identities.

Requirements:

- Configure an appropriate `RLIMIT_MEMLOCK`.
- Verify that memory locking succeeds before loading secrets.
- Fail closed if memory locking is required but unavailable.
- Do not silently downgrade to pageable secret storage.
- Bound memory allocations to avoid exhausting locked memory.

### Process inspection and dumps

Apply:

- `prctl(PR_SET_DUMPABLE, 0)`
- `RLIMIT_CORE = 0`
- `MADV_DONTDUMP` for suitable dedicated mappings.
- `MADV_WIPEONFORK` where compatible with the allocation strategy.

Reapply and verify relevant protections after executing a new worker, because some process attributes are reset by `execve()`.

Do not expose sensitive allocations to debuggers, diagnostic endpoints, crash reporting or profiling tools.

### Forbidden secret storage locations

Never store plaintext identities or passphrases in:

- Environment variables.
- Command-line arguments.
- Shell variables.
- Temporary files.
- Unprotected shared memory.
- Logs or tracing events.
- Crash reports.
- Persistent caches.

Encrypted swap and disabled hibernation are recommended host-level protections.

## 6. Authorization and TTL enforcement

Authorization must be temporary, local and non-renewable by remote clients.

Default policy:

- Absolute TTL: 15 minutes.
- Idle timeout: 5 minutes.
- Remote unlock: disabled.
- Remote renewal: disabled.
- Remote extension: disabled.
- Automatic re-unlock: disabled.

Calculate effective expiration as the earliest of:

- Absolute authorization deadline.
- Idle deadline.
- Explicit local revocation.

An expired authorization must never be revived by a new request.

### Layer 1: kernel key expiration

Configure `KEYCTL_SET_TIMEOUT` on the private identity.

Remove `SETATTR` permission after configuration.

Kernel expiration provides an independent restriction on subsequent key retrieval.

Linux keyring expiration uses the realtime clock. It must not be the sole expiration mechanism.

### Layer 2: suspend-aware absolute deadline

Use `CLOCK_BOOTTIME` for application authorization deadlines.

Do not use the wall clock or ordinary monotonic clocks as the sole authorization clock.

`CLOCK_BOOTTIME` includes suspended time and is not affected by ordinary wall-clock adjustments.

Check the authorization deadline:

- Before accepting a request.
- Before launching a worker.
- Before retrieving the identity.
- After completing decryption.
- Immediately before releasing the DEK.

Clock failures must result in denial.

### Layer 3: independent watchdog

Implement an independent watchdog using:

- `timerfd_create(CLOCK_BOOTTIME, ...)`
- Absolute timer deadlines.
- `pidfd_open()`
- `pidfd_send_signal(..., SIGKILL, ...)`

The watchdog must operate independently of the frontend's asynchronous runtime.

On expiration:

- Stop accepting new decryption operations.
- Invalidate authorization.
- Invalidate the kernel key where permitted.
- Terminate all secret-handling workers.
- Discard pending responses.
- Prevent automatic worker restart under the expired authorization.

Use process file descriptors rather than numeric PIDs wherever practical.

Use systemd cgroup supervision or equivalent lifecycle controls to ensure no secret-handling process survives unexpectedly.

### Layer 4: request-level authorization

Every request must be independently authorized.

Do not treat an established gRPC or SSH connection as permanent authorization.

Successful requests may reset the idle deadline, but must never extend the absolute deadline.

Synchronize authorization checks, idle timeout updates and revocation to prevent concurrency races.

### Additional revocation events

Support local manual locking.

Where feasible, revoke authorization on:

- Desktop session lock.
- System suspend.
- Logout.
- Supervisor failure.
- Termination of the associated deployment session.

Document which events are guaranteed and which depend on desktop integration.

## 7. Process sandboxing

Apply least privilege to every component.

### Cryptographic worker

The worker must:

- Run without root privileges.
- Have no unnecessary Linux capabilities.
- Enable `PR_SET_NO_NEW_PRIVS`.
- Use a restrictive seccomp allowlist.
- Have no network access.
- Have no unnecessary filesystem access.
- Inherit only explicitly required file descriptors.
- Be unable to start additional programs or processes after initialization.
- Be unable to modify keyring permissions or extend key expiration.
- Have bounded execution time and memory consumption.

After retrieving the private identity, further restrict keyring access where practical.

Install sandbox restrictions in stages if initialization requires additional syscalls.

Do not grant broad privileges merely to make memory locking or sandbox setup easier.

### Frontend

The frontend must:

- Have no private keyring access.
- Have no access to encrypted identity files unless explicitly necessary.
- Have no ability to invoke the unlock utility.
- Have no ability to change authorization deadlines.
- Have no access to worker memory.
- Have no ability to signal or debug protected processes.
- Have no unnecessary outbound network access.

### Mandatory access control

Support optional SELinux or equivalent policy enforcement.

Use separate security domains for the frontend, broker, unlock utility and cryptographic worker.

Grant keyring-read permission only to components that require it.

Do not claim same-UID isolation without verifying the actual process, filesystem, IPC and keyring security boundaries.

## 8. SOPS protocol restrictions

Implement the upstream SOPS `KeyService` gRPC protocol.

Vendor a pinned version of `keyservice.proto`.

Generate Rust bindings using Prost and Tonic.

For the initial implementation:

- Support only `Decrypt`.
- Reject `Encrypt` with `PERMISSION_DENIED`.
- Support only native age X25519 identities.
- Reject unsupported key types.
- Reject missing or unknown recipients.
- Match the requested recipient against locally authorized identities.
- Use the native Rust age implementation for authenticated decryption.
- Accept the ASCII-armored ciphertext format used by SOPS.
- Do not expose generic arbitrary-length plaintext decryption.

For ordinary SOPS documents, require the decrypted payload to be exactly 32 bytes.

Explicitly reject SOPS key-group and Shamir-share payloads until their formats are intentionally supported and tested.

Recipient validation does not establish that a ciphertext originated from an approved SOPS file.

Use dedicated identities to restrict the scope of the resulting decryption oracle.

Optional stronger authorization may include allowlisting hashes of approved encrypted DEK payloads.

## 9. Transport and IPC security

Use Unix domain sockets exclusively by default.

Requirements:

- Socket directories: mode `0700`, or explicitly restricted cross-account access.
- Socket permissions: mode `0600`, unless a narrower dedicated group policy is required.
- Set `umask(0077)` before creating sensitive resources.
- Use securely created runtime directories.
- Prevent socket path substitution and symlink attacks.
- Verify local peer credentials using `SO_PEERCRED` where appropriate.
- Use bounded and strictly validated internal IPC messages.
- Do not expose control operations through the decryption socket.

Remote access must use SSH Unix socket forwarding.

Do not expose the unauthenticated SOPS gRPC service on a public TCP listener.

Keep separate local control and remote decryption interfaces.

The local control interface may support:

- Unlock.
- Lock.
- Status.

Only the decryption interface may be forwarded over SSH.

## 10. Resource exhaustion protection

Treat all ciphertext and protocol fields as attacker-controlled.

Enforce:

- Maximum gRPC message size.
- Maximum ciphertext size.
- Maximum decrypted payload size.
- Maximum concurrent requests.
- Maximum concurrent workers.
- Bounded request queues.
- Per-request execution deadlines.
- Request rate limits.
- Optional per-authorization decryption quotas.
- Bounded worker output.
- Bounded memory and CPU consumption.

Suggested initial limits:

- Ciphertext: 64 KiB.
- gRPC message: 128 KiB.
- Decrypted payload: exactly 32 bytes.
- Concurrent workers: 4.
- Per-worker deadline: 5 seconds.

These are initial configurable engineering defaults, not cryptographic requirements.

Reject excessive requests instead of creating unbounded queues or allocating unbounded memory.

Cancellation of a frontend request must not leave an orphaned secret-handling worker.

## 11. Logging and audit

Log security-relevant events:

- Successful local unlock.
- Failed unlock.
- Authorization expiration.
- Manual revocation.
- Accepted and rejected decryption requests.
- Worker startup and termination.
- Resource limit violations.
- Sandbox initialization failures.

Never log:

- Private identities.
- Passphrases.
- Plaintext DEKs.
- Decrypted file contents.
- Full request or response bodies.
- Sensitive memory buffers.

Avoid returning detailed internal cryptographic errors to the remote client.

Use structured logs with explicit field allowlists.

## 12. Rust implementation requirements

Recommended dependencies:

- `age`: cryptographic operations.
- `zeroize`: explicit sensitive-buffer cleanup.
- `secrecy`: secret-containing types.
- `rustix`: Linux system calls.
- `libc`: additional Linux interfaces where needed.
- `tonic`: gRPC frontend.
- `prost`: protobuf messages.
- `tokio`: frontend asynchronous runtime.
- `rpassword`: local passphrase input.
- `clap`: CLI.
- `tracing`: structured logging.

Engineering requirements:

- Minimize dependencies in secret-handling binaries.
- Keep network-facing dependencies out of the cryptographic worker.
- Minimize `unsafe` code.
- Document and audit every necessary `unsafe` block.
- Prefer safe syscall wrappers.
- Use RAII for sensitive buffers, file descriptors and OS resources.
- Do not assume destructors execute during forced termination.
- Avoid panics in normal request processing.
- Pin dependencies and commit `Cargo.lock`.
- Audit dependency vulnerabilities using `cargo audit` and `cargo deny`.
- Disable unnecessary dependency features.
- Use reproducible builds where practical.
- Run formatting, Clippy, tests and security checks in CI.

## 13. Failure behavior

The agent must fail closed.

Reject decryption when:

- Authorization state is missing or ambiguous.
- The authorization deadline has elapsed.
- A required clock operation fails.
- Kernel key retrieval fails.
- Keyring permissions are incorrect.
- Required memory protections cannot be enabled.
- Required sandbox protections cannot be installed.
- The requested recipient is unauthorized.
- The ciphertext is malformed.
- The decrypted payload has an unexpected length.
- The watchdog or trusted broker is unavailable.

Do not introduce insecure automatic fallback mechanisms.

Do not fall back to plaintext identity files, environment variables, other identities or unrestricted decryption.

## 14. Mandatory security acceptance tests

### Interoperability

- Decrypt real SOPS documents using the unmodified upstream SOPS CLI.
- Test SSH-forwarded Unix socket operation.
- Test repeated decryptions during one authorization.
- Verify Ansible integration.

### Authorization

- Reject all requests while locked.
- Reject requests after absolute expiration.
- Reject requests after idle expiration.
- Verify that continuous activity cannot extend the absolute TTL.
- Verify that expired authorization cannot be revived.
- Test concurrent requests at the expiration boundary.
- Verify that manual locking terminates pending operations.
- Verify expiration after desktop suspend.
- Test forward and backward wall-clock changes.

### Keyring isolation

- Verify that unrelated same-UID processes cannot directly retrieve the key.
- Verify that the frontend cannot retrieve the key.
- Verify that the frontend does not inherit the private keyring.
- Verify that key permissions prevent TTL extension.
- Verify that key permissions prevent relinking and modification.
- Verify that expiration prevents subsequent retrieval.

### Memory and lifecycle

- Verify memory locking.
- Verify process dump restrictions.
- Verify that identities never appear in arguments, environment variables or logs.
- Verify that workers terminate after every request.
- Verify that forced expiration terminates all workers.
- Verify that frontend, broker and watchdog crashes cannot leave unauthorized workers running.
- Verify that no automatic restart restores expired authorization.

### Adversarial input

- Fuzz protobuf and IPC message parsing.
- Test malformed age ciphertext.
- Test unsupported key types.
- Test unauthorized recipients.
- Test oversized requests.
- Test excessive concurrency.
- Test cancellation and disconnect behavior.
- Verify that encryption operations are rejected.

## 15. Non-negotiable security invariants

1. The private age identity never leaves the desktop.
2. The network-facing frontend cannot retrieve the private identity.
3. No remote request can unlock or extend authorization.
4. The absolute deadline cannot be extended by activity.
5. The private identity is not retained in userspace between decryption requests.
6. Each cryptographic worker performs only one operation.
7. Secret-handling workers are terminated upon authorization expiration.
8. Required security protections fail closed.
9. No private identity or passphrase is logged or persistently stored in plaintext.
10. Previously released DEKs are explicitly outside the revocation guarantee.
11. No security property may rely exclusively on a userspace timer, garbage collection, Rust ownership or zeroization.
12. Security claims must be supported by integration tests against the actual Linux enforcement mechanisms.

## **Architecture at a glance**

## **Implementation priorities**

I would instruct the coding agent to implement the project incrementally, rather than introducing all the security mechanisms simultaneously.

| Phase | Deliverable                                                  |
| ----- | ------------------------------------------------------------ |
| 1     | Minimal Rust SOPS gRPC interoperability                      |
| 2     | Passphrase-protected identities and kernel keyring storage   |
| 3     | Possessor-only permissions and isolated process architecture |
| 4     | Disposable workers and sensitive memory protection           |
| 5     | Kernel TTL, BOOTTIME deadlines and independent watchdog      |
| 6     | Seccomp, privilege separation and resource limits            |
| 7     | Adversarial tests, fuzzing and security review               |
| 8     | Systemd, SSH and Ansible integration                         |

Do not use production private keys during development of the early phases.

## **Reference documentation for the coding agent**

| Reference                                                                                                             | Purpose                             |
| --------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| [SOPS keyservice.proto](https://github.com/getsops/sops/blob/main/keyservice/keyservice.proto?utm_source=chatgpt.com) | Wire protocol                       |
| [SOPS age backend](https://github.com/getsops/sops/blob/main/age/keysource.go?utm_source=chatgpt.com)                 | Reference interoperability          |
| [Rust age](https://docs.rs/age/latest/age/?utm_source=chatgpt.com)                                                    | Cryptographic implementation        |
| [Linux kernel keyrings](https://docs.kernel.org/security/keys/core.html?utm_source=chatgpt.com)                       | Key storage and access control      |
| [keyrings(7)](https://man7.org/linux/man-pages/man7/keyrings.7.html?utm_source=chatgpt.com)                           | Permission and possession semantics |
| [KEYCTL_SET_TIMEOUT](https://man7.org/linux/man-pages/man2/KEYCTL_SET_TIMEOUT.2const.html?utm_source=chatgpt.com)     | Kernel expiration                   |
| [timerfd_create(2)](https://man7.org/linux/man-pages/man2/timerfd_create.2.html?utm_source=chatgpt.com)               | Independent watchdog                |
| [pidfd_send_signal(2)](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html?utm_source=chatgpt.com)         | Race-resistant process termination  |
| [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html?utm_source=chatgpt.com)                             | Worker sandboxing                   |
| [zeroize](https://docs.rs/zeroize/latest/zeroize/?utm_source=chatgpt.com)                                             | Sensitive memory erasure            |

## **Important limitations to retain**

There are four things I would explicitly remind the coding agent not to overpromise:

- **Kernel keyrings are not HSMs.** The age private key remains exportable by an authorized worker.
- **Process termination is not physical RAM erasure.** It removes normal access to the address space, but does not guarantee that all physical memory remnants disappear.
- **Expiration is not retroactive.** A compromised VPS can retain DEKs obtained during the authorization window.
- **TTL enforcement is not a hard real-time guarantee.** Scheduling delays and already-buffered responses must be considered when defining expiration semantics.

The upstream SOPS implementation uses ASCII-armored age ciphertext for its encrypted data keys, and Linux keyring expiration and permissions provide the kernel mechanisms described above.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://github.com\&sz=32)

GitHub+3



This specification is a proposed security architecture, not an implemented or audited design. The default timeouts, resource limits and process decomposition are engineering choices that can be adjusted as implementation and testing progress.

**The most important instruction to the coding agent is to prioritize enforceable security boundaries over security-looking features.** Process isolation, restricted keyring possession, independent expiration and a minimal cryptographic worker are the foundation; zeroization, memory locking and sandboxing reinforce them.