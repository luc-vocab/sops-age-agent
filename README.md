# sops-age-agent

Temporarily unlock classic age X25519 identities on an x86-64 Linux desktop
for SOPS decryption over a Unix socket. Only the public alias registry
survives a restart. All clients of the socket can use **every unlocked key**.

## Install and start

Unpack the Linux release archive. Install both executables together as
your desktop user. From a source checkout, first run the following on Fedora.

```sh
sudo dnf install cargo rust gcc protobuf-compiler
cargo build --workspace --release --locked
```

Use `bin=.` in an unpacked release or `bin=target/release` after building.

```sh
bin=target/release
install -Dm755 -t "$HOME/.local/bin" "$bin/sops-age-agent" "$bin/sops-age-worker"
install -Dm644 -t "$HOME/.config/systemd/user" sops-age-agent.service
systemctl --user daemon-reload
systemctl --user enable --now sops-age-agent.service
```

Alternatively run `sops-age-agent serve` in a terminal. Run commands as the
same unprivileged user with a private (0700) absolute `XDG_RUNTIME_DIR`.
The service must be running for all control commands. Linux keyrings, pidfds,
seccomp, procfs, close_range and enough locked memory are required. The
supplied unit requests 8 MiB per process. If unlock fails, inspect
`journalctl --user -u sops-age-agent` and `ulimit -Hl`. A restricted container
may lack required syscalls. The agent refuses root or capability-bearing
processes and has no fallback key store.

## Desktop commands

Register the canonical public recipient from your age key's public comment.
Use one unique alias per recipient. The registry is stored in
`$XDG_CONFIG_HOME/sops-age-agent/recipients` (default under `~/.config`).
Use 1–48 ASCII letters, digits, dots, underscores or hyphens, without a
leading hyphen. Up to 64 registrations are supported.

```sh
sops-age-agent register highsec age1...  # replace with the full public recipient
set -o pipefail
gpg --decrypt highsec.age.gpg | sops-age-agent unlock highsec --ttl 15m
sops-age-agent status
sops-age-agent list
sops-age-agent lock highsec
sops-age-agent lock --all
sops-age-agent unregister highsec
```

Keep the GPG-encrypted files private (0600 in a 0700 directory). GPG and
pinentry handle your YubiKey. The agent accepts one unencrypted identity in
a pipe, with optional blank lines and age comments, up to 8192 bytes. It
checks the derived recipient and cannot observe GPG's exit status. Inspect
the pipeline result and lock the alias if the upstream command failed.
Never put plaintext identities into arguments, variables or temporary files.

Unlock defaults to 15 minutes. Specify whole seconds (optional `s`), minutes
(`m`) or hours (`h`) from one second to 24 hours. Unlocking again replaces
the grant after successful validation. A wrong key leaves the current grant
alone. Status shows public recipients and remaining seconds rounded up.
Activity never renews the grant. Desktop lock and SSH disconnect leave the
timer running. Suspend counts towards expiry. Stopping the service clears
all grants. Logout may leave a lingering user service running. Lock explicitly
when finishing a deployment. Unregister also locks that alias.

## SSH forwarding

Create a private directory on the remote host and choose an unused socket
path. Replace the host and remote UID below. **Only forward agent.sock**.
Forwarding control.sock would expose local management operations.

```sh
ssh vps 'install -d -m700 /run/user/1000/sops-forward'
ssh -N -o ExitOnForwardFailure=yes \
  -R "/run/user/1000/sops-forward/agent.sock:$XDG_RUNTIME_DIR/sops-age-agent/agent.sock" vps
```

On the VPS, with SOPS v3.13.3 as tested in CI, run

```sh
sops decrypt --enable-local-keyservice=false \
  --keyservice unix:///run/user/1000/sops-forward/agent.sock secrets.yaml
```

Remove any stale remote socket after disconnect before reusing the path.
The server implements the [SOPS v3.10.2 protocol](https://github.com/getsops/sops/blob/v3.10.2/keyservice/keyservice.proto)
vendored in `keyservice.proto`. The v3.10.2 CLI itself failed Unix address
resolution in testing. Only Decrypt with ASCII-armored age ciphertext and
exactly 32 authenticated plaintext bytes is supported. Encrypt, rotations
requiring encryption, other key types and Shamir shares are rejected.

## Trust and implementation

- Treat every desktop application under this UID as a trusted control client.
  Both sockets require same-UID credentials and mode 0600 inside a 0700
  directory. The desktop account controls the installation, configuration
  and runtime paths. There is no security boundary against an account owner
  who can replace the binaries.
- The single-threaded Tonic frontend starts before the broker joins its
  anonymous session keyring. Seccomp denies filesystem opens, keyctl,
  process creation, signaling, ptrace and new connections. A connected Unix
  datagram pair carries only bounded requests, cancellations and replies.
  The broker rechecks recipient, size, authorization and deadlines.
- The CLI passes stdin by SCM_RIGHTS over the control socket. A disposable
  import worker validates the identity and installs a timed Linux user key.
  The session ring has possessor mask 0x0f000000 and each final identity
  0x0b000000. The broker verifies permissions and holds serials and
  CLOCK_BOOTTIME deadlines. Its kernel possession is trusted. It never
  reads identity payloads. Import times out after 120 seconds.
- A fresh synchronous worker reads only the assigned key, then installs a
  second seccomp filter denying further key access. Workers disable dumps,
  lock current and future mappings, use private DONTDUMP/WIPEONFORK scratch
  pages and zeroizing buffers. The age library parses the borrowed identity.
  Libraries and gRPC may make intermediate copies. Process exit and
  zeroization cannot guarantee physical RAM erasure. Use encrypted swap and
  consider disabling hibernation. Kernel keyrings are not HSMs.
- The broker serializes revocation and release. Kernel timeouts complement
  absolute BOOTTIME timerfds. Watchdog threads use pidfds to kill stalled
  workers. Parent-death signals and the systemd control group cover crashes.
  Frontend death stops the broker. Restart always starts locked. Wall-clock
  jumps can cause earlier kernel expiry.
- Release occurs when the broker sends a DEK to the frontend after the last
  authorization check. Scheduling delays and buffered responses preclude a
  hard real-time cutoff. Expiry cannot revoke a released DEK or plaintext.
  Clients can submit arbitrary age ciphertexts yielding 32 bytes. The wire
  protocol supplies no trusted document provenance. Use dedicated identities.
- Limits include 128 KiB gRPC input, 64 KiB ciphertext, four active workers,
  five seconds per decrypt, 32 broker requests per second, 64 MiB address
  space per worker and 384 MiB for the frontend. Resource limits reduce
  denial-of-service exposure. They cannot ensure availability.

## Verification

Use disposable keys. Install the test tools on Fedora and put SOPS v3.13.3
on PATH or set `SOPS` to its absolute path.

```sh
sudo dnf install age gnupg2 openssh-clients openssh-server python3-grpcio python3-protobuf rustfmt clippy cargo-deny busybox qemu-system-x86-core cpio
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace --locked
BIN=target/release python3 tests/e2e.py
BIN=target/release tests/clock-vm.sh
cargo audit
cargo deny check advisories bans sources
```

Install cargo-audit separately if unavailable from Fedora. The end-to-end
suite uses a private OpenSSH inetd session over pipes. The diskless QEMU
test changes the guest clock and enters ACPI S3. Set `KERNEL` to a readable
x86-64 kernel with ACPI sleep support if the running kernel image is
unavailable. GitHub Actions packages the tested binaries and user unit
on pushes and pull requests. Version tags beginning with `v` publish a
GitHub release. This project has not received an independent security audit.
