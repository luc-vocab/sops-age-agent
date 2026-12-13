# Review of the sops-age-agent plan

[PLAN.md](PLAN.md) and [SECURITY_FEATURES.md](SECURITY_FEATURES.md) disagree on how to import identities and whether remote activity can extend the idle deadline. The biggest architectural questions concern which keys each forwarded socket can use and how the unlock utility loads identities into the broker's private keyring.

The recommendations below are proposed defaults. They remain open for discussion.

## Decisions to make first

1. Should a forwarded socket have access to all unlocked keys or only explicitly selected keys?
2. Should other applications running under your desktop UID be prevented from using unlocked keys or performing control operations?
3. Is it acceptable to require root installation, dedicated service accounts and potentially SELinux policies?
4. Should desktop locking and suspend immediately revoke all unlocked keys?
5. Should GitHub Releases distribute an RPM?

## 1. Conflicting requirements

### GPG and age passphrase encryption

[PLAN.md:8](PLAN.md#L8) puts GPG decryption outside the agent and supplies a plaintext age identity through stdin. [SECURITY_FEATURES.md:65–85](SECURITY_FEATURES.md#L65-L85) requires the agent to prompt for passphrases, decrypt age-encrypted identity files and manage persistent encrypted storage.

**Recommendation.** Follow PLAN.md. Remove the agent's passphrase handling and persistent private-key storage requirements, including the corresponding [phase 2 milestone](SECURITY_FEATURES.md#L591-L592). Support this workflow.

```bash
gpg --decrypt highsec.age.gpg | sops-age-agent unlock highsec
```

Apply memory protections before reading stdin and verify that the supplied private key matches the registered public key.

The agent cannot determine from stdin alone whether GPG exited successfully. Decide whether validating the identity against its registered recipient is sufficient. If GPG success is required before activation, the pipeline needs a separate way to communicate that result.

### Remote renewal and idle timeout

[SECURITY_FEATURES.md:280](SECURITY_FEATURES.md#L280) allows successful requests to reset the idle timeout. [Invariant 3](SECURITY_FEATURES.md#L571) prohibits remote requests from extending authorization. Resetting an idle timeout can extend the effective authorization window.

**Recommendation.** Allow successful decryptions to reset only the idle deadline for the identity used. Keep the absolute deadline immutable. Failed requests must never reset either deadline, and expired authorizations must stay expired.

## 2. Security and architecture

### How does the unlock utility access the broker's keyring?

The [keyring requirements](SECURITY_FEATURES.md#L87-L103) call for an anonymous session keyring and controlled process inheritance. An unlock utility launched from a shell does not automatically possess the broker's anonymous session keyring. See the [Linux session keyring documentation](https://man7.org/linux/man-pages/man7/session-keyring.7.html).

**Recommendation.** Have the broker spawn a disposable import worker that inherits the keyring. Pass the input pipe's file descriptor over the local control socket using `SCM_RIGHTS`. The broker can pass the descriptor to the worker without reading the private key. Verify that the worker applies memory protections before reading and that failed imports leave no usable authorization.

### Can every forwarded socket use every unlocked key?

Suppose a socket is forwarded to a low-security VPS and the desktop user later unlocks `highsec` for an unrelated task. The current plan does not say what prevents that VPS from using `highsec`.

**Recommendation.** Give each forwarded socket an explicit recipient allowlist. For example, the following sockets could each authorize one recipient.

```text
$XDG_RUNTIME_DIR/sops-age-agent/lowsec.sock
$XDG_RUNTIME_DIR/sops-age-agent/medsec.sock
$XDG_RUNTIME_DIR/sops-age-agent/highsec.sock
```

The broker should enforce the scope independently of which keys are unlocked. Define how the broker identifies the originating socket without relying solely on a claim from the frontend.

### Can one worker access other unlocked identities?

If workers inherit a shared session keyring with possessor read access to every identity, a compromised worker could potentially retrieve other unlocked keys.

**Recommendation.** Consider per-identity isolation. At minimum, document whether worker compromise is assumed to expose every unlocked identity and test the chosen boundary.

### Which desktop applications are trusted?

[SECURITY_FEATURES.md:23](SECURITY_FEATURES.md#L23) treats other desktop applications as potentially hostile. Socket permissions of `0600` and UID verification alone cannot distinguish the user's shell from another process running under the same UID.

Decide separately whether same-UID applications may request decryptions and whether they may invoke control operations. Specify which service accounts, SELinux policies or equivalent controls are required, and whether installation requires root privileges. The specification [requires verified isolation](SECURITY_FEATURES.md#L74) while [leaving SELinux optional](SECURITY_FEATURES.md#L335-L343).

### When does a data encryption key count as released?

The [expiration requirements](SECURITY_FEATURES.md#L261-L268) call for discarding pending responses. The frontend may already have received and buffered the plaintext data encryption key (DEK) when authorization expires.

**Recommendation.** Define release as the broker handing the DEK to the frontend immediately after its final authorization check. Synchronize that handoff with manual revocation and expiry. Document that already released or buffered responses may arrive after expiration.

### Which SOPS secrets may the remote host decrypt?

The [upstream SOPS protocol](https://github.com/getsops/sops/blob/main/keyservice/keyservice.proto) supplies a recipient and ciphertext. It carries no filename, repository or deployment environment. A valid 32-byte result does not establish that the ciphertext came from an approved SOPS document.

**Recommendation.** Make the authorization scope explicit in PLAN.md. Use dedicated identities per security domain. If authorization must cover only specific encrypted DEKs, consider the [ciphertext hash allowlist](SECURITY_FEATURES.md#L369-L373) and define how it is maintained.

## 3. User-facing behavior

| Open question | Suggested default |
| --- | --- |
| Where are aliases stored? | `$XDG_CONFIG_HOME/sops-age-agent/config.toml` |
| Are aliases mandatory? | Require prior public-key registration. |
| Can multiple aliases reference one recipient? | Keep a one-to-one mapping initially. |
| Can stdin contain multiple identities? | Accept exactly one identity, allowing standard age comments and blank lines. |
| What happens if the wrong identity is supplied? | Reject it without changing existing authorization. |
| Are timeouts configurable per identity? | Allow per-identity settings with upper bounds. Start with 15 minutes absolute and 5 minutes idle. |
| What happens when unlocking an already unlocked key? | A successful explicit local re-unlock replaces the previous authorization. |
| Does locking remove public-key registration? | Keep registration and provide a separate unregister operation. |
| Does restarting the agent restore unlocked keys? | Never restore unlocked keys. |
| Should status include locked keys? | Show all aliases and both remaining lifetimes for unlocked keys. |
| Should the agent start automatically? | Start a systemd-managed service in the locked state. |
| What happens on desktop lock or suspend? | Prefer revoking all authorizations. Decide whether this must be guaranteed. |

### Proposed CLI

```bash
sops-age-agent register highsec age1...
sops-age-agent list
sops-age-agent status

gpg --decrypt highsec.age.gpg | sops-age-agent unlock highsec --ttl 15m --idle 5m

sops-age-agent lock highsec
sops-age-agent lock --all
sops-age-agent unregister highsec
```

## 4. SOPS compatibility

[PLAN.md:2](PLAN.md#L2) broadly promises SOPS key service compatibility. Document the [initial supported subset](SECURITY_FEATURES.md#L345-L367) explicitly.

- Support `Decrypt` only, using native age X25519 identities and ASCII-armored ciphertext.
- Require ordinary 32-byte SOPS data keys.
- Reject `Encrypt`, unsupported key types and unexpected payload lengths. Exclude rotation workflows that require encryption and Shamir-share workflows.
- Use Unix sockets only for the initial release.

The remote invocation for a forwarded `highsec` socket could look like this.

```bash
sops decrypt \
  --enable-local-keyservice=false \
  --keyservice unix:///run/user/1000/sops-age-agent/highsec.sock \
  secrets.yaml
```

Adjust the path for the remote user's runtime directory. [SOPS tries the local key service first by default](https://getsops.io/docs/usage/advanced/#using-sops-key-service). Disable it in integration tests so local keys cannot mask an agent failure. Verify that the same command fails after locking the identity.

## 5. CI, packaging and testing

[PLAN.md:19–21](PLAN.md#L19-L21) leaves several release decisions open.

- **Packaging.** Consider an RPM containing the binaries and systemd units, plus a standalone release archive.
- **Platforms.** Specify supported Fedora versions and CPU architectures.
- **Releases.** Decide whether version tags trigger publication and whether artifacts should be signed.
- **Ansible.** The [mandatory acceptance tests](SECURITY_FEATURES.md#L516-L524) include Ansible. Specify the intended integration or remove that requirement.
- **Linux integration tests.** Plan for a dedicated Fedora VM alongside ordinary GitHub Actions tests. Verify real keyrings, process isolation, suspend, clock changes and any required SELinux policy. Identify which tests gate a release.

Add regression tests for alias mismatches, selective locking, simultaneous unlocked identities, cross-socket authorization, and races between re-unlock and expiration. In particular, a stale timer from a previous authorization must never revoke its replacement.

## 6. First implementation milestone

The security specification calls for a multi-process service with kernel key management, sandboxing, independent supervision and desktop lifecycle integration. Validate the most consequential architectural assumptions with a small proof of concept before investing in the full CLI and packaging.

1. Import a disposable test identity through stdin into the private kernel keyring.
2. Retrieve it from an isolated disposable worker.
3. Verify that unrelated processes and the frontend cannot retrieve it.
4. Demonstrate expiration and selective revocation with two identities unlocked.
5. Decrypt a real SOPS document through the unmodified upstream CLI with the local key service disabled.

Use disposable test identities throughout this milestone. Keep the remaining security acceptance tests as release requirements.
