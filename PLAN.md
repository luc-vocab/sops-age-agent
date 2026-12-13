# Overview
We want to implement a SOPS agent, called `sops-age-agent` which will be compatible with the SOPS key service (https://getsops.io/docs/usage/advanced/#using-sops-key-service), in Rust.

# Usage
We will run `sops-age-agent` on a Fedora Linux desktop. On that desktop, we have some gnupg-encrypted age keys. We want to be able to load them into `sops-age-agent`, which will then make those keys available over the same mechanism as the existing SOPS key service: https://getsops.io/docs/usage/advanced/#using-sops-key-service.
`sops-age-agent` should have a socket the same way as the SOPS key service. We will forward that socket onto a remote host, and allow the remote host to decrypt some SOPS secrets using `sops-age-agent`.
When we decrypt age keys into `sops-age-agent`, there should be a time limit. We don't want to allow decrypting keys and holding on to them without a time limit.
The gnupg decryption is out of scope, we will use the gpg command line with our yubikey to decrypt those secrets and pipe them into `sops-age-agent`. Once decrypted with gpg, the age private keys will not have a passphrase.

We also want to be able to register public keys along with some aliases, like `lowsec`, `medsec`, `highsec`.
there should be a way to list which keys are currently unlocked and for how long, with the aliases.
there should be a way to lock / remove all private keys, or certain private keys only.

The socket will be forwarded to the remote host using ssh. No need to implement anything specific for that in `sops-age-agent`.

# Feature Details and questions/answers
- the forwarded socket should have access to all unlocked keys.
- other application running under my desktop UID should be allowed to access the unlocked keys.
- we don't want to require root install, dedicated user acounts, SElinux support.
- the desktop locking should not remove all unlocked keys. Just use the existing timeout.
- github should just distribute a linux binary, no RPM
- since we will use gnupg for decrypting age private keys, don't require a passphrase on the age keys.
- we don't want to have an idle timeout. Just use the timeout when we load the age key into the agent, don't extend it.
- Can every forwarded socket use every unlocked key? yes.
- Are aliases mandatory? yes
- Can multiple aliases reference one recipient? no
- no ansible integration required for this project, it will be done later.

in case there are still unanswered question, pick the most logical choice.

# Dependencies
install any software required using `sudo dnf`.

# CICD and regression tests
we should have ample regression tests verifying that the functionality is correct. Include end-to-end tests.
Use github actions that build the binary on github and make it available as a package.
the github actions should run the end to end tests.

# Security features
the security features described in @SECURITY_FEATURES.md should be implemented.
