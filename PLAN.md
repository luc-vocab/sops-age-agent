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

# Dependencies
install any software required using `sudo dnf`.

# CICD and regression tests
we should have ample regression tests verifying that the functionality is correct.
Use github actions that build the binary on github and make it available as a package.

# Security features
the security features described in @SECURITY_FEATURES.md should be implemented.
