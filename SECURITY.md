# Security Policy

This repository, `frdminc/sudo-secretspec`, is a temporary fork of
[SecretSpec](https://github.com/cachix/secretspec). Its changes are being
upstreamed, and the fork is expected to be retired in favor of upstream.

## Supported versions

Only the latest `-sudo` release of this fork is supported.

## Reporting a vulnerability

Do not open a public issue, discussion, or pull request for a suspected
vulnerability. Never include real secret values or credentials in a report.

- **Code this fork adds or changes**, including the broker, the
  `sudo-secretspec` CLI, and the fork's packaging (APT, Homebrew, and Nix): use
  this repository's
  [private vulnerability reporting](https://github.com/frdminc/sudo-secretspec/security/advisories/new).
- **Unchanged upstream code**: follow
  [upstream's security policy](https://github.com/cachix/secretspec/blob/main/SECURITY.md).
  It does not cover forks, so first reproduce the issue on an upstream release;
  if you cannot, report it here.

If you are not sure which applies, report it here privately.
