# Security policy

mbedtls-clu creates and manages private keys and certificates, so security
problems in it matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

Please **don't** open a public issue. Report it privately, by either:

- **GitHub:** use "Report a vulnerability" on the repository's
  [Security tab](https://github.com/lantis1008/mbedtls-clu/security/advisories/new)
  (private vulnerability reporting), or
- **Email:** support@lantisproject.com, with "mbedtls-clu security" in the
  subject.

Include the output of `mbedtls version`, the commands that show the problem,
and what you expected. You should get a reply within a week. Once a fix is
released, the advisory is published with credit to you, unless you'd rather
not be named.

## Supported versions

Security fixes go into the latest release of each supported line:

| Version | mbedtls | Supported |
|---|---|---|
| 2.x | 3.6 | Yes |
| 1.x | 3.6 | No: please upgrade to 2.x |

When a line for a new mbedtls major version starts, the previous line keeps
receiving security fixes until its mbedtls version is no longer supported.

## Scope

In scope is mbedtls-clu's own code, for example:

- private keys or pass phrases exposed through file permissions, memory or
  output
- parsing of config files, subjects, the `ca` database or other input that
  crashes, corrupts memory or misbehaves
- certificates, requests or CRLs written differently from what was asked
  for, or chains accepted by `verify` that should be refused

Flaws in the cryptography itself belong to
[Mbed TLS](https://github.com/Mbed-TLS/mbedtls/security). mbedtls-clu builds
against any 3.6.x release, so keep the library patched.

## Good practice when using it

- **Pass phrases:** `-pass pass:secret` is visible to other users in `ps`, as
  with openssl. Prefer `file:` or `env:`. mbedtls-clu wipes pass phrases from
  memory after use and never logs them.
- **Key files** are created readable only by their owner (mode 0600), as
  openssl creates them. An existing file keeps its mode, so check it if you
  write a key over an older file.
- **`enc`:** without `-pbkdf2` or `-iter`, the key comes from openssl's
  legacy key derivation, which is weak; a warning says so. Use `-pbkdf2`.
