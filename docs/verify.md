# `verify` — Certificate Chain Verification

Equivalent to `openssl verify`: checks each certificate's chain against
trusted certificates, optionally with CRLs, a purpose and a hostname. Output,
error numbers and exit codes are OpenSSL's (`verify/01`). EasyRSA's
`verify-cert` uses it (`easyrsa/03`).

## Synopsis

```
mbedtls-clu verify [options] [cert...]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-CAfile` | `infile` | Trusted certificates, and any CRLs in the same file. The last one given counts, as OpenSSL |
| `-trusted` | `infile` | Trusted certificates, in place of `-CAfile` (repeatable; not with `-CAfile`) |
| `-untrusted` | `infile` | Intermediate certificates (repeatable) |
| `-CRLfile` | `infile` | CRLs, PEM or DER (repeatable). Used only with `-crl_check`/`-crl_check_all` |
| `-crl_check` | | Check the certificate's revocation: a CRL from its issuer is required |
| `-crl_check_all` | | Check every certificate in the chain, the root included |
| `-purpose` | `val` | `sslclient`, `sslserver`, `nssslserver`, `crlsign` or `any`, with OpenSSL's rules for each certificate in the chain |
| `-verify_hostname` | `val` | The certificate must match this name (its DNS names, or the CN without any) |
| `-attime` | `intmax` | Check times at this moment (seconds since the epoch). Overrides `-no_check_time`, as OpenSSL |
| `-no_check_time` | | Ignore certificate and CRL validity periods |
| `-partial_chain` | | Accept a chain ending at any trusted certificate, not only a self-signed one |
| `-show_chain` | | After `OK`, print the chain, marking certificates not from the trusted file `(untrusted)` |
| `-nameopt` | `val` | How names print, as OpenSSL |
| `-verbose`, `-trusted_first`, `-no-CAfile`, `-no-CApath`, `-no-CAstore` | | Accepted; they change nothing here |

With no `cert`, the certificate is read from stdin (named `stdin`). Only
the first certificate of each file is verified, as OpenSSL.

## Output

For each certificate, `<file>: OK` on stdout, or on stderr each error as
OpenSSL reports it, then `error <file>: verification failed`:

```
CN=leaf
error 10 at 0 depth lookup: certificate has expired
error leaf.pem: verification failed
```

Errors come in OpenSSL's order (the chain, purpose, hostname, revocation,
then signatures and validity periods from the root down). As in OpenSSL,
some let verification carry on and report more (an expired certificate, a
self-signed certificate at depth 0, an expired or not-yet-valid CRL). The
exit code is 0 if every certificate verified, 2 if any failed, and 1 for a
usage error or a trust file that can't be read.

Errors reported: 2, 3, 7, 8, 9, 10, 11, 12, 18, 19, 20, 23, 26, 35 and 62,
numbered and worded as OpenSSL's.

## Examples

```sh
mbedtls-clu verify -CAfile ca.crt server.crt
mbedtls-clu verify -CAfile ca.crt -untrusted intermediate.crt -show_chain server.crt
mbedtls-clu verify -CAfile ca.crt -crl_check -CRLfile crl.pem client.crt
mbedtls-clu verify -CAfile ca.crt -purpose sslserver -verify_hostname vpn.example.com server.crt
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md).

- No default trust store: without `-CAfile` or `-trusted`, nothing is
  trusted. `-CApath`/`-CAstore` aren't supported.
- `-purpose` `smimesign`, `smimeencrypt`, `ocsphelper`, `timestampsign` and
  `codesign` are refused.
- Not supported: `-verify_email`, `-verify_ip`, `-verify_depth`,
  `-auth_level`, policy checking (`-policy*`, `-explicit_policy`, ...),
  `-x509_strict`, `-ignore_critical`, `-check_ss_sig`, delta CRLs and
  `-crl_download`.
- mbedtls won't build a chain through a certificate that isn't a CA, or
  whose path length is exceeded, so those fail as "unable to get local
  issuer certificate" (20) rather than OpenSSL's 24 or 25.
- A certificate or CRL with a critical extension mbedtls doesn't know can't
  be read at all.
