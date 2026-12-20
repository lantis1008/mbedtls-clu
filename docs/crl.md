# `crl` — CRL Display and Verification

Equivalent to `openssl crl`, but for `-hash` and the trust-store options. Displays
fields from a Certificate Revocation List and can verify its signature
against a trusted CA certificate. Read-side counterpart to
[`ca -gencrl`](ca.md), which generates CRLs.

## Synopsis

```
mbedtls-clu crl [options]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-in` | `infile` | CRL input file; stdin if omitted |
| `-inform` | `PEM\|DER` | Input format, default PEM. Enforced, as OpenSSL: the wrong one fails with `Could not find CRL from <file>` |
| `-out` | `outfile` | Where the text and the CRL go (default stdout) |
| `-outform` | `PEM\|DER` | Output format for the CRL; default PEM |
| `-noout` | | Don't write the CRL |
| `-text` | | The CRL as OpenSSL's `X509_CRL_print_ex` prints it, into the output ahead of the CRL |
| `-issuer` | | Print `issuer=` with `-nameopt` |
| `-crlnumber` | | Print `crlNumber=0x0F`, or `crlNumber=<NONE>` |
| `-lastupdate`, `-nextupdate` | | Print `lastUpdate=Dec 20 07:26:26 2026 GMT` (or `NONE`), per `-dateopt` |
| `-fingerprint` | | Print `SHA1 Fingerprint=…`, or another digest with `-<digest>` (named as OpenSSL's `crl` names it, e.g. `SHA2-256`) |
| `-nameopt` | `val` | How names print, as OpenSSL (`-issuer` and `-text`) |
| `-dateopt` | `rfc_822\|iso_8601` | How `-lastupdate`/`-nextupdate` print (not `-text`, as OpenSSL) |
| `-verify` | | Verify the CRL's signature against `-CAfile`: `verify OK` or `verify failure` on stderr |
| `-CAfile` | `infile` | Trusted CA certificate (or a concatenated PEM bundle); implies `-verify` |

As in OpenSSL, the CRL is verified first, then the fields are printed to
stdout in the order given on the command line, then the text and the CRL
are written to `-out` (or stdout). Everything printed matches OpenSSL byte
for byte (`crl/11`).

## Examples

```sh
mbedtls-clu crl -in ca.crl.pem -noout -text
mbedtls-clu crl -in ca.crl.pem -noout -issuer -lastupdate -nextupdate
mbedtls-clu crl -in ca.crl.pem -noout -nextupdate -dateopt iso_8601
mbedtls-clu crl -in ca.crl.pem -noout -CAfile ca.cert.pem
mbedtls-clu crl -in ca.crl.der -inform DER -out ca.crl.pem   # DER to PEM
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Deliberately
out of scope for now:

- `-key`/`-keyform` (only meaningful for `-gendelta`, also out of scope)
- `-hash`/`-hash_old`
- Only the first CRL of a file is read, as in OpenSSL
- `-CApath`/`-CAstore`/`-no-CAfile`/`-no-CApath`/`-no-CAstore` (mbedtls has
  no hash-directory/store trust model — `-CAfile` alone, optionally a
  concatenated PEM bundle, covers the same use case since
  `mbedtls_x509_crt_parse_file` already chains multiple PEM certs)
- `-badsig`/`-gendelta` (testing/delta-CRL features)
