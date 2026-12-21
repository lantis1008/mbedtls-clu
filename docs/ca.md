# `ca` — Mini Certificate Authority

Equivalent to `openssl ca`. Signs CSRs into certificates, maintains a
flat-file certificate database (`index.txt`-equivalent) and serial counter,
issues CRLs, and revokes certificates. The largest and most stateful
utility in this tool — nearly everything it does is driven by `-config`
(see [config-files.md](config-files.md)).

## Synopsis

```
mbedtls-clu ca [options] [certreq]
```

`ca` has three mutually-exclusive modes, selected by which options are
given: **sign** (default — needs `-in`/`certreq` and `-out`), **`-gencrl`**,
and **`-revoke`**.

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-batch`, `-utf8` | | Accepted; batch mode is always on, and names are always read as UTF-8 |
| `-in` | `infile` | CSR to sign (alternative to trailing positional `certreq`) |
| `-dateopt` | `rfc_822\|iso_8601` | Accepted, as OpenSSL; only OpenSSL's progress messages use it |
| `-inform` | `PEM\|DER` | CSR input format; default PEM |
| `-out` | `outfile` | Output file — signed cert (sign mode) or CRL (`-gencrl`) |
| `-config` | `infile` | Config file path — see [config-files.md](config-files.md) |
| `-startdate` | `val` | Cert `notBefore`, `YYMMDDHHMMSSZ`; mutually exclusive with `-days` |
| `-enddate` | `val` | Cert `notAfter`, `YYMMDDHHMMSSZ`; mutually exclusive with `-days` |
| `-days` | `+int` | Cert validity in days; mutually exclusive with `-startdate`/`-enddate` |
| `-md` | `val` | Digest to sign with, e.g. `sha256` (note: `-md <name>`, unlike `req`'s `-<name>` form) |
| `-keyfile` | `val` | CA private key |
| `-passin` | `val` | CA key password source |
| `-cert` | `infile` | CA certificate |
| `-gencrl` | | Generate a new CRL instead of signing; mutually exclusive with `-revoke` |
| `-crldays` | `+int` | Days until the generated CRL's next update is due (`-crl_days` is still accepted) |
| `-crlhours`, `-crlsec` | `+int` | Hours and seconds added to that; with none of the three, the config's `default_crl_days` and `default_crl_hours`, one of which must be set |
| `-crlexts` | `val` | The CRL extensions section, instead of the config's `crl_extensions` |
| `-revoke` | `infile` | Revoke a certificate (given as a file); mutually exclusive with `-gencrl` |
| `-extfile` | `infile` | Extensions file, same tag format as an `x509_extensions` config section; replaces that section (see [config-files.md](config-files.md)) |
| `-extensions` | `val` | The extensions section: in the `-extfile` file if given, else instead of the config's `x509_extensions` |
| `-crl_reason` | `val` | With `-revoke`: the reason (`unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold`, `removeFromCRL`; any case). Stored in the database as openssl does and written to CRLs as a reason code |
| `-notext` | | Write the certificate as PEM only. Without it, as openssl, the PEM follows the certificate's text |
| `-outdir` | `dir` | Where the copy of each certificate goes, instead of `new_certs_dir` |
| `-updatedb` | | Mark expired database entries `E` (printing `<serial>=Expired`); alone, or before another operation |
| `-status` | `serial` | Print the serial's database entry on stderr (`1000=Valid (V)`, `Revoked`, `Expired`, `Suspended`, or `Serial … not present in db.`), as OpenSSL: an odd number of digits gets a leading `0`, leading zeros don't count, and nothing else is done (`-updatedb`, signing, `-revoke` and `-gencrl` are skipped). Only the database is needed. As OpenSSL, the exit code is always 1. EasyRSA's random serials (its default `EASYRSA_RAND_SN=yes`) rely on it (`ca/31`, `easyrsa/06`) |
| `-name`, `-section` | `val` | **Always a usage error** — CA section selection is config-file-only, not exposed on the CLI |
| `-policy` | `val` | The policy section, instead of the config's `policy` |
| `-preserveDN` | | Keep the request's subject as it is, rather than as the policy orders it |
| `-noemailDN` | | Leave emailAddress out of the subject (config `email_in_dn = no`) |
| `certreq` | (positional) | Alternative to `-in` for the CSR to sign |

## Modes

- **Sign** (default): requires an input CSR (`-in` or positional
  `certreq`) and `-out`. Signs it into a certificate using `-keyfile`/
  `-cert`, applying the config's `x509_extensions` section (plus
  `-extfile`, if given), and appends an entry to the database.
- **`-gencrl`**: generates a CRL covering all revoked entries in the
  database, as openssl does: the `crl_extensions` section's extensions
  (`-crlexts` names another), then a CRL Number from the `crlnumber` file,
  which then goes up by one (kept, as `.old`, like the serial). With
  neither, and no revocation reasons, the CRL is version 1 with no
  extensions (`ca/28`). A `crlnumber` file named in the config must
  exist.
- **`-revoke <cert>`**: marks the given certificate's database entry as
  revoked (`R`). Does not take `-out`.

## Subject and policy

The policy section lists name fields (short or long names) as `optional`,
`supplied` (must be in the request) or `match` (must equal the CA
certificate's, string type included). As in OpenSSL, the certificate's
subject is built in the section's order, each field its own RDN, and
fields the policy doesn't list are dropped; `-preserveDN` keeps the
request's subject as it is instead, after the same checks. `email_in_dn =
no` (or `-noemailDN`) then drops emailAddress. The config's `preserve` is
ignored, as by OpenSSL 3.5. The request's signature must verify.

## Database / directory state

`ca` expects the database file (`[CA_default] database`), serial file
(`serial`), and `new_certs_dir` referenced by `-config` to already exist —
it does not create a CA working directory from scratch. A missing
`index.txt.attr` is treated as empty and then written, as openssl does.
Each certificate signed is also written to `new_certs_dir` as
`<serial>.pem`. Expired entries are marked `E` only by `-updatedb`. The database
format is a flat-file, tab-separated `index.txt`-equivalent (status,
expiration date, revocation date, serial, filename, DN) — not guaranteed
line-for-line identical to real OpenSSL's own format, but semantically
equivalent (this test suite treats it that way).

## Examples

Sign a CSR:

```sh
mbedtls-clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in req.csr.pem -out signed.pem -days 365 -md sha256
```

Generate a CRL:

```sh
mbedtls-clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -gencrl -out ca.crl.pem -crldays 30
```

Revoke a previously-issued certificate:

```sh
mbedtls-clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -revoke signed.pem
```

Sign with an additional extensions file, for example a server
certificate with a subjectAltName, as EasyRSA's `sign-req` does:

```sh
cat > server_ext.cnf <<'EOF'
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
keyUsage = digitalSignature,keyEncipherment
subjectAltName = DNS:server.example.com, IP:192.0.2.10
EOF
mbedtls-clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in req.csr.pem -out signed.pem -days 365 -md sha256 -extfile server_ext.cnf
```

See [`tests/fixtures/conf/ca.cnf`](../tests/fixtures/conf/ca.cnf) for a
complete example config, and `tests/cases/ca/*.sh` for further worked
examples (database format, CRL generation, revocation, cross-tool interop
with real `openssl`).

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Summary:

- **`-name`/`-section` are rejected**: the `[ca]` section's `default_ca`
  is always used.
- **A request whose signature doesn't verify fails** with OpenSSL's
  message; OpenSSL prints it but exits 0, having issued nothing.
- **No private-key passphrase/encryption support.**
