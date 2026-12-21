# `req` — Certificate Requests and Self-Signed Certificates

Equivalent to `openssl req`. Generates a PKCS#10 CSR, or (with `-x509`) a
self-signed certificate, from an existing or newly-generated private key.
Also reads an existing CSR (`-in`) and writes it back out, as openssl does.

## Synopsis

```
mbedtls-clu req [options]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-config` | `infile` | Config file path (see [config-files.md](config-files.md)); command-line flags override config values |
| `-in` | `infile` | Read an existing CSR and write it to `-out` (or stdout) in `-outform`, unless `-noout`. Needs no key, digest or subject |
| `-inform` | `PEM\|DER` | Accepted; `-in`'s format is detected |
| `-new` | | New request (accepted; effectively always implied — see notes) |
| `-x509` | | Output a self-signed X.509 certificate (v3 by default) instead of a CSR |
| `-x509v1` | | Output a v1-format certificate; implies `-x509` |
| `-days` | `+int` | Certificate validity period (`-x509` only) |
| `-set_serial` | `val` | Serial number for the certificate (`-x509` only): decimal or `0x` hex, as OpenSSL. Negative serials and serials over 20 bytes are refused, since mbedtls can't write them |
| `-extensions`, `-reqexts` | `val` | The extensions section, instead of the config's `x509_extensions` (with `-x509`) or `req_extensions` (see [config-files.md](config-files.md)) |
| `-addext` | `val` | One more extension, `key = value`; may be repeated. Replaces the section's value for that key |
| `-subj` | `val` | Set/override the subject — mbedtls native `type=value,type=value` form, or OpenSSL `/type=value/type=value` slash form (auto-detected) |
| `-key` | `val` | Existing private key file to sign with |
| `-newkey` | `val` | Generate a new key: `rsa:<nbits>`, a bare `<nbits>`, `rsa` (size from `[req] default_bits`, else 2048), `ec` with a `-pkeyopt` curve, or `ec:<paramfile>` (an [`ecparam`](ecparam.md) file, PEM only as OpenSSL, named curve only; OpenSSL's `Cannot open`/`Error reading parameter file` errors). The algorithm name is case-insensitive |
| `-pkeyopt` | `opt:val` | A `-newkey` option, as OpenSSL; repeatable, the last wins: `rsa_keygen_bits` (overrides `rsa:<nbits>`), `rsa_keygen_pubexp` (decimal or `0x` hex, odd), `rsa_keygen_primes:2`, `ec_paramgen_curve`/`group` (ignored with `ec:<paramfile>`, whose curve wins), `ec_param_enc:named_curve`. Anything else gives OpenSSL's `Key parameter error "opt"`. Ignored without `-newkey` |
| `-verify` | | Check the request's self-signature (`-in`, or a new request): `Certificate request self-signature verify OK` on stdout ahead of any output, else `Certificate request self-signature verify failure` on stderr, exit 1 and nothing written. With `-x509 -new` it fails, as OpenSSL |
| `-keyout` | `outfile` | Where the new key goes, as PKCS#8, as OpenSSL 3: else the config's `default_keyfile`, else stdout ahead of the request. With `-key`, a copy of that key, encrypted as a new key would be (EasyRSA's `build-ca` rewrites its key this way). A new file is created owner-only (mode 0600), as OpenSSL |
| `-passout` | `val` | The new key's pass phrase (`pass:`, `file:` or `env:`); else the config's `output_password`. As OpenSSL, the key is encrypted (`ENCRYPTED PRIVATE KEY`, AES-256-CBC) unless `-nodes` or the config says `encrypt_key = no`. There is no prompt: without a pass phrase, an encrypted key is an error |
| `-nodes`, `-noenc` | | Don't encrypt the new key |
| `-passin` | `val` | The `-key` pass phrase (`pass:`, `file:` or `env:`); else the config's `input_password` |
| `-out` | `outfile` | Output file |
| `-outform` | `PEM\|DER` | Output format |
| `-text` | | Print the request or certificate as OpenSSL does, into the output ahead of `-subject` and the PEM/DER |
| `-reqopt` | `val` | Which parts `-text` prints: OpenSSL's `-certopt` names, such as `no_pubkey,no_sigdump` or `ca_default` (not `ext_parse`) |
| `-noout` | | Suppress writing `-out` |
| `-subject` | | Print `subject=<name>` to the output (`-out` or stdout), ahead of the request or certificate, as OpenSSL does. Works with `-in`, new requests and `-x509` |
| `-nameopt` | `val` | How `-subject` prints the name, with OpenSSL's options and output: presets `oneline`, `multiline`, `RFC2253`, `compat`, `ca_default`, and modifiers such as `utf8`, `sep_multiline`, `lname`, `dn_rev`, `esc_msb`, `-esc_msb`. Repeated options build on each other. Without it, OpenSSL's default (`C=GB, O=Org, CN=x`) |
| `-<digest>` | | Digest to sign with, e.g. `-sha256`, `-sha1`, `-sha384` (OpenSSL-style bare flag, not `-md <name>`) |
| `-batch`, `-utf8` | | Accepted, silently ignored — see notes |

## Behavior notes

- **`-batch`/`-utf8` are no-ops.** mbedtls-clu never runs interactively
  (batch is always on) and always reads subject text as UTF-8 (as `-utf8`
  asks).
- **`-newkey` encrypts the key unless `-nodes`/`-noenc`**, as OpenSSL. With
  no prompt, `-passout` (or `output_password`) is needed otherwise.
- **`-key` and `-newkey` are mutually exclusive**; supplying both is a
  usage error.
- **Digest selection**: pass `-<digest-name>` directly (e.g. `-sha256`),
  not `-md sha256` (unlike `ca`, which does use `-md`). If omitted, falls
  back to `-config`'s `[req] default_md`; if neither is given, SHA-256 is
  used, as in OpenSSL.
- **Subject**: `-subj` accepts both the OpenSSL slash syntax
  (`/C=GB/O=Org/CN=host`) and mbedtls's native comma syntax
  (`C=GB,O=Org,CN=host`); which one is used is auto-detected from the
  leading character.

## Config-driven fields

When `-config` is given, `req` reads `[req]`'s `distinguished_name` and
`x509_extensions` tags (the latter only applied when `-x509` is set) — full
tag reference in [config-files.md](config-files.md). Without `-subj`, the
subject comes from the `distinguished_name` section exactly as `openssl req
-batch -utf8` builds it: the section's field order, `_value`/`_default`,
`_min`/`_max`, `prompt = no`, and openssl's limits and string types per
attribute (`req/28`).

## Output

- **CSR mode** (default): writes a PKCS#10 CSR to `-out` in the requested
  `-outform`.
- **`-x509` mode**: writes a self-signed certificate to `-out` instead.
- **`-in` mode**: writes the CSR back out (to `-out` or stdout, in
  `-outform`) unless `-noout`; `-text` prints it first, as OpenSSL does.

## Examples

Generate a CSR with an existing key:

```sh
mbedtls-clu req -new -sha256 -key key.pem \
    -subj "C=GB,O=Example Org,CN=host.example.com" -out req.csr.pem
```

Same, using OpenSSL slash-syntax subject:

```sh
mbedtls-clu req -new -sha256 -key key.pem \
    -subj "/C=GB/O=Example Org/CN=host.example.com" -out req.csr.pem
```

Self-signed certificate from an existing key:

```sh
mbedtls-clu req -x509 -new -sha256 -key key.pem -days 365 \
    -subj "/C=GB/O=Example Org/CN=host.example.com" -out cert.pem
```

Self-signed certificate, generating a new RSA key in the same step,
unencrypted (or give `-passout` instead of `-nodes`):

```sh
mbedtls-clu req -config req.cnf -x509 -new -newkey rsa:2048 -nodes \
    -keyout key.pem -out cert.pem -sha256 \
    -subj "/C=GB/O=Example Org/CN=host.example.com"
```

Apply config-driven DN defaults and extensions:

```sh
mbedtls-clu req -config req.cnf -x509 -new -key key.pem -out cert.pem
```

(see [`tests/fixtures/conf/req.cnf`](../tests/fixtures/conf/req.cnf) for a
complete example config).

## Known differences/gaps vs OpenSSL

Full details and rationale in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Summary:

- **`-newkey` supports RSA and EC only.** Explicit EC parameters
  (`ec_param_enc:explicit`), a certificate as the parameter file,
  `param:<file>` and RSA with more than two primes are not supported.
- **A request with a bad signature** is warned about on reading, as
  OpenSSL (`Warning: CSR self-signature does not match the contents`).
- **`-in <csr> -x509` is refused.** There is no "convert an existing CSR
  to a self-signed cert" workflow in `req`; use `ca` to turn a CSR into a
  certificate instead.
- **`-subj` slash-syntax**: a malformed segment (e.g. empty `//`, or a
  segment with no `type=`) is rejected outright rather than silently
  dropped-with-a-warning the way real OpenSSL handles it; and multi-backslash
  escaping isn't guaranteed byte-identical to OpenSSL's own (single-backslash
  escaping is well-defined and consistent either way).
- **`-set_serial` refuses negative serials and serials over 20 bytes**,
  which OpenSSL accepts but mbedtls can't write.
