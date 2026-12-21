# `genpkey` — Private Key Generation

Equivalent to a subset of `openssl genpkey`. Generates RSA or EC private
keys. Used internally by [`req -newkey`](req.md).

## Synopsis

```
mbedtls-clu genpkey [options]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-algorithm` | `rsa\|ec` | Public key algorithm — only these two are supported |
| `-pkeyopt` | `opt:value` | Set an algorithm option — see table below |
| `-paramfile` | `infile` | Make an EC key on the curve in an [`ecparam`](ecparam.md) file (PEM only, as OpenSSL), instead of `-algorithm`; giving both is OpenSSL's `Algorithm already set!` error. The file's curve wins over `ec_paramgen_curve`, and `rsa_keygen_bits` is an error, as OpenSSL (`genpkey/13`). EasyRSA makes its EC keys this way |
| `-usedevrandom` | | Use `/dev/random` instead of the default entropy source (only available when built with `MBEDTLS_FS_IO`) |
| `-out` | `outfile` | Output file (default stdout). A new file is created owner-only (mode 0600), as OpenSSL; so is `-outpubkey`'s |
| `-outform` | `PEM\|DER` | Output format. As OpenSSL 3, PEM is PKCS#8 (`PRIVATE KEY`) and DER the traditional form |
| `-outpubkey` | `outfile` | Also write the public key, in `-outform`, before the private key (`-` for stdout). If it can't be opened, OpenSSL's messages are printed and the private key is still written, but the exit code is 1 (OpenSSL's is 0) |
| `-text` | | Print the key's components after the key, in the same output, as `openssl pkey -text` (`genpkey/12`) |
| `-pass` | `val` | Pass phrase for an encrypted key: `pass:`, `file:` or `env:`. Ignored without a cipher, as OpenSSL |
| `-<cipher>` | | Encrypt a PEM key as OpenSSL 3 does (`ENCRYPTED PRIVATE KEY`: PBES2, PBKDF2 with hmacWithSHA256): `-aes128`, `-aes192`, `-aes256`, `-des3`, or the long names (`-aes-256-cbc`, `-des-ede3-cbc`), any case. DER output ignores it and is unencrypted, as OpenSSL. Other ciphers are refused, with OpenSSL's errors for AEAD ciphers and for two cipher options (`pkey/02`) |

### `-pkeyopt` values

| Option | Applies to | Description |
|---|---|---|
| `rsa_keygen_bits:<bits>` | `-algorithm rsa` | RSA key size; default 2048 |
| `rsa_keygen_pubexp:<value>` | `-algorithm rsa` | Public exponent, decimal or `0x` hex, odd; default 65537 |
| `ec_paramgen_curve:<curve>` (or `group:<curve>`) | `-algorithm ec` | EC curve, **required**: OpenSSL's names (`prime256v1`, `P-256`, `secp384r1`, `brainpoolP256r1`, ...), in any case, or mbedtls's (`secp256r1`), which OpenSSL's `genpkey` refuses |
| `ec_param_enc:named_curve` | `-algorithm ec` | Accepted; `explicit` is refused, since mbedtls writes named curves only |

Run `mbedtls-clu genpkey -help` for the full list of accepted curve names.

## Examples

```sh
mbedtls-clu genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out rsa.key.pem
mbedtls-clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256r1 -out ec.key.pem
mbedtls-clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out ec.key.pem -outpubkey ec.pub.pem
mbedtls-clu ecparam -name secp384r1 -out secp384r1.pem
mbedtls-clu genpkey -paramfile secp384r1.pem -out ec384.key.pem
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Summary:

- **Only `rsa` and `ec`** — no dsa/ed25519/dh key types.
- **`ec_param_enc:explicit` is refused.** Keys are always written with a
  named curve.
- **No pass phrase prompt:** a cipher needs `-pass`.
- **Only AES-CBC and DES-EDE3-CBC** for encrypted keys, the ciphers mbedtls
  can read back; OpenSSL also takes Camellia, ARIA, ECB/CFB modes, ...
