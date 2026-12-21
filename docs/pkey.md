# `pkey` — Public and Private Key Processing

Equivalent to `openssl pkey` for RSA and EC keys: converts between PEM and
DER, PKCS#8 and the traditional form, extracts the public key, prints a key's
components and checks it. Output matches OpenSSL's byte for byte
(`pkey/01`). EasyRSA's `set-pass … nopass` uses it (`easyrsa/03`).

## Synopsis

```
mbedtls-clu pkey [options]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-in` | `infile` | Input key; stdin if omitted |
| `-inform` | `PEM\|DER` | Input format. Either is read when omitted; once given it is enforced, as OpenSSL |
| `-passin` | `val` | Pass phrase for an encrypted key: `pass:`, `file:` or `env:`. Encrypted PKCS#8 and legacy encrypted PEM (`Proc-Type: 4,ENCRYPTED`) are read |
| `-pubin` | | Read a public key (a private key's public part is used too) |
| `-out` | `outfile` | Where the key, the text and `-check`'s result go (default stdout). Unless `-pubin` or `-pubout`, a new file is created owner-only (mode 0600), as OpenSSL |
| `-outform` | `PEM\|DER` | Output format (default PEM) |
| `-pubout` | | Write the public key (`PUBLIC KEY`) |
| `-traditional` | | Write a private key as `RSA PRIVATE KEY`/`EC PRIVATE KEY` rather than PKCS#8 `PRIVATE KEY`. DER is always the traditional form, as OpenSSL |
| `-noout` | | Don't write the key |
| `-text` | | Print the key's components after the key (only the public ones with `-pubout`/`-pubin`) |
| `-text_pub` | | Print only the public components |
| `-check` | | Check the key pair: `Key is valid` into the output, or `Key is invalid` on stderr and exit 1 |
| `-pubcheck` | | Check the public key alone |
| `-ec_conv_form` | `uncompressed` | Accepted; `compressed` and `hybrid` are refused |
| `-ec_param_enc` | `named_curve` | Accepted; `explicit` is refused |
| `-passout` | `val` | Pass phrase for the encrypted key (`pass:`, `file:` or `env:`). Ignored without a cipher, with OpenSSL's warning |
| `-<cipher>` | | Encrypt the PEM key as OpenSSL 3 does (`ENCRYPTED PRIVATE KEY`: PBES2, PBKDF2 with hmacWithSHA256): `-aes128`, `-aes192`, `-aes256`, `-des3`, or the long names, any case. OpenSSL's errors for DER output, AEAD ciphers and two cipher options (`pkey/02`). EasyRSA's `set-pass` uses it (`easyrsa/07`) |

OpenSSL's messages and warnings are kept: `Could not find private key of key
from <file>`, `Error: Text output cannot be combined with DER output`,
`Warning: The -traditional is ignored since there is no PEM output`, and so
on.

## Examples

```sh
mbedtls-clu pkey -in server.key -pubout -out server.pub
mbedtls-clu pkey -in server.key -noout -text
mbedtls-clu pkey -in server.key -traditional -out server.rsa.key
mbedtls-clu pkey -in client.key -passin pass:secret -out client.plain.key   # remove a pass phrase
mbedtls-clu pkey -in server.key -check -noout
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md).

- An encrypted key in the traditional form (a cipher with `-traditional`,
  OpenSSL's `Proc-Type: 4,ENCRYPTED` PEM) is refused with an error.
- Only AES-CBC and DES-EDE3-CBC for encrypted keys, the ciphers mbedtls can
  read back; OpenSSL also takes Camellia, ARIA, ECB/CFB modes, ...
- No pass phrase prompt: an encrypted key needs `-passin`, and a cipher
  `-passout`.
- A key encrypted with an empty pass phrase is written as OpenSSL does, but
  can't be read back: mbedtls refuses an empty password.
- RSA and EC keys only.
- `-ec_conv_form compressed`/`hybrid` and `-ec_param_enc explicit` are
  refused: mbedtls writes uncompressed points and named curves only.
