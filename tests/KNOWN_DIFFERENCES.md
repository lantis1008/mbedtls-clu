# Known differences from OpenSSL, and known bugs

This file distinguishes two categories, so the test suite's intent is clear:

- **Intentional gaps / design differences** — mbedtls-clu doesn't try to be a
  full OpenSSL replacement (see `README.md`); these are not bugs.
- **Known bugs** — real defects found while building this test suite. Each
  has a corresponding test case that encodes the *correct* behavior and is
  currently expected to **fail**. Fixing the bug should make that case start
  passing with no change to the test itself — that's how you'll know the fix
  is complete and correctly matched to what the test checks.

## Known bugs (tests currently red)

None currently — every case in this suite passes. This section stays as a
place to record the next one found.

## Intentional gaps / design differences (not bugs — tests are written around these)

- **Encrypted private keys: AES-CBC and DES-EDE3-CBC only, PKCS#8 only,
  and no prompt.** `genpkey`, `req -newkey` and `pkey` write openssl 3's
  `ENCRYPTED PRIVATE KEY` (`pkey/02`), but only with the ciphers mbedtls can
  read back (`-aes128`/`-aes192`/`-aes256`/`-des3` and their long names);
  Camellia, ARIA, single DES and the non-CBC modes are refused. `pkey
  -traditional` with a cipher (openssl's `Proc-Type: 4,ENCRYPTED` PEM) is
  refused. Where openssl would prompt for a pass phrase we fail with an
  error, so `req -newkey` without `-nodes` needs `-passout` or
  `output_password`. A key encrypted with an empty pass phrase can't be read
  back (mbedtls refuses an empty password), though openssl reads it.
- **`ca -crl_hold`, `-crl_compromise` and `-crl_CA_compromise` are not
  supported** (`-crl_reason` is, `ca/23`).
- **`genpkey` only supports `rsa` and `ec`** (no dsa/ed25519/dh key types).
- **Multi-valued RDNs are split.** mbedtls can't write them, so `ca`
  writes `CN=a+serialNumber=42` from a CSR as two RDNs, with a warning.
- **`ca -gencrl` reads 4-digit revocation dates.** OpenSSL writes one for a
  revocation from 2050 on but then can't read it back; mbedtls-clu can
  (`ca/22`).
- **Config `.include` is not supported.** The directive is warned about
  and skipped; the rest of the file is read as usual.
- **`req -subj` rejects a malformed OpenSSL-style slash segment** (e.g. an
  empty `//` field, or any segment with no `type=` before the next `/` or
  end of string) **instead of silently dropping it and continuing**, which
  is what real OpenSSL does (with a warning, producing a truncated
  subject). Deliberate: failing clearly beats silently issuing a
  certificate with a wrong/incomplete subject. See
  `convert_openssl_subj_to_mbedtls_subj()` in `req.c`.
- **`req -subj`'s slash-syntax escaping is a well-defined single-escape
  convention** (`\/` for a literal `/`, `\\` for a literal `\`), **not
  necessarily byte-for-byte identical to real OpenSSL's own escaping for
  inputs with two or more consecutive backslashes.** Empirically, real
  OpenSSL's handling there is oddly inconsistent (verified: one backslash
  before a character strips it, two leaves both untouched, three collapses
  to two — not a simple pattern), and wasn't considered worth reverse
  engineering byte-for-byte; a single backslash always escapes exactly the
  next character, consistently. This only matters for values containing
  multiple consecutive literal backslashes, which is vanishingly rare in
  practice (an org name is not going to contain `\\`).
- **`req -set_serial` refuses negative serials and serials over 20
  bytes.** OpenSSL writes both; mbedtls's certificate writer can't (it
  would write a negative one as positive).
- **`req -newkey` can't make RSA keys with more than 2 primes**
  (`-pkeyopt rsa_keygen_primes:3` is `req: Error generating rsa key`) or
  explicit EC parameters (`ec_param_enc:explicit`), as `genpkey`.
- **`genpkey -pkeyopt ec_param_enc:explicit` is refused** (mbedtls writes
  named curves only); OpenSSL can write explicit parameters.
- **`ecparam` handles named curves only.** `-param_enc explicit` is refused,
  explicit parameters can't be read (by `ecparam -in`, `genpkey -paramfile`
  or `req -newkey ec:`; each gives OpenSSL's error, then the reason), and
  `-genkey` with `-conv_form compressed`/`hybrid` is refused. Only mbedtls's
  curves are listed and accepted; `-rand`, `-writerand`, `-engine` and the
  provider options aren't supported. Reading stdin, a failure names
  `<stdin>` where OpenSSL prints `<NULL>`.
- **Curve names are matched more loosely than OpenSSL's.** `genpkey` also
  takes mbedtls's `secp256r1`/`secp192r1` (OpenSSL's `genpkey` refuses them),
  and NIST names in any case (`p-256`).
- **`crl` lacks `-hash`/`-hash_old`, the trust-store options and the
  delta-CRL ones.** `-CApath`/`-CAstore`/`-no-CA*` have no mbedtls
  equivalent (`-CAfile`, optionally a PEM bundle, covers the same use);
  `-key`/`-keyform`/`-gendelta`/`-badsig` are for writing delta CRLs.
- **`crl` can't read a CRL with a critical extension** (mbedtls refuses
  it), such as a delta CRL or one with an issuing distribution point.
- **`verify` has no default trust store**, and lacks `-CApath`/`-CAstore`,
  `-verify_email`/`-verify_ip`, `-verify_depth`, `-auth_level`, policy
  checking, `-x509_strict`, `-ignore_critical`, `-check_ss_sig`, delta CRLs and
  `-crl_download`. `-purpose` takes `sslclient`, `sslserver`, `nssslserver`,
  `crlsign` and `any` only.
- **`verify` reports a non-CA issuer, or an exceeded path length, as error 20**
  ("unable to get local issuer certificate"): mbedtls won't build that chain,
  where openssl builds it and reports 24 or 25.
- **`pkey` handles RSA and EC keys only, and doesn't prompt for a pass
  phrase** (`-passin` is needed). `-ec_conv_form compressed`/`hybrid` and
  `-ec_param_enc explicit` are refused: mbedtls writes uncompressed points and
  named curves only.
- **`enc` only supports AES (128/192/256-bit) in CBC/CFB(128)/OFB/CTR**,
  not real `openssl enc`'s much larger cipher list (3DES/DES, Camellia,
  ARIA, Blowfish, CAST, ChaCha20, key-wrap ciphers — all out of scope).
  **ECB is deliberately excluded** for a concrete technical reason:
  `mbedtls_cipher_set_padding_mode()` only accepts `MBEDTLS_MODE_CBC`
  (confirmed in mbedtls's `library/cipher.c`) — mbedtls's generic cipher
  layer has no automatic padding support for ECB at all, so supporting it
  would mean hand-rolling PKCS7 padding/unpadding ourselves; combined with
  ECB being the weakest mode `openssl enc` offers, not worth it for v1.
  **CFB1/CFB8 sub-variants aren't available either** — mbedtls only
  exposes the 128-bit-segment CFB (which does match real OpenSSL's bare
  `-aes-256-cfb`, no suffix). **GCM/ChaCha20-Poly1305/AEAD ciphers are
  excluded by OpenSSL itself**, not just here (`openssl enc -aes-256-gcm`
  errors with `AEAD ciphers not supported` — confirmed empirically before
  scoping this out).
- **`enc -a`/`-base64` is not truly streamed** — the whole input (encrypt)
  or whole input file (decrypt, before base64-decoding) is read into
  memory rather than incrementally base64-encoded/decoded in chunks.
  Non-base64 mode streams properly and handles arbitrarily large files;
  `-a` is realistically used for smaller, text-embeddable payloads anyway.
  A deliberate v1 scope/complexity tradeoff, not a silent gap.
- **Pass phrase sources (`-pass`, `-passin`) support `pass:`, `file:` and
  `env:`**, not OpenSSL's `fd:` or interactive `stdin` — lower value for a
  file-based CLI tool.
- **`dhparam -text` goes to stdout even with `-out`.** OpenSSL writes it
  into the `-out` file, ahead of the parameters; every other command does
  that here too. Its text printer writes straight to stdout.
- **`dhparam -text` has its own layout**, not OpenSSL's (tabs, uppercase
  hex, a leading blank line).
- **`genpkey -outpubkey` to a file that can't be opened exits 1.** OpenSSL
  prints the same errors and still writes the private key, as we do, but
  exits 0.
- **`req -in <csr> -x509` is not supported.** `-in` writes the request
  back out as openssl does (`req/06`), but turning it into a self-signed
  certificate is refused with an error; use `ca` instead.
- **Some `subjectAltName` forms are refused**: `email:copy`/`email:move`
  (copy the subject's email address), `dirName:` and `otherName:`. They
  fail with an "unsupported" error rather than being written differently
  (`req/26`). `DNS`, `IP`, `email`, `URI` and `RID` match openssl.
- **`rand 0` is accepted** (empty output; `-hex` prints just the LF),
  where OpenSSL requires a positive count. `K`/`M`/`G`/`T` suffixes on the
  count are not supported.
- **Subject text is always read as UTF-8**, as `openssl req -utf8` (which
  EasyRSA always passes) reads it. Without `-utf8`, OpenSSL takes each byte
  of a non-ASCII value as a Latin-1 character, so `Ü` is written
  double-encoded; we write it as given.
- **A subject value over 256 bytes is refused** (`MBEDTLS_X509_MAX_DN_NAME_SIZE`),
  from `-subj` or the config. OpenSSL limits most attributes to 64 or 128
  characters anyway, but takes longer values for those it doesn't bound,
  such as `givenName` or `DC`.
- **`-nameopt` knows openssl's usual attribute names** (the X.520 ones,
  emailAddress, DC, UID, jurisdiction*); any other attribute prints as a
  dotted OID, where OpenSSL may know its name.
- **`x509 -text` decodes fewer extensions than OpenSSL.** It matches
  OpenSSL line for line (`x509/06`) for RSA and named-curve EC keys and
  basicConstraints, key identifiers, keyUsage, extendedKeyUsage,
  subject/issuer alternative names, nsCertType and nsComment. Any other
  extension (CRL distribution points, authority information access,
  certificate policies, ...) prints raw, as OpenSSL prints one it can't
  decode. A SAN `otherName` prints `othername:<unsupported>`; RSA-PSS
  parameters and explicit EC parameters aren't printed.
- **`enc -S` still writes the `Salted__` header.** OpenSSL 3.5 writes the
  bare ciphertext when the salt is given with `-S` (the bytes after our
  header are the same), and expects it that way when decrypting with `-S`.
- **`x509 -inform` isn't enforced**: PEM and DER are both read whatever it
  says, where OpenSSL refuses the other format.
- **`x509 -certopt ext_parse` (and `req -reqopt ext_parse`) is refused.** OpenSSL prints an ASN.1 parse
  of each extension it can't decode; `ext_default`, `ext_error` and
  `ext_dump` match OpenSSL.
- **EasyRSA's exports need utilities we don't have:** `export-p12`
  (`pkcs12`), `export-p7` (`crl2pkcs7`), `export-p8` (`pkcs8`) and
  `export-p1` (`rsa`) fail. Gargoyle uses none of them. `easyrsa/03` covers
  the commands that work.
- **A certificate with an unknown critical extension can't be read**
  (mbedtls refuses it), so `x509` and `ca` reject what OpenSSL would print.
  Requests are fine: `ca` and `req -in` accept any critical extension.
- **Only seven extension types can be configured**: basicConstraints, the
  key identifiers, keyUsage, extendedKeyUsage, nsCertType and
  subjectAltName. Other keys in an extensions section are ignored, and as an
  `-addext` they are an error; OpenSSL knows many more. `ca copy_extensions`
  copies any type.
- **`ca` exits 1 for a request whose signature doesn't verify.** OpenSSL
  prints the same message and issues nothing, but exits 0 (`ca/30`).
- **A `ca` policy names only the attributes `-nameopt` knows** (see below);
  OpenSSL accepts any it has a name for, or a dotted OID.
- **`req -inform` isn't enforced**: PEM and DER are both read, as with `x509`.
