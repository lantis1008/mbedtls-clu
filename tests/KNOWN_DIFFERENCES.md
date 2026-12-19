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

- **No private-key passphrase/encryption support anywhere.** `genpkey -pass`
  and cipher selection are explicitly marked `UNSUPPORTED` in the usage
  text; `req`/`ca` have no equivalent either.
- **`ca -crl_reason` is unimplemented.** It's listed in `ca.c`'s usage
  string but never registered in the argument-parsing loop, so passing it
  hits the trailing `goto usage` and the process exits nonzero. Revocation
  reason codes are never written to CRLs.
- **`genpkey` only supports `rsa` and `ec`** (no dsa/ed25519/dh key types).
- **Multi-valued RDNs are split.** mbedtls can't write them, so `ca`
  writes `CN=a+serialNumber=42` from a CSR as two RDNs, with a warning.
- **`ca` marks expired database entries `E` whenever it saves.** OpenSSL
  only does that with `-updatedb` (`ca/09`, `ca/22`).
- **`ca -gencrl` reads 4-digit revocation dates.** OpenSSL writes one for a
  revocation from 2050 on but then can't read it back; mbedtls-clu can
  (`ca/22`).
- **Config `.include` is not supported.** The directive is warned about
  and skipped; the rest of the file is read as usual.
- **`ca -extfile` is merged over the config's extensions.** OpenSSL takes
  the extensions from the file only; mbedtls-clu keeps any config extension
  the file doesn't set (`ca/13` pins this).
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
- **`req -set_serial` is base-10 only.** OpenSSL also accepts a
  `0x`-prefixed hex value; mbedtls-clu's `mbedtls_mpi_read_string(&serial,
  10, serialval)` call is hardcoded to base 10.
- **`req`'s usage text claims digest defaults to SHA256, but there is no
  actual fallback.** If neither a digest flag (e.g. `-sha256`) nor a
  config `default_md` is supplied, `req_main` exits to usage instead of
  defaulting. Every `req` test case in this suite passes an explicit digest
  flag for this reason.
- **`genpkey -pkeyopt ec_paramgen_curve:` only accepts mbedtls's own curve
  names** (e.g. `secp256r1`), not OpenSSL's common aliases for the same
  curves (e.g. `prime256v1`). Run `mbedtls-clu genpkey -help` for the full
  list of accepted names.
- **`genpkey -pkeyopt ec_param_enc:` is parsed but has no effect.**
  `ec_curve_paramenc` is read from the CLI and even printed at
  `MBEDTLSCLU_DEBUG` level, but is never actually passed into the
  key-writing path — `named_curve` and `explicit` produce identical output
  (always named-curve form).
- **`crl` only supports a minimal, high-value subset of real `openssl crl`'s
  surface** — `-in`/`-out`/`-outform`/`-noout`, `-text`, `-issuer`,
  `-lastupdate`/`-nextupdate`, `-verify`/`-CAfile`. Deliberately out of
  scope for now: `-inform` (mbedtls's parser auto-detects PEM/DER itself,
  same as real OpenSSL's own documented "has no effect"); `-key`/`-keyform`
  (only meaningful for `-gendelta`, also out of scope); `-dateopt`/
  `-nameopt` (cosmetic text-output formatting, same as `x509 -text`);
  `-hash`/`-hash_old`/`-fingerprint` (no matching helper/algorithm exposed
  for a CRL-focused tool); `-crlnumber` (would need to walk `crl.crl_ext`'s
  raw ASN.1 to extract the CRL Number extension by OID — no existing
  extension-*parsing* helper in this codebase to reuse, unlike writing;
  worth adding later, not a permanent gap); `-CApath`/`-CAstore`/
  `-no-CAfile`/`-no-CApath`/`-no-CAstore` (mbedtls has no hash-directory or
  store-lookup trust model — `-CAfile` alone, optionally a concatenated PEM
  bundle since `mbedtls_x509_crt_parse_file` already chains multiple PEM
  certs, covers the same use case); `-badsig`/`-gendelta` (testing/delta-CRL
  features, irrelevant to parse/display/verify).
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
- **With `-out`, `-text` output still goes to stdout.** When `-out` is
  omitted, `genpkey`, `dhparam`, `req`, `ca` and `crl` write to stdout as
  OpenSSL does, with `-text` output in OpenSSL's order (`genpkey`: key then
  text; `dhparam`: text then parameters; `crl`: fields then CRL). But when
  `-out` is given, OpenSSL writes the `-text` output into that file too,
  while mbedtls-clu prints it to stdout and writes only the key or
  parameters to the file. The text printers write straight to stdout, so
  matching this needs them to take an output stream.
- **`req -in <csr>` is display-only.** It parses the CSR and prints its
  summary (subject, key size, signature algorithm) via
  `mbedtls_x509_csr_info`, but is never fed into `-x509` conversion or any
  other output-writing path — `-out`/`-outform` are silently ignored
  whenever `-in` is used, and the command still reports exit 0 even though
  nothing is written. There is no "convert an existing CSR into a
  self-signed certificate" workflow in `req` — use `ca` to turn a CSR into
  a certificate instead (see `tests/cases/ca/`).
- **No default subjectKeyIdentifier/authorityKeyIdentifier.** OpenSSL 3
  adds both when the extension section doesn't mention them; mbedtls-clu
  writes only the extensions listed. The comparison tests (`ca/16`,
  `req/21`) list them explicitly.
- **`authorityKeyIdentifier = issuer` writes the key id only.** OpenSSL
  also adds the issuer name and serial; mbedtls has no API for them.
  Key identifiers are always non-critical.
- **`mbedtls-clu rand -hex` output differs cosmetically from OpenSSL's:**
  uppercase hex (OpenSSL: lowercase) and a trailing CRLF instead of LF. The
  CRLF is inherited unmodified from mbedtls's own
  `mbedtls_mpi_write_file()` library function (confirmed in
  `library/bignum.c`) — not something mbedtls-clu introduces itself.
- **`rand` has no raw-binary output mode.** Every invocation goes through
  `mbedtls_mpi_write_file()` in hex form regardless of whether `-hex` is
  passed; there is no equivalent of OpenSSL's `rand <n>` writing `<n>` raw
  bytes to stdout.
- **`x509 -text`/`ca`'s database format are not line-for-line identical to
  OpenSSL's own `-text`/`index.txt` formats**, by design — this test suite
  only ever asserts semantic/field content (via openssl-as-extractor, or
  loose `grep`-style containment on mbedtls-clu's own text output), never a
  full-text diff against OpenSSL's output.
