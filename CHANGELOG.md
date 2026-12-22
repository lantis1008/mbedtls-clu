# Changelog

Notable changes to mbedtls-clu, newest first. Versions follow
[Semantic Versioning](https://semver.org/): a new major version means output,
defaults or exit codes changed in a way a script could notice.

## Unreleased

## 2.0.1 (2026-12-22)

### Fixed

- Building with musl (OpenWrt) and GCC 14 or later: `strcasestr`, which musl
  only declares with `_GNU_SOURCE`, was used undeclared. Older compilers only
  warned, and assumed it returned an `int`, so on 64-bit targets the check
  that refuses AEAD ciphers (`-aes-256-gcm`, ...) truncated its pointer.

## 2.0.0 (2026-12-22)

mbedtls-clu now aims to match OpenSSL 3.5's options and output wherever a
script could read them, so EasyRSA 3 runs on it in place of `openssl`. Much
of what it prints has changed to do that.

### Changed (may need changes in scripts)

- **Text output is OpenSSL's, byte for byte.** `x509 -text`, `req -text` and
  `crl -text` print OpenSSL's layouts instead of mbedtls's own (for example,
  `x509 -text` has no `expires on` line). Names print as OpenSSL prints them,
  with `-nameopt`.
- **Printed fields use OpenSSL's formats.** `x509 -serial` is uppercase hex
  without colons; `crl -lastupdate`/`-nextupdate` print
  `nextUpdate=Dec 23 07:26:26 2026 GMT` instead of
  `YYYY-MM-DD HH:MM:SS UTC`. Printing options are printed in command-line
  order.
- **Private keys are written as OpenSSL 3 writes them**: PEM as PKCS#8
  (`BEGIN PRIVATE KEY`, not `BEGIN RSA PRIVATE KEY`), DER in the traditional
  form. Keys in the old form are still read.
- **`req -newkey` encrypts the new key** (AES-256-CBC) unless `-nodes` or
  `-noenc` is given, as OpenSSL does. There is no prompt, so it needs
  `-passout` or the config's `output_password`. Without `-keyout`, the key
  goes to the config's `default_keyfile`, else stdout.
- **Output goes to stdout when `-out` is omitted**, for every command, and
  status messages and errors go to stderr.
- **`rand` writes raw bytes** by default; `-hex` gives lowercase hex.
- **Option errors are OpenSSL's**: `<command>: Unknown option: -x` and
  `Use -help for summary.` on stderr, instead of the usage text. `-help`
  prints the usage on stdout.
- **New private key files are owner-only** (mode 0600), as OpenSSL creates
  them: `genpkey`, `req -keyout`, `pkey` and `ecparam -genkey`. They were
  created with the umask's mode, usually world-readable.
- **`enc` warns about the legacy key derivation** on stderr, as OpenSSL,
  unless `-pbkdf2` or `-iter` is given.
- **`ca`** writes the certificate's text ahead of it unless `-notext`, and a
  copy to `new_certs_dir`. It checks the request's signature and builds the
  subject by the config's `policy`. CRLs are version 1 unless an extension,
  CRL number or revocation reason needs version 2, and there's no default CRL
  lifetime: give `default_crl_days`, `-crldays`, `-crlhours` or `-crlsec`. The
  serial file ends in LF, not CRLF. `-revoke` refuses a certificate that is
  already revoked.
- **Config files are parsed as OpenSSL parses them**: comments, quoting,
  escapes, line continuation, variables and line-numbered errors. `-config`
  takes precedence over `MBEDTLS_CONF`/`OPENSSL_CONF`.
- **`req`** signs with SHA-256 when no digest is given, builds the subject
  from the config as `openssl req -batch` does, and reads `-newkey ec:` files
  in PEM only.
- **`genpkey -algorithm EC` needs a curve** (`ec_paramgen_curve`) and
  refuses explicit curve parameters, as OpenSSL.
- **Building** needs mbedtls 3.6.x, and the build stops with one clear error
  for any other version or a config without a module it uses. libericstools
  is no longer used (`STATIC_LIBS` is ignored), and `CFLAGS` defaults to `-Os`
  instead of forcing it.

### Added

- New utilities: `verify` (chains, CRLs, `-purpose`, `-verify_hostname`,
  `-attime`, `-partial_chain`), `pkey` (conversion, `-text`, `-check`,
  public keys, encrypted keys) and `ecparam` (named curves, `-genkey`,
  `-list_curves`).
- Encrypted private keys: `genpkey -pass` with a cipher, `pkey -passout`,
  `req -passout`; read back with `-passin` (`pass:`, `file:`, `env:`).
- Certificate extensions as OpenSSL 3.5 writes them: subjectAltName (DNS,
  IP, email, URI, RID, `@section`), default key identifiers, `-extfile`,
  `-addext`, request extensions (`req_extensions`, `-reqexts`) and `ca`'s
  `copy_extensions`.
- `ca`: `-status`, `-updatedb`, `-crl_reason`, `-crlexts`/`crl_extensions`,
  `crlnumber`, `-policy`, `-preserveDN`, `-notext`, `-outdir`.
- `req`: `-subject`, `-text`, `-verify`, `-pkeyopt`, `-set_serial` in hex,
  `-newkey ec` and a bare bit size, slash-style `-subj`.
- `x509`: OpenSSL's printing options, `-certopt`, `-dateopt`, `-checkend`,
  `-fingerprint`, PEM/DER output.
- `crl`: `-crlnumber`, `-fingerprint`, `-nameopt`, `-dateopt`; `-CAfile`
  implies `-verify`.
- `rand`: `-base64` and `-out`.
- `genpkey`: `-paramfile`, `-outpubkey`, `rsa_keygen_pubexp`, OpenSSL's curve
  names.
- `make install` (with `PREFIX`, `DESTDIR` and `BIN_NAME`), and a git
  checkout's commit in `mbedtls version`.
- An OpenSSL comparison test suite, including EasyRSA 3 runs.

### Fixed

- A heap overflow printing an EC public key with `genpkey -text`.
- Serial number 0 is written as a valid INTEGER.
- `req -x509`'s random serials are 159 bits, as OpenSSL; 20 random bytes
  could encode as 21, over RFC 5280's limit.
- An even RSA public exponent no longer makes key generation hang.
- `ca` saves its database atomically, and saves it before writing the
  certificate. Two-digit years pivot at 50, and dates from 2050 on are kept.
  A revoked subject can be issued again.
- Building with GCC 14 and later.
- The error printed with `-help`.
- Utilities built without a needed mbedtls module no longer exit 0 having
  done nothing; the build fails instead.

## 1.2.0 (2026-08-25)

- Added `enc` (OpenSSL-compatible file encryption) and `crl` (display and
  verification).
- `req` accepts OpenSSL's slash syntax for the subject.
- Fixed `dhparam -in` being ignored without `-check`, revoking serials longer
  than one byte, `req`'s digitalSignature key usage, and freeing unset
  entropy in `genpkey`.
- Added documentation and the test suite.

## 1.1.0 (2025-06-20)

- Builds against mbedtls 3.6.3.

## 1.0.2 (2024-11-06)

- `req -x509v1` creates a version 1 certificate.

## 1.0.1 (2024-04-04)

- Imported libericstools, allowing static linking.

## 1.0.0 (2024-02-03)

- First release.
