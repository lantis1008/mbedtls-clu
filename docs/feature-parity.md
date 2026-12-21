# Feature parity with OpenSSL

Audit of mbedtls-clu against **OpenSSL 3.5.5** (`openssl <cmd> -help`),
kept up to date with the code. Doubles as the project's todo list.

For the rationale behind deliberate gaps see
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md); per-utility
behaviour is in the other files in this directory.

## Legend

**Status**

| Mark | Meaning |
|---|---|
| ✅ | Supported, behaves like OpenSSL |
| ⚠️ | Partially supported, or present but buggy/misleading |
| ➖ | Accepted for compatibility, no effect |
| ❌ | Not supported (usage error) |

**Priority** (suggested; adjust as needed)

| Mark | Meaning |
|---|---|
| **P1** | Bug, or behaviour that contradicts our own usage text/docs — fix |
| **P2** | Missing feature with clear value for the PKI / EasyRSA use case |
| **P3** | Nice to have |
| — | Won't do / out of scope (reason given) |

Options common to almost every OpenSSL command and out of scope
everywhere are listed once under [Cross-cutting](#cross-cutting) rather than
repeated per command.

---

## Command coverage

| OpenSSL command | mbedtls-clu | Priority | Notes |
|---|---|---|---|
| `ca` | ⚠️ | | See [ca](#ca) |
| `crl` | ⚠️ | | See [crl](#crl) |
| `dhparam` | ⚠️ | | See [dhparam](#dhparam) |
| `enc` | ⚠️ | | See [enc](#enc) |
| `genpkey` | ⚠️ | | See [genpkey](#genpkey) |
| `rand` | ✅ | | See [rand](#rand) |
| `req` | ⚠️ | | See [req](#req) |
| `x509` | ⚠️ | | Display and conversion; no signing. See [x509](#x509) |
| `verify` | ⚠️ | | See [verify](#verify) |
| `pkey` | ⚠️ | | See [pkey](#pkey) |
| `ecparam` | ⚠️ | | Named curves only. See [ecparam](#ecparam) |
| `pkcs12` | ❌ | P3 | EasyRSA's `export-p12`; mbedtls has PKCS#12 *read* only, writing would be hand-rolled |
| `pkcs8` | ❌ | P3 | EasyRSA's `export-p8` (`-topk8`); a thin layer over `pkey`, but its default output is encrypted |
| `dgst` | ❌ | P3 | Hash/sign/verify files |
| `base64` | ❌ | P3 | Alias of `enc -base64` with no cipher; small once `enc -none` exists |
| `genrsa`, `rsa`, `ec` | ❌ | P3 | Legacy per-algorithm key tools; `genpkey`/`pkey` cover them. EasyRSA's `export-p1` uses `rsa` |
| `crl2pkcs7`, `pkcs7` | ❌ | P3 | EasyRSA's `export-p7` uses `crl2pkcs7 -nocrl` |
| `asn1parse` | ❌ | P3 | |
| `s_client`, `s_server`, `s_time`, `ocsp`, `cms`, `smime`, `ts`, `cmp`, `srp`, `spkac`, `speed`, `kdf`, `mac`, `pkeyutl`, `skeyutl`, `prime`, `passwd`, `nseq`, `sess_id`, `rehash`, `storeutl`, `dsa`, `dsaparam`, `gendsa`, `pkeyparam`, `rsautl`, `engine`, `fipsinstall`, `list`, `info`, `errstr`, `ciphers` | ❌ | — | Out of scope for a PKI-management CLI |

---

## Cross-cutting

| Feature | Status | Priority | Notes |
|---|---|---|---|
| `-out` defaults to stdout | ✅ | | Every command that writes. With `-out`, `-text` goes into the file, as openssl, except for `dhparam` (P3, with its text layout) |
| `-in` defaults to stdin | ✅ | | `enc`, `x509`, `crl`, `pkey` and `verify`, where openssl reads stdin |
| `-inform` enforced | ⚠️ | P3 | `crl` and `pkey` enforce it, as openssl; `x509`, `req` and `ca` read either format whatever it says, and `dhparam` has none |
| Private key file permissions | ✅ | | A new file holding a private key is owner-only (0600), an existing one keeps its mode, as openssl: `genpkey`, `req -keyout`, `pkey`, `ecparam -genkey` (`clu_open_output_private`, `pkey/03`) |
| Writing private keys as openssl 3 | ✅ | | PEM as PKCS#8 (`clu_pk_write_pkcs8_der`), DER in the traditional form: `genpkey`, `req -keyout`, `pkey` (`genpkey/12`, `pkey/01`). |
| Writing encrypted private keys (`-pass`/`-passout`/cipher flags) | ⚠️ | P3 | `genpkey`, `req -newkey`, `pkey`: openssl 3's `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2 with hmacWithSHA256, 2048 rounds), from `clu_pk_write_pkcs8_enc_der`; EasyRSA without `nopass` works (`pkey/02`, `easyrsa/07`). AES-CBC and DES-EDE3-CBC only (what mbedtls reads), no prompt, and no encrypted traditional PEM (`pkey -traditional` with a cipher) |
| Reading encrypted private keys (`-passin`) | ✅ | | `pass:`/`file:`/`env:` via the shared `clu_passphrase_read` (PKCS#8 and traditional PEM; `req/17`, `ca/11`, `pkey/01`). A bare value is rejected, as in openssl. Never logged. `fd:`/`stdin` not supported (P3) |
| `-verbose` / `-quiet` | ⚠️ | P3 | Accepted by `ca` and `verify`, where they only change messages we don't print. `genpkey` and `dhparam` lack them |
| `-config` on non-`req`/`ca` commands | ❌ | P3 | `genpkey` takes `-config` in OpenSSL |
| `$dir`-style variable expansion in config | ✅ | | `$var`, `${var}`, `$(var)`, `$section::var` and `$ENV::var`, falling back to the default section. An undefined variable is an error, as in openssl (`req/20`, `ca/14`) |
| Config comments and syntax | ✅ | | Parsed as openssl does (`clu_conf.c`): `#` comments, quotes, escapes, indentation, `\` line continuation, repeated sections merged, default-section fallback, and openssl's line-numbered errors (`req/19`, `req/20`, `ca/13`). |
| Config `.include` | ❌ | P3 | Warned about and ignored |
| `-rand`, `-writerand` | ❌ | — | mbedtls CTR-DRBG seeds itself |
| `-engine`, `-provider*`, `-propquery` | ❌ | — | No OpenSSL module system |
| `-nameopt` | ✅ | | `req`, `x509` and `crl` (`clu_name.c`, matching openssl). openssl's `ca` has no `-nameopt`. EasyRSA uses `x509 -subject -nameopt utf8,multiline` |
| `-dateopt`, `-certopt`, `-reqopt` | ✅ | | `x509` has `-dateopt` and `-certopt` (`x509/07`), `req` has `-reqopt` (`req/31`, EasyRSA's `show-req`, `easyrsa/03`), `crl` has `-dateopt` (`crl/11`). `ca -dateopt` is accepted: openssl uses it only in progress messages we don't print |

---

## genpkey

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-algorithm RSA` | ✅ | | Any case (`genpkey/11`) |
| `-algorithm EC` | ✅ | | Any case. A curve is required, as in openssl, with a clear error without one (`genpkey/11`) |
| `-algorithm ED25519` / `X25519` / `ED448` / `X448` | ❌ | P3 | mbedtls 3.6 has X25519/X448 ECDH but no EdDSA, so ED* can't be done |
| `-algorithm RSA-PSS` | ❌ | P3 | |
| `-algorithm DSA` / `DH` / `DHX` | ❌ | — | Legacy |
| `-pkeyopt rsa_keygen_bits` | ✅ | | Min 1024 |
| `-pkeyopt rsa_keygen_pubexp` | ✅ | | Decimal or `0x` hex, as openssl. An even exponent fails at once; mbedtls would search for primes forever |
| `-pkeyopt rsa_keygen_primes` | ❌ | — | mbedtls generates 2-prime RSA only |
| `-pkeyopt ec_paramgen_curve` | ✅ | | openssl's names in any case (`prime256v1`, `P-256`, `brainpoolP256r1`, ...) and mbedtls's (`secp256r1`, which openssl's `genpkey` refuses), from `clu_ec.c` (`genpkey/11`) |
| `-pkeyopt group:` (alias for curve) | ✅ | | (`genpkey/11`) |
| `-pkeyopt ec_param_enc` | ⚠️ | P3 | `named_curve` accepted; `explicit` refused with an error, since mbedtls writes named curves only (`genpkey/11`) |
| `-out` | ✅ | | Defaults to stdout |
| `-outform PEM\|DER` | ✅ | | |
| Key format | ✅ | | As openssl 3: PEM is PKCS#8, DER the traditional form, byte for byte as openssl re-encodes the key (`genpkey/12`) |
| `-outpubkey` | ✅ | | In `-outform`, before the private key, `-` for stdout. An unwritable file gives openssl's messages but exits 1, where openssl exits 0 (`genpkey/12`) |
| `-text` | ✅ | | openssl's layout (`clu_pk_print_text`), after the key in the same output, `-out` included (`genpkey/09`–`12`). |
| `-pass`, `-<cipher>` | ✅ | | PEM only; DER is written unencrypted, as openssl. See Cross-cutting (encrypted keys) |
| `-paramfile` | ✅ | | EC parameters, PEM only, as openssl; openssl's errors, including `Algorithm already set!` with `-algorithm`. EasyRSA's EC keys (`genpkey/13`, `easyrsa/05`). DH parameter files are not supported (no DH keys) |
| `-genparam` | ❌ | P3 | |
| `-quiet` / `-verbose` | ❌ | P3 | |
| `-usedevrandom` | ✅ | | mbedtls-clu extension, not in OpenSSL |

---

## req

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-new` | ✅ | | Always implied |
| `-x509` | ✅ | | |
| `-x509v1` | ✅ | | |
| `-config` | ✅ | | Plus `MBEDTLS_CONF` / `OPENSSL_CONF` |
| `-section` | ❌ | P3 | Always reads `[req]` |
| `-key` | ✅ | | |
| `-keyform` | ❌ | P3 | Format is auto-detected anyway |
| `-newkey rsa:<bits>` | ✅ | | `default_keyfile` not needed (`req/16`); a key generation failure stops `req` |
| `-newkey rsa` / `ec:<paramfile>` | ✅ | | `rsa` takes `default_bits` (else 2048); `ec:` reads an `ecparam` file, PEM only, with openssl's errors (`req/24`). DER is refused, as openssl. Explicit parameters, a certificate as the parameter file and `param:<file>` are not supported (P3) |
| `-pkeyopt` (with `-newkey`) | ✅ | | `rsa_keygen_bits`/`_pubexp`/`_primes:2`, `ec_paramgen_curve`/`group`, `ec_param_enc:named_curve`, with openssl's `Key parameter error`; `-newkey ec`, `<bits>` and any-case names (`req/25`) |
| `-keyout` with `-key` | ✅ | | A copy of the key, encrypted unless `-nodes`, as openssl; EasyRSA's `build-ca` rewrites its key this way |
| `-keyout` | ✅ | | PKCS#8, as openssl 3 (`genpkey/12`, `req/24`) |
| `-passin` | ✅ | | `pass:`/`file:`/`env:`; see Cross-cutting |
| `-passout` / config `output_password` | ✅ | | The new key is AES-256-CBC encrypted, as openssl's; no prompt, so an error without a pass phrase (`pkey/02`) |
| `-nodes` / `-noenc` / config `encrypt_key`, `encrypt_rsa_key` | ✅ | | Leave the new key unencrypted |
| Config `input_password` | ✅ | | `-passin`'s default |
| `-newkey` without `-keyout` | ✅ | | The key goes to `default_keyfile`, else stdout ahead of the request, as openssl |
| `-cipher` | ➖ | | Not an openssl 3.5 `req` option |
| `-subj` | ✅ | | Slash and comma forms. Rejects malformed segments (deliberate). Long subjects work with `-x509` (`req/22`) |
| `-subj` with a repeated attribute (`OU=One,OU=Two`) | ✅ | | Kept in order, as openssl (`req/23`). mbedtls's own parser keeps only the last, so we split it ourselves. A fragment with no `=` (`CN=a,junk`) is an error |
| `-multivalue-rdn` / multi-valued RDNs | ❌ | P3 | mbedtls can't write them |
| `-<digest>` (e.g. `-sha256`) | ✅ | | With no flag and no `default_md`, SHA-256, as openssl for RSA and EC keys (`req/25`) |
| `-days` | ✅ | | |
| `-not_before` / `-not_after` | ❌ | P3 | |
| `-set_serial` | ✅ | | Decimal or `0x` hex (`req/25`). Serial 0 is written as 0 (mbedtls wrote an empty INTEGER; `ca` too, `ca/32`). Negative and over-20-byte serials refused: mbedtls can't write them |
| `-in` | ✅ | | Writes the request back out (`-out`/stdout, `-outform`) unless `-noout`, byte-identical to openssl, with no key/digest/subject needed (`req/06`). `-x509` with `-in` is refused (see below) |
| `-in` + `-x509` (CSR → self-signed cert) | ❌ | P3 | |
| `-inform PEM\|DER` | ⚠️ | P3 | Accepted; the format is detected, not enforced as openssl does |
| `-out` | ✅ | | Defaults to stdout |
| `-outform PEM\|DER` | ✅ | | |
| `-text` | ✅ | | openssl's layout, byte for byte, for `-in`, new requests and `-x509`, into the output ahead of `-subject` (`req/31`). EasyRSA's `sign-req server` reads a request's SAN from it (`easyrsa/04`) |
| `-reqopt` | ✅ | | As `-certopt`, all but `ext_parse` (`req/31`) |
| `-noout` | ✅ | | |
| `-subject` | ✅ | | To the output ahead of the request/cert, as openssl; also for new requests and `-x509` (`req/27`). EasyRSA's `sign-req` needs it for its default server SAN (`easyrsa/01`) |
| `-nameopt` | ✅ | | openssl's whole option table and output, compared over 4 awkward names × 36 option sets (`req/27`) |
| `-pubkey` | ❌ | P3 | |
| `-modulus` | ❌ | P3 | |
| `-verify` | ✅ | | openssl's messages and streams, for `-in` and new requests; a bad signature is warned about whenever `-in` reads one (`req/25`) |
| `-CA` / `-CAkey` | ❌ | P3 | Sign with a CA directly from `req` (OpenSSL 3 feature); `ca` covers this |
| `-addext` | ✅ | | Requests and `-x509`, as openssl: replaces the section's value at the end; repeated keys refused (`req/30`) |
| `-extensions` / `-reqexts` | ✅ | | Choose the section for a request or `-x509` (`req/30`) |
| `-copy_extensions` | ❌ | P3 | Needs `-in` with `-x509`, which isn't supported |
| Config `x509_extensions` (with `-x509`) | ✅ | | Same builder as `ca`: openssl 3.5's order, default SKI and key identifier rules (`req/21`, `req/29`) |
| Config `req_extensions` (CSR extensions) | ✅ | | Same builder as certificates, without default key identifiers; `none` writes an empty SKI/AKI as openssl (`req/30`, `easyrsa/04`) |
| Config `distinguished_name` | ✅ | | As `openssl req -batch -utf8`: the section's field order, `N.` repeats, `_value`/`_default` (with the default-section fallback), `_min`/`_max`, openssl's per-attribute limits and string types (`req/28`) |
| Config `prompt = no` | ✅ | | The section's keys are the subject (`req/28`); `+` fields are split, as multi-valued RDNs are |
| Interactive DN entry | ➖ | — | Always batch |
| `-batch`, `-utf8` | ➖ | | |
| `-sigopt` (e.g. RSA-PSS) | ❌ | P3 | |
| `-newhdr`, `-precert`, `-vfyopt`, `-keygen_engine`, `-multivalue-rdn` | ❌ | — | |

---

## x509

Display and conversion, as `openssl x509` without signing. `x509/07` compares every option with openssl.

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-in` | ✅ | | stdin when omitted |
| `-noout` | ✅ | | Without it the certificate is written, as openssl |
| `-text` | ✅ | | openssl's layout, line for line (`clu_text.c`, `x509/06`), so scripts that `sed` it work; EasyRSA reads the EKU and SAN sections (`easyrsa/01`). Extensions beyond the ones we decode print raw (P3) |
| `-nameopt` | ✅ | | For the names in `-text` |
| Printing in command-line order | ✅ | | As openssl, each option once at its last position |
| `-serial` | ✅ | | Uppercase hex, as openssl |
| `-subject` / `-issuer` | ✅ | | With `-nameopt`; EasyRSA's `renew`, `show-*` and `revoke` use them (`easyrsa/03`) |
| `-startdate` / `-enddate` / `-dates` | ✅ | | With `-dateopt`. Scripts read a certificate's expiry with `-enddate` |
| `-checkend <secs>` | ✅ | | |
| `-fingerprint` (+ `-<digest>`) | ✅ | | |
| `-pubkey` | ✅ | | |
| `-out` / `-outform` / `-inform` (PEM↔DER conversion) | ⚠️ | P3 | `-inform` isn't enforced: either format is read, where openssl fails (`Could not find certificate from …`) |
| `-ext <list>` | ❌ | P3 | Print selected extensions |
| `-email` | ❌ | P3 | |
| `-modulus` | ✅ | | |
| `-purpose` | ❌ | P3 | |
| `-hash` / `-subject_hash` / `-issuer_hash` (+ `_old`) | ❌ | P3 | Needed for `c_rehash`-style CA dirs. Requires OpenSSL's canonical-name SHA1 algorithm |
| `-checkhost` / `-checkemail` / `-checkip` | ❌ | P3 | |
| `-ocspid` / `-ocsp_uri` | ❌ | P3 | |
| `-alias` | ❌ | — | |
| `-certopt` | ✅ | | All of openssl's but `ext_parse`. EasyRSA's `show-*` use `no_pubkey,no_sigdump` |
| `-dateopt` | ✅ | | `rfc_822`, `iso_8601`; EasyRSA uses `iso_8601` |
| `-req` + `-CA`/`-CAkey`/`-CAserial`/`-CAcreateserial` (micro-CA signing) | ❌ | P3 | `ca` covers this |
| `-signkey` / `-key` (self-sign) | ❌ | P3 | |
| `-x509toreq` | ❌ | P3 | |
| `-new`, `-set_serial`, `-next_serial`, `-days`, `-not_before`/`-not_after`, `-preserve_dates`, `-set_issuer`, `-set_subject`/`-subj`, `-force_pubkey`, `-clrext`, `-extfile`, `-extensions`, `-copy_extensions`, `-sigopt` | ❌ | P3 | Cert-writing side of `x509`; only worth doing alongside micro-CA signing |
| `-trustout`, `-setalias`, `-addtrust`, `-addreject`, `-clrtrust`, `-clrreject` | ❌ | — | OpenSSL "trusted certificate" format |
| `-badsig`, `-nocert`, `-passin`, `-keyform`, `-CAform`, `-CAkeyform`, `-vfyopt` | ❌ | — | |

---

## ca

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-config` | ✅ | | |
| `-in` / positional `certreq` | ✅ | | One CSR only |
| Multiple `certreq`s / `-infiles` | ❌ | P3 | |
| `-inform PEM\|DER` | ✅ | | |
| `-out` | ✅ | | |
| `-outdir` | ✅ | | Replaces `new_certs_dir` (`ca/29`) |
| Writing issued certs to `new_certs_dir/<serial>.pem` | ✅ | | As openssl: required when signing, must be a directory, the same bytes as `-out`; nothing is left there if signing fails (`ca/29`) |
| `serial` file format | ✅ | | Uppercase hex with LF, as openssl (`ca/19`) |
| Database (`index.txt`, `.attr`, `.old` copies) | ✅ | | Same files and layout as openssl, and the two tools share a database (`ca/08`, `ca/19`). With `ca_db.c`: a line without 6 fields is rejected with its line number; the DN column matches openssl's (`ca/20`); saves are atomic, so `index.txt` survives a failed write (`ca/21`); unique_subject only counts valid entries, so a revoked subject can be reissued (`ca/18`). A failed save writes no certificate and leaves the serial alone, as openssl (`ca/21`). Dates pivot at 50 and an expiry from 2050 is stored with a 4-digit year, as openssl (`ca/22`) |
| Text ahead of the certificate / `-notext` | ✅ | | Without `-notext` the certificate (in `-out` and `new_certs_dir`) starts with `X509_print`'s text, as openssl's, names in its compat form (`ca/29`) |
| `-keyfile` | ✅ | | |
| `-keyform` | ❌ | P3 | |
| `-cert` | ✅ | | |
| `-certform` | ❌ | — | No effect in OpenSSL either |
| `-passin` | ✅ | | `pass:`/`file:`/`env:`; see Cross-cutting |
| `-key` (passphrase) | ❌ | P3 | |
| `-md` | ✅ | | |
| `-days` | ✅ | | |
| `-startdate` / `-enddate` | ✅ | | |
| `-not_before` / `-not_after` (aliases) | ❌ | P3 | Trivial |
| `-subj` | ❌ | P3 | Override the CSR subject |
| Subject and issuer names | ✅ | | Copied from the CSR and CA certificate as parsed: order, repeated attributes, string types and long names are kept (`ca/17`). A multi-valued RDN is written as separate RDNs, with a warning |
| `-selfsign` | ❌ | P3 | |
| `-ss_cert`, `-spkac` | ❌ | — | |
| `-extensions` | ✅ | | In the `-extfile` file if given, else in the config (`ca/27`) |
| `-extfile` | ✅ | | Replaces the config's extension section, as openssl (`ca/13`, `ca/25`) |
| Config `x509_extensions` | ✅ | | SKI, AKI, basicConstraints, keyUsage, extendedKeyUsage, nsCertType, subjectAltName, in the section's order as openssl 3.5 writes them. EasyRSA's certificates match openssl's extension for extension (`ca/16`, `ca/26`, `easyrsa/01`–`03`) |
| Extension criticality | ✅ | | Follows `critical,` in the config, as openssl. Key identifiers are always non-critical |
| Extension value checking | ✅ | | Unknown values are an error, as openssl (`Error in extension keyUsage = …: unknown value bogus`). EKU takes openssl's names or dotted OIDs. Names match case-insensitively (openssl is case-sensitive) |
| `authorityKeyIdentifier` | ✅ | | `keyid`/`issuer` with `:always` as openssl: the CA's own SKI, the CA certificate's issuer and serial, the self-signed rules (`ca/26`, `req/29`) |
| Default SKI/AKI | ✅ | | Added as openssl 3.5 does for a v3 certificate (`ca/26`, `req/29`) |
| Extension `subjectAltName` | ✅ | | `DNS`, `IP` (v4/v6), `email`, `URI`, `RID`, inline or `@section`, in config sections and `-extfile`; DER matches openssl (`req/26`, `ca/25`). `email:copy`/`move`, `dirName`, `otherName` refused (P3). Requests carry one through `req_extensions`/`-addext`, and `ca` copies it with `copy_extensions` |
| Extensions `crlDistributionPoints`, `authorityInfoAccess`, `certificatePolicies`, `nameConstraints`, `issuerAltName`, `nsComment` | ❌ | P3 | |
| Config `copy_extensions` | ✅ | | `none`, `copy`, `copyall`, as openssl, any extension type, byte for byte; requests with critical extensions mbedtls can't parse are accepted (`ca/27`, `easyrsa/04`) |
| Request signature check | ✅ | | Refused with openssl's "Signature did not match the certificate request". openssl then exits 0 having issued nothing; we exit 1 (`ca/30`) |
| Config `policy` enforcement | ✅ | | `optional`/`supplied`/`match`, openssl's messages; the subject is rebuilt in the policy's order, unlisted fields dropped, a `match` field taken from the CA certificate. Required to sign, as openssl. Same subject and database DN as openssl (`ca/30`) |
| `-policy` | ✅ | | (`ca/30`) |
| `-name` / `-section` | ❌ | P3 | Rejected with "not supported"; always uses `default_ca` |
| Config `unique_subject` | ✅ | | As openssl: `index.txt.attr`'s value wins, then the config's, else yes (`ca/29`, `ca/18`) |
| Missing `index.txt.attr` | ✅ | | Treated as empty, then written, as openssl (`ca/29`) |
| Config `preserve` / `-preserveDN` | ✅ | | `-preserveDN` keeps the request's subject (after the policy's checks). The config's `preserve` is ignored, as by openssl 3.5 (`ca/30`, `ca/17`, `ca/20`) |
| Config `email_in_dn` / `-noemailDN` | ✅ | | (`ca/30`) |
| `-create_serial` / `-rand_serial` (and config `rand_serial`) | ❌ | P3 | |
| `-batch` / `-utf8` | ➖ | | |
| `-nodes` / `-noenc` | ➖ | | Accepted but not valid OpenSSL `ca` flags, and undocumented. Harmless |
| `-msie_hack` | ❌ | — | |
| `-gencrl` | ✅ | | |
| `-crldays` | ✅ | | `-crl_days` is still accepted as an alias (`ca/23`) |
| `-crlhours` / `-crlsec` | ✅ | | With config `default_crl_hours`. With none of them and no `default_crl_days`, `-gencrl` fails as openssl does (`ca/28`) |
| `-crl_lastupdate` / `-crl_nextupdate` | ❌ | P3 | |
| `-crlexts` / config `crl_extensions` | ✅ | | The same extension keys as certificates, no defaults; DER matches openssl's, EasyRSA's AKI included. Without a section, a CRL number or a revocation reason the CRL is v1 with no extensions, as openssl's (`ca/28`, `ca/15`) |
| CRL Number extension / config `crlnumber` file | ✅ | | After the section's extensions; the file goes up by one with a `.old` copy, committed only once the output opens (`ca/28`) |
| `-revoke` | ✅ | | |
| `-crl_reason` | ✅ | | Stored as `date,reason` and written as a reasonCode CRL entry extension, both matching openssl, which can read our database and we its (`ca/23`). Revoking twice is refused, as openssl |
| `-crl_hold` / `-crl_compromise` / `-crl_CA_compromise` | ❌ | P3 | Follow-on to `-crl_reason` |
| `-valid` | ❌ | P3 | |
| `-status <serial>` | ✅ | | openssl's messages, padding and exit code (always 1); leading zeros ignored, as openssl's index (also for `-revoke`'s lookup). EasyRSA's default random serials need it (`ca/31`, `easyrsa/06`) |
| `-updatedb` | ✅ | | Marks expired entries `E`, printing `<serial>=Expired` to stderr, alone or before another operation. Other saves don't mark them, as openssl (`ca/09`, `ca/22`) |
| `-sigopt` / `-vfyopt` | ❌ | — | |
| `-verbose` / `-quiet` / `-dateopt` | ✅ | | Accepted: they change only openssl's progress messages, which we don't print |
| Revocation-date year handling | ✅ | | Two-digit years pivot at 50, as RFC 5280 (`ca_time_expand`, `ca/22`) |

---

## crl

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-in` | ✅ | | stdin when omitted, as openssl |
| `-inform` | ✅ | | Enforced, as openssl (`crl/11`) |
| `-out` / `-outform` | ✅ | | The text goes into `-out` too, ahead of the CRL; fields to stdout, as openssl (`crl/11`) |
| `-noout` | ✅ | | |
| `-text` | ✅ | | openssl's `X509_CRL_print_ex` byte for byte: CRL and entry extensions (AKI, CRL Number, Delta CRL Indicator, Reason Code decoded), `-nameopt` (`crl/11`, EasyRSA's `show-crl` in `easyrsa/03`) |
| `-issuer` | ✅ | | With `-nameopt` |
| `-lastupdate` / `-nextupdate` | ✅ | | openssl's form (`nextUpdate=Dec 23 07:26:26 2026 GMT`, or `NONE`), `-dateopt` |
| Printing order | ✅ | | Fields in command-line order, then the text, as openssl |
| `-verify` + `-CAfile` | ✅ | | `-CAfile` implies `-verify`; openssl's messages (`verify OK`, `verify failure`, `Error getting CRL issuer certificate`), checked before anything prints |
| `-crlnumber` | ✅ | | `crlNumber=0x0F` or `crlNumber=<NONE>`, as openssl (`ca/28`) |
| `-fingerprint` (+ `-<digest>`) | ✅ | | The digest named as openssl's `crl` names it (`SHA2-256`) |
| `-hash` / `-hash_old` | ❌ | P3 | |
| `-CApath` / `-CAstore` / `-no-CA*` | ❌ | — | No hash-dir trust model in mbedtls |
| `-key` / `-keyform` / `-gendelta` / `-badsig` | ❌ | — | |
| `-dateopt` / `-nameopt` | ✅ | | (`crl/11`) |

---

## verify

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `cert...` / stdin | ✅ | | The first certificate of each file, as openssl |
| Output, error codes and order | ✅ | | openssl's, byte for byte, with the errors that let verification go on (`verify/01`). EasyRSA's `verify-cert` (`easyrsa/03`) |
| `-CAfile` | ✅ | | The last one counts; its CRLs are used too, as openssl |
| `-trusted` / `-untrusted` | ✅ | | Repeatable. Only a self-signed trusted certificate ends a chain, unless `-partial_chain` |
| `-CRLfile` / `-crl_check` / `-crl_check_all` | ✅ | | Errors 3, 8, 11, 12, 23, 35 |
| `-purpose` | ⚠️ | P3 | `sslclient`, `sslserver`, `nssslserver`, `crlsign`, `any`. The S/MIME, OCSP, timestamp and code-signing purposes are refused |
| `-verify_hostname` | ✅ | | |
| `-verify_email` / `-verify_ip` | ❌ | P3 | |
| `-attime` / `-no_check_time` | ✅ | | `-attime` wins, as openssl |
| `-partial_chain` / `-show_chain` / `-nameopt` | ✅ | | |
| `-verbose` / `-trusted_first` / `-no-CA*` | ✅ | | Accepted; no default store |
| `-CApath` / `-CAstore` | ❌ | — | No hash-dir trust model in mbedtls |
| `-verify_depth` / `-auth_level` / `-policy*` / `-x509_strict` / `-ignore_critical` / `-check_ss_sig` / `-use_deltas` / `-crl_download` | ❌ | P3 | |
| Non-CA or path-length-exceeded issuers | ⚠️ | — | mbedtls won't build such a chain: error 20, not openssl's 24/25 |

---

## pkey

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-in` / stdin | ✅ | | |
| `-inform` | ✅ | | Either format when omitted; enforced once given, as openssl |
| `-passin` | ✅ | | Encrypted PKCS#8 and legacy encrypted PEM |
| `-pubin` / `-pubout` | ✅ | | |
| `-out` / `-outform` | ✅ | | The key, then the text, into `-out`, as openssl |
| PKCS#8 output (the default) | ✅ | | Written by `clu_pk_write_pkcs8_der`, byte for byte as openssl (`pkey/01`) |
| `-traditional` | ✅ | | DER is always the traditional form, as openssl |
| `-noout` / `-text` / `-text_pub` | ✅ | | openssl's text for RSA and EC (`clu_pk_print_text`) |
| `-check` / `-pubcheck` | ✅ | | |
| openssl's warnings and errors | ✅ | | `-traditional`, `-passout`, `-text` with DER, unreadable keys (`pkey/01`) |
| Cipher options / `-passout` (writing an encrypted key) | ✅ | | Encrypted PKCS#8, with openssl's errors (`pkey/02`) |
| `-traditional` with a cipher | ❌ | P3 | openssl's `Proc-Type: 4,ENCRYPTED` PEM; refused |
| Pass phrase prompt | ❌ | P3 | `-passin` is needed |
| `-ec_conv_form compressed\|hybrid` / `-ec_param_enc explicit` | ❌ | P3 | mbedtls writes uncompressed points and named curves |
| Key types other than RSA and EC | ❌ | — | |

---

## ecparam

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-name` | ✅ | | openssl's names (short names in any case, NIST names), plus `secp192r1`/`secp256r1` with openssl's rename message (`ecparam/01`) |
| `-list_curves` | ✅ | | openssl's lines for the curves mbedtls has, into `-out` |
| `-in` / `-inform` / stdin | ✅ | | PEM by default, as openssl. On stdin a failure says `<stdin>` where openssl says `<NULL>` |
| `-out` / `-outform` | ✅ | | Text, then parameters, then the key, into `-out` |
| `-text` / `-noout` | ✅ | | |
| `-genkey` | ✅ | | Traditional `EC PRIVATE KEY`, as openssl's `ecparam`, byte for byte as openssl re-encodes it |
| `-check` / `-check_named` | ✅ | | Always `ok`: mbedtls's curves are built in |
| `-param_enc explicit` / reading explicit parameters | ❌ | — | mbedtls has named curves only |
| `-conv_form compressed\|hybrid` | ⚠️ | — | No effect without `-genkey`, as openssl; refused with it, since mbedtls writes uncompressed points |
| `-no_seed` | ✅ | | Accepted; only explicit parameters have a seed |
| Curves openssl has and mbedtls doesn't (`secp112r1`, `sect*`, ...) | ❌ | — | |
| `-rand` / `-writerand` / `-engine` / providers | ❌ | — | |

---

## dhparam

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `numbits` | ✅ | | Default 2048 |
| `-2` / `-3` / `-5` | ✅ | | |
| `-in` | ✅ | | |
| `-inform PEM\|DER` | ❌ | P3 | |
| `-out` | ✅ | | Defaults to stdout |
| `-outform PEM\|DER` | ✅ | | |
| `-check` | ✅ | | |
| `-noout` | ✅ | | Suppresses the parameters but not `-text`, as openssl (`dhparam/12`) |
| `-text` | ⚠️ | P3 | Its own layout (tabs, uppercase hex, a leading blank line), not openssl's, and to stdout even with `-out`. Nothing we know of parses it |
| `-dsaparam` | ❌ | — | |
| `-verbose` / `-quiet` | ❌ | P3 | |

---

## rand

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `num` | ✅ | | |
| `num` with `K`/`M`/`G`/`T` suffix | ❌ | P3 | |
| `-hex` | ✅ | | Lower-case, one line, LF (`rand/01`) |
| Raw binary output (no `-hex`) | ✅ | | The default, as openssl (`rand/02`) |
| `-base64` | ✅ | | Wrapped at 64 characters (`rand/01`) |
| `-out` | ✅ | | (`rand/02`) |

---

## enc

| Option / feature | Status | Priority | Notes |
|---|---|---|---|
| `-help` | ✅ | | |
| `-e` / `-d` | ✅ | | |
| `-in` / `-out` (with stdin/stdout fallback) | ✅ | | |
| `-k` / `-kfile` | ✅ | | |
| `-pass pass:` / `file:` | ✅ | | |
| `-pass env:` / `fd:` / `stdin` | ⚠️ | P3 | `env:` supported (shared source parser); `fd:`/`stdin` not |
| `-p` / `-P` | ✅ | | |
| `-a` / `-base64` / `-A` | ⚠️ | P3 | Works, but isn't streamed (whole input buffered in memory) |
| `-salt` / `-nosalt` | ✅ | | |
| `-S` | ⚠️ | P3 | The salt is used, but the `Salted__` header is still written; openssl 3.5 writes bare ciphertext with `-S`, and expects it when decrypting |
| `-saltlen` | ❌ | P3 | |
| `-K` / `-iv` | ✅ | | |
| `-md` | ✅ | | |
| `-pbkdf2` / `-iter` | ✅ | | Without them, openssl's warning about the legacy key derivation, on stderr (`enc/12`) |
| `-nopad` | ✅ | | |
| `-aes-{128,192,256}-{cbc,cfb,ofb,ctr}` | ✅ | | |
| AES-ECB | ❌ | — | Deliberately excluded |
| AES-CFB1 / CFB8 | ❌ | — | Not exposed by mbedtls |
| Camellia / ARIA / ChaCha20 | ❌ | P3 | Available in mbedtls |
| DES / 3DES / Blowfish / CAST | ❌ | — | Legacy |
| `-none` | ❌ | P3 | Would make a `base64` command trivial |
| `-list` / `-ciphers` | ❌ | P3 | Trivial |
| `-v` / `-debug` / `-bufsize` | ❌ | P3 | |
| `-z` | ❌ | — | No zlib |
| `-skeyopt` / `-skeymgmt` | ❌ | — | OpenSSL provider feature |

---

## Suggested order of work

EasyRSA first, then correctness, then breadth. Done items are removed; they're
in the git history. EasyRSA's PKI, request and revocation commands are
covered, so what remains is its exports, and openssl's output.

1. **EasyRSA's exports**: `pkcs8`/`rsa` (thin layers over `pkey`; `export-p1` needs
   `rsa -traditional` with a cipher), `crl2pkcs7 -nocrl`, `pkcs12 -export`.
2. **The P3 long tail**: `-inform` enforced everywhere; `dhparam -text`; the rest of the
   P3 rows.
