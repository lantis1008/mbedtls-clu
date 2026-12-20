# Config file format (`-config`)

`req` and `ca` both accept `-config <file>`, an OpenSSL-`openssl.cnf`-style
config file. It is optional for `req` (only used for defaults/extensions);
it is what supplies `ca`'s CA state (database, serial, directories) since
`ca` has no equivalent of the individual `-database`/`-new_certs_dir`-style
flags OpenSSL offers as alternatives.

## Format

INI-style `[section]` / `tag = value` text, parsed by `clu_conf.c` with
the same syntax as OpenSSL's own parser:

- `#` starts a comment, except inside quotes or escaped as `\#`.
- Values may be wrapped in `"…"` or `'…'` (as EasyRSA's
  `expand_ssl_config()` sometimes emits); the quotes are stripped.
  `\n`, `\t`, `\r` and `\b` are escapes, and `\` at the end of a line
  continues it onto the next.
- Leading whitespace is ignored, so headers and keys may be indented.
- `$var` or `${var}` is replaced by `var` from the same section, else from
  the default section (the keys before the first header). `$section::var`
  reads another section and `$ENV::var` an environment variable. So
  `database = $dir/index.txt` works as in `openssl.cnf`.
- If a key appears twice the last wins, and a repeated `[section]` is
  merged into one.
- A key missing from `[req]` or the CA section is taken from the default
  section, as in OpenSSL. Keys in the DN defaults and extensions sections
  are not.
- A line without `=`, or a variable with no value, is an error that names
  the line, as in OpenSSL. `.include` is not supported: it is warned about
  and skipped.

## `MBEDTLS_CONF` / `OPENSSL_CONF` environment variables

In addition to `-config`, the config file path can be set via the
`MBEDTLS_CONF` environment variable. When built with
`OPENSSL_ENV_CONF_COMPAT` (the Makefile's default), `OPENSSL_CONF` is also
honored as a fallback — `MBEDTLS_CONF` wins if both are set. Command-line
`-config` overrides both. An empty variable counts as unset, as in openssl.

## `[req]` section — read by `req`

```ini
[req]
distinguished_name = req_distinguished_name   # tag naming the DN section
prompt             = yes                      # "no": the DN section's keys are the subject
x509_extensions     = v3_ext                  # the certificate's extensions section (-x509)
req_extensions      = v3_req                  # the request's extensions section
default_md           = sha256                 # digest, if no -<digest> flag given on the CLI
default_bits          = 2048                  # -newkey rsa with no size
default_keyfile        = key.pem              # the key: -key's default, or where -newkey writes without -keyout
encrypt_key            = no                   # -newkey: don't encrypt the key (as -nodes); encrypt_rsa_key too
output_password        = secret               # -newkey: the new key's pass phrase, if no -passout
input_password         = secret               # -key: its pass phrase, if no -passin
```

### DN section (named by `distinguished_name`)

Without `-subj`, `req` builds the subject from this section as `openssl req
-batch` does. Each field is a key naming an attribute (its value is the
prompt text, unused); the subject takes the fields in the section's order,
each from `<field>_value` or else `<field>_default`. A field with neither,
or whose `_value` is `.`, is left out, as is a field whose name isn't an
attribute openssl knows (names are case-sensitive). A `N.` prefix lets an
attribute repeat. `<field>_min`/`_max` bound the length, on top of
openssl's own limits (`C` is 2 characters, `CN`/`O`/`OU` at most 64, ...)
and string types (`C` and `serialNumber` are PrintableStrings,
`emailAddress` and `DC` ASCII). `_value`, `_default`, `_min` and `_max`
also fall back to the default section. No fields at all is an error.

```ini
[req_distinguished_name]
countryName                    = Country Name (2 letter code)
countryName_default            = GB
countryName_min                = 2
countryName_max                = 2
0.organizationName             = Organization Name
0.organizationName_default     = mbedtls-clu Tests
1.organizationName             = Second Organization Name
1.organizationName_default     = Example Ltd
organizationalUnitName         = Organizational Unit Name
organizationalUnitName_default = QA
commonName                     = Common Name
commonName_default             = conf-test.example.com
emailAddress                   = Email Address
emailAddress_default           = qa@example.com
```

With `prompt = no`, each key is an attribute and its value the field's:

```ini
[req_distinguished_name]
C  = GB
O  = mbedtls-clu Tests
CN = conf-test.example.com
```

Values are written as UTF-8, as `openssl req -utf8` writes them.

### Extensions sections (named by `x509_extensions` and `req_extensions`)

`req -x509` reads `x509_extensions`; a request reads `req_extensions`.
`-extensions` (or its alias `-reqexts`) names another section instead.
`-addext 'key = value'`, which may be repeated, adds one more: it replaces
the section's value for that key, moving it to the end. A repeated `-addext`
key is an error, as is a key we don't support. A section that is named but
missing is an error, as in OpenSSL.

```ini
[v3_ext]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
basicConstraints        = critical,CA:TRUE
keyUsage                 = critical,digitalSignature,keyCertSign
extendedKeyUsage          = serverAuth
nsCertType                 = server
subjectAltName            = DNS:www.example.com, IP:192.0.2.1
```

`req` and `ca` share the same extension builder, with openssl's syntax:

Extensions are written as OpenSSL 3.5 writes them (`req/29`, `ca/26`): in the
section's order, except that a `subjectKeyIdentifier` listed after
`authorityKeyIdentifier` swaps places with it. A v3 certificate also gets
`subjectKeyIdentifier = hash` if the section doesn't name one, and, unless
self-signed, `authorityKeyIdentifier = keyid, issuer` (not with `-x509v1`,
which writes a v3 certificate only when there are extensions). A request
gets no defaults. Keys other than the ones below are ignored in a section.

- Each value is a comma-separated list. A leading `critical` marks the
  extension critical; otherwise it isn't.
- `basicConstraints`: `CA:TRUE|FALSE` (also `yes`/`no`), `pathlen:N`.
- `subjectKeyIdentifier`: `hash` or `none`.
- `authorityKeyIdentifier`: `keyid`, `issuer` (with optional `:always`) or
  `none`. A request can't have one: `none` writes it empty, as OpenSSL
  does, and any other value is an error. `keyid` is the issuing CA certificate's own subjectKeyIdentifier
  (in `req -x509`, a hash of the key); `keyid:always` fails if the CA
  certificate has none. `issuer` writes the CA certificate's issuer name and
  serial when there is no key id, `issuer:always` whenever. In a
  self-signed certificate both are left out unless `:always`. If nothing is
  left, the extension isn't written.
- `keyUsage`: `digitalSignature`, `nonRepudiation`, `keyEncipherment`,
  `dataEncipherment`, `keyAgreement`, `keyCertSign`, `cRLSign`,
  `encipherOnly`, `decipherOnly`.
- `extendedKeyUsage`: `serverAuth`, `clientAuth`, `codeSigning`,
  `emailProtection`, `timeStamping`, `OCSPSigning`, `anyExtendedKeyUsage`,
  or a dotted OID such as `1.3.6.1.4.1.311.20.2.2`.
- `nsCertType`: `client`, `server`, `email`, `objsign`, `reserved`,
  `sslCA`, `emailCA`, `objCA`.
- `subjectAltName`: `DNS:`, `IP:` (IPv4 or IPv6), `email:`, `URI:` and
  `RID:` (a dotted OID) entries, in the order given. Or `@section`, naming
  a section whose keys are the types, with any `.suffix` ignored so a type
  can repeat (`DNS.1 = a.example.com`, `DNS.2 = b.example.com`). In `ca`,
  the section is looked up in the file the value came from (`-extfile` or
  the config). `email:copy`/`email:move`, `dirName:` and `otherName:` are
  refused.

Names match case-insensitively. An unknown value is an error, as in
OpenSSL.

## `[ca]` / `[<default_ca>]` sections — read by `ca`

```ini
[ca]
default_ca = CA_default

[CA_default]
dir             = .                 # for $dir in the paths below
certs           = $dir/certs        # not read
crl_dir         = $dir/crl          # not read
new_certs_dir   = $dir/newcerts     # required to sign: a copy of each certificate, <serial>.pem (-outdir overrides)
database        = ./index.txt       # the flat-file cert database (index.txt-equivalent)
serial          = ./serial          # next-serial-number file
certificate     = ./ca.cert.pem     # (informational; CA cert is actually supplied via -cert)
private_key     = ./ca.key.pem      # (informational; CA key is actually supplied via -keyfile)
crl             = ./ca.crl.pem      # (informational; CRL output is via -out)
default_days    = 365               # cert validity, if -days/-startdate/-enddate not given
default_crl_days = 30               # CRL validity, if -crldays/-crlhours/-crlsec not given
default_crl_hours = 0               # added to default_crl_days; one of the two must be set for -gencrl
crlnumber       = ./crlnumber       # optional: the next CRL Number (hex), written to each CRL
default_md      = sha256            # digest, if -md not given
preserve        = no                # ignored, as by OpenSSL 3.5 (use -preserveDN)
email_in_dn     = yes               # no: drop emailAddress from the subject (-noemailDN)
unique_subject  = yes               # used when index.txt.attr doesn't set it; default yes
policy          = policy_any        # required to sign: the subject's rules (see below); -policy overrides
x509_extensions = usr_cert          # tag naming the extensions section applied to signed certs
copy_extensions = copy              # none (default), copy or copyall: the request's extensions
crl_extensions  = crl_ext           # the CRL's extensions section (-crlexts overrides)
```

The policy section lists name fields (short or long names) as `optional`,
`supplied` (must be in the request) or `match` (must equal the CA
certificate's, string type included). As in OpenSSL, the certificate's
subject is built in the section's order, each field its own RDN, and
fields the policy doesn't list are dropped; `-preserveDN` keeps the
request's subject as it is instead, after the same checks. `email_in_dn =
no` (or `-noemailDN`) then drops emailAddress. The config's `preserve` is
ignored, as by OpenSSL 3.5. The request's signature must verify. `-name` and `-section` are rejected:
`default_ca` always picks the section.

### Extensions sections (`x509_extensions` / `crl_extensions`)

Same tag set as `req`'s `[v3_ext]` above
(`subjectKeyIdentifier`/`authorityKeyIdentifier`/`basicConstraints`/
`keyUsage`/`extendedKeyUsage`/`nsCertType`/`subjectAltName`), plus `-extfile <file>` on the
command line can supply an additional standalone extensions file
(`ca -extfile ext.cnf`). As in OpenSSL, its extensions are read from the
section named by an `extensions` key at the top of the file, or else from
the keys before any `[section]` header. As in OpenSSL, they replace the
config's `x509_extensions` section. `-extensions <section>` names the
section instead: in the `-extfile` file if one is given, else in the config.
EasyRSA's `sign-req` passes the certificate type's extensions plus a
`subjectAltName` this way.

`crl_extensions` (or `ca -crlexts`) names the CRL's section, read from the
config, with the same keys; there are no default key identifiers, and a
`subjectKeyIdentifier = hash` is an error, as in OpenSSL. EasyRSA's
`authorityKeyIdentifier = keyid,issuer:always` gives the CA's key identifier
and its issuer and serial, as OpenSSL writes it.

`copy_extensions` copies the request's extensions into the certificate, as
OpenSSL does (`ca/27`). `copy` adds those the section didn't set. `copyall` also
replaces the section's own: each is removed and the request's is appended.
Either way, the default subjectKeyIdentifier and authorityKeyIdentifier come
last and aren't added if the request supplied one. Copied extensions are
written exactly as the request has them, any type. A request with a critical
extension that mbedtls can't parse in a request (such as basicConstraints) is
accepted.

## Full worked examples

See [`tests/fixtures/conf/req.cnf`](../tests/fixtures/conf/req.cnf) and
[`tests/fixtures/conf/ca.cnf`](../tests/fixtures/conf/ca.cnf) for complete,
tested config files, and `tests/cases/req/05_config_extensions_applied.sh` /
`tests/cases/ca/*.sh` for how they're driven end-to-end.
