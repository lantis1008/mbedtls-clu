# `ecparam` — EC Parameters and Keys

Equivalent to `openssl ecparam` for named curves: writes a curve's
parameters (`EC PARAMETERS`), prints them, reads them back, lists the curves
and generates a key on a curve. Output, messages and exit codes match
OpenSSL's (`ecparam/01`). EasyRSA's EC PKIs (`--use-algo=ec`) start with
`ecparam -name <curve> -out <file>`, then pass the file to
[`genpkey -paramfile`](genpkey.md) and [`req -newkey ec:<file>`](req.md)
(`easyrsa/05`).

## Synopsis

```
mbedtls-clu ecparam [options]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-list_curves` | | List the curves, in OpenSSL's format and order, then exit (into `-out`, if given) |
| `-name` | `val` | The curve: OpenSSL's short name in any case (`prime256v1`, `secp384r1`, `brainpoolP256r1`), or a NIST name (`P-256`). `secp192r1` and `secp256r1` also work, with OpenSSL's `using curve name … instead of …` message |
| `-in` | `infile` | Read the parameters instead of `-name`; stdin if neither is given |
| `-inform` | `PEM\|DER` | Input format (default PEM) |
| `-out` | `outfile` | Output file for the text, parameters and key (default stdout). With `-genkey`, a new file is created owner-only (mode 0600), as OpenSSL |
| `-outform` | `PEM\|DER` | Output format (default PEM) |
| `-text` | | Print the parameters (`EC-Parameters: (256 bit)`, `ASN1 OID`, `NIST CURVE`), first |
| `-noout` | | Don't write the parameters |
| `-genkey` | | Generate a key on the curve, after the parameters: `EC PRIVATE KEY`, the traditional form, as OpenSSL's `ecparam` writes it |
| `-check` / `-check_named` | | Print `checking elliptic curve parameters: ok` on stderr. mbedtls's curves are built in, so they always pass |
| `-param_enc` | `named_curve` | `explicit` is refused |
| `-conv_form` | `uncompressed` | `compressed` and `hybrid` are accepted without `-genkey` (where they change nothing) and refused with it |
| `-no_seed` | | Accepted; it only applies to explicit parameters |

Curves: `secp192k1`, `secp224k1`, `secp224r1`, `secp256k1`, `secp384r1`,
`secp521r1`, `prime192v1`, `prime256v1`, `brainpoolP256r1`,
`brainpoolP384r1` and `brainpoolP512r1`, as far as the mbedtls build has
them (`-list_curves` shows which).

## Examples

```sh
mbedtls-clu ecparam -name secp384r1 -out secp384r1.pem
mbedtls-clu ecparam -in secp384r1.pem -noout -text
mbedtls-clu ecparam -name prime256v1 -genkey -noout -out ec.key
mbedtls-clu ecparam -list_curves
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md).

- Named curves only: `-param_enc explicit` is refused, and a file holding
  explicit parameters can't be read (`Unable to load parameters from …`,
  then the reason).
- `-genkey` with `-conv_form compressed` or `hybrid` is refused: mbedtls
  writes uncompressed points.
- Only mbedtls's curves; OpenSSL has many more (`secp112r1`, `sect*`, …).
- Reading stdin, a failure names `<stdin>`, where OpenSSL prints `<NULL>`.
- `-rand`, `-writerand`, `-engine` and the provider options are not
  supported.
