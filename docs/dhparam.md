# `dhparam` — Diffie-Hellman Parameter Generation

Equivalent to `openssl dhparam`. Generates or validates DH parameters.

## Synopsis

```
mbedtls-clu dhparam [options] [numbits]
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-in` | `infile` | Input DH params file (skips generation; use with `-check`/`-out`/`-text`) |
| `-check` | | Check the parameters are valid/safe |
| `-out` | `outfile` | Output file (default: stdout) |
| `-outform` | `PEM\|DER` | Output format |
| `-text` | | Print a text form of the DH parameters |
| `-noout` | | Don't output the DH parameters (`-text` is still printed) |
| `-2` | | Generate using generator 2 (default) |
| `-3` | | Generate using generator 3 |
| `-5` | | Generate using generator 5 |
| `numbits` | (positional) | Bits to generate, if generating; default 2048 |

## Behavior notes

- Passing `-in` skips generation; the tool reads the given file instead.
  This can be combined with `-check` and/or `-out`/`-outform` to
  validate/convert an existing params file. `-check` combined with `-out`
  still writes the (validated) params through — it doesn't short-circuit
  before the write step.
- Without `-in`, `dhparam` generates new parameters at `numbits` (default
  2048) using the selected generator.
- Without `-out` the parameters go to stdout, as in OpenSSL.
- `-noout` suppresses the parameters but not `-text`, so
  `-in dh.pem -text -noout` prints just the text, as in OpenSSL.

## Examples

Generate 2048-bit parameters with generator 2 (default):

```sh
mbedtls-clu dhparam -out dh.pem 2048
```

Generate with generator 5:

```sh
mbedtls-clu dhparam -5 -out dh.pem 2048
```

Validate an existing params file:

```sh
mbedtls-clu dhparam -in dh.pem -check
```

Validate and re-write in another format:

```sh
mbedtls-clu dhparam -in dh.pem -check -outform DER -out dh.der
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Summary:

- **`-text` layout differs from OpenSSL's**, and with `-out` the text goes
  to stdout rather than into the file.
- **No `-inform`, `-dsaparam`, `-verbose` or `-quiet`.**
