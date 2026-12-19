# `rand` — Random Byte Generation

Equivalent to `openssl rand`. Writes random bytes, raw by default, or as
hex or base64.

## Synopsis

```
mbedtls rand [options] num
```

## Options

| Flag | Argument | Description |
|---|---|---|
| `-help` | | Display usage summary |
| `-out` | `outfile` | Write to a file instead of stdout |
| `-hex` | | Print the bytes as lower-case hex, on one line ending in LF |
| `-base64` | | Print the bytes as base64, wrapped at 64 characters |
| `num` | (positional) | How many random bytes to write |

If both `-hex` and `-base64` are given, the last one wins, as in OpenSSL.

## Output

Without `-hex` or `-base64`, exactly `num` raw bytes, as OpenSSL. Before
2026-12 the default was upper-case hex with a CRLF; scripts that relied on
that need `-hex` (EasyRSA always passes it).

## Examples

```sh
mbedtls rand 32 > key.bin
mbedtls rand -hex 16
mbedtls rand -base64 -out secret.txt 48
```

## Known differences/gaps vs OpenSSL

Full details in
[`tests/KNOWN_DIFFERENCES.md`](../tests/KNOWN_DIFFERENCES.md). Summary:

- **`rand 0` is accepted**, where OpenSSL requires a positive count.
- **No `K`/`M`/`G`/`T` suffix** on the count.
