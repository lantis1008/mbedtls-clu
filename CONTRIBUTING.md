# Contributing to mbedtls-clu

Thanks for helping. mbedtls-clu aims to behave like the `openssl` command
line (OpenSSL 3.5) for the subset it supports: the same options, and the
same output wherever a script might read it. Most contributions are about
closing a gap with OpenSSL or fixing a difference, so the test suite compares
the two tools directly.

## Getting set up

```sh
sh tests/setup-host-mbedtls.sh      # once: builds mbedtls 3.6 for the host
sh tests/setup-easyrsa.sh           # optional: enables the EasyRSA cases
make test                           # builds mbedtls-clu and runs the suite
```

The suite needs `openssl` 3.5.x on the `PATH`; see
[tests/README.md](tests/README.md). Building in general is covered in
[docs/building.md](docs/building.md).

## Making a change

1. **Start with a test.** Add or extend a case under `tests/cases/<utility>/`
   that runs the same command through `openssl` and mbedtls-clu and compares
   them ([tests/README.md](tests/README.md#adding-a-new-case) explains how).
   Check that it fails before your change and passes after it.
2. **Match OpenSSL**, including its messages, which stream (stdout or
   stderr) they go to, and its exit codes. Where mbedtls makes that impossible,
   fail with a clear error rather than writing something different, and add
   the difference to [tests/KNOWN_DIFFERENCES.md](tests/KNOWN_DIFFERENCES.md).
3. **Update the docs**: the utility's page in `docs/`, its `-help` text, and
   `docs/feature-parity.md` if a row's status changes. Describe what the code
   does now; the history belongs in commits and the changelog.
4. **Add a line to [CHANGELOG.md](CHANGELOG.md)** under "Unreleased", in
   "Changed" if a script could notice the difference.
5. **If output or accepted options change**, check the EasyRSA cases in
   `tests/cases/easyrsa/` still pass: they replay EasyRSA 3, including an OpenVPN
   server's setup, against `openssl`. Scripts like these
   parse mbedtls-clu's output.
6. **Run the suite under AddressSanitizer** as well as normally:
   ```sh
   P=tests/host-mbedtls/prefix
   make -C src clean
   make -C src CPPFLAGS=-I$P/include CFLAGS="-g -fsanitize=address" \
        LDFLAGS="-L$P/lib -Wl,-rpath,$P/lib -fsanitize=address"
   MBEDTLS_CLU_BIN=$PWD/src/mbedtls-clu sh tests/run.sh
   make -C src clean
   ```

## Code

- C99 on POSIX, built with `-Wall -Wextra` and no warnings. `make test`
  builds with `-std=gnu99 -D_XOPEN_SOURCE=700`: newer compilers default to
  C23, which accepts code older ones (such as OpenWrt's) refuse, and glibc
  declares functions that musl doesn't (such as `strcasestr`). Every header has an
  include guard. Follow the surrounding code: tabs, braces on their own line.
- Use the shared helpers rather than writing your own: `clu_parse_opts` for
  options, `clu_write_output` for PEM/DER output, `clu_passphrase_read` for
  pass phrases, `xmalloc`/`xstrdup`, and the name and text printers in
  `clu_name.c`/`clu_text.c`. Their headers in `src/` describe them.
- Our own functions, types and macros start with `clu_`/`CLU_`, never
  `mbedtls_`, so they can't collide with the library.
- Only `mbedtlsclu_common.c`, `clu_name.c`, `clu_text.c`, `clu_x509_ext.c`,
  `ca.c` and `verify.c` touch mbedtls's private fields (`MBEDTLS_PRIVATE`). Keep it that way: it is what makes a move to a new
  mbedtls major version manageable.
- If the code starts using another mbedtls module, add its option to
  `src/clu_mbedtls_check.h`.
- Keep comments short; put longer explanations in the docs.
- Open any output that holds a private key with `clu_open_output_private`
  (or `clu_fopen_out(path, 1)`), so a new file is owner-only, as openssl.
- Real output goes to stdout (it may be the output file); diagnostics go to
  stderr through `mbedtlsclu_prio_printf` or `clu_err`.

## Commits and pull requests

- Send pull requests against `dev`. `master` holds releases.
- Keep each commit to one change, with the test, code and docs together, and
  a message saying what now behaves differently.
- **Every commit is authored and signed off by a person** (`git commit -s`),
  who takes responsibility for it, whatever tools helped write it. Commits
  authored by an automated tool or AI assistant are not accepted.
- By contributing, you agree to license your work under the GPL, version 2 or
  later (see [COPYING](COPYING)). New files start with the GPL header used in
  `src/`; code adapted from elsewhere keeps its original licence and
  attribution.

## Reporting a bug

For a security problem, follow [SECURITY.md](SECURITY.md) instead: report it
privately, not in a public issue.

Include the output of `mbedtls version`, the exact command, and, if possible,
the same command run with `openssl` for comparison.
