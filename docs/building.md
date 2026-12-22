# Building

mbedtls-clu is one C program built with a plain makefile, `src/Makefile`.
It needs a C99 compiler, POSIX (Linux, the BSDs, macOS; not Windows), and
**Mbed TLS 3.6.x**, the 3.6 long-term support branch.

```sh
make -C src                     # builds src/mbedtls-clu
make -C src install             # installs it as $(PREFIX)/bin/mbedtls
make -C src clean
```

## Pointing it at Mbed TLS

The makefile uses the usual variables, so a library outside the system
paths needs only:

```sh
make -C src CPPFLAGS=-I/opt/mbedtls/include LDFLAGS=-L/opt/mbedtls/lib
```

| Variable | Default | Use |
|---|---|---|
| `CC` | `cc` | The compiler |
| `CPPFLAGS` | | `-I` and `-D` options, such as the Mbed TLS headers |
| `CFLAGS` | `-Os` | Compiler options; `-Wall -Wextra` are always added. Giving `CFLAGS` replaces `-Os`, so `CFLAGS="-O0 -g"` gives a debug build |
| `LDFLAGS` | | Linker options, such as `-L` for the Mbed TLS libraries |
| `LDLIBS` | | Extra libraries; `-lmbedtls -lmbedx509 -lmbedcrypto` are always linked |
| `DEFS` | `-DOPENSSL_ENV_CONF_COMPAT` | Build options: `OPENSSL_ENV_CONF_COMPAT` reads `OPENSSL_CONF` as well as `MBEDTLS_CONF`; add `-DDEBUG` for debug logging |
| `PREFIX`, `BINDIR`, `DESTDIR` | `/usr/local`, `$(PREFIX)/bin`, none | Where `install` puts it |
| `BIN_NAME` | `mbedtls` | The installed name, as OpenWrt installs it to match `openssl` |

`make -j` is safe.

## The wrong Mbed TLS

Before any file compiles, the makefile preprocesses `src/clu_mbedtls_check.h`
alone, so a wrong library is reported in one line instead of a page of
errors:

- headers not found: `Mbed TLS headers not found: point CPPFLAGS at them`
- 2.x (still shipped by Debian 12 and Ubuntu 22.04), 3.0–3.5 or 4.x:
  `mbedtls-clu needs Mbed TLS 3.6.x (the 3.6 LTS branch)`. 2.x and 4.x have
  different APIs; 3.0–3.5 are untested
- a config without a module it uses: `mbedtls-clu needs MBEDTLS_<option>
  enabled in the Mbed TLS config`, one line per option. Mbed TLS's default
  config, and OpenWrt's, have them all

Any 3.6 patch release builds; the tests run against 3.6.3
(`tests/setup-host-mbedtls.sh`), and OpenWrt currently ships 3.6.7. Linking
needs no further check: Mbed TLS changes its shared libraries' sonames when
their ABI changes, so a binary can't load an incompatible library.

## The version

`mbedtls version` prints `MBEDTLSCLU_VERSION` from `src/version.h`. Bump
it in the commit that is tagged `v<version>`, and set a package's version
(OpenWrt's `PKG_VERSION`) to match.

A build from a git checkout (`src/../.git` exists) adds the commit, from
`git describe --tags --always --dirty`:

```
MbedTLS-CLU 2.0.0 (git v2.0.0-3-g1a2b3c4-dirty) (Library: Mbed TLS 3.6.3)
```

That is 3 commits past `v2.0.0`, at `1a2b3c4`, with uncommitted changes. A
build at the tag itself prints `(git v2.0.0)`.
`mbedtls-clu.c` is then recompiled on every `make`, so the commit is never
stale. Builds from a tarball, OpenWrt's included, print the version alone;
an enclosing repository, such as the OpenWrt tree, is never consulted.

## OpenWrt

The OpenWrt package calls `make -C src` with the toolchain's `CC`,
`CFLAGS` and `LDFLAGS`, and installs `src/mbedtls-clu` as `/usr/bin/mbedtls`
itself. Its `CFLAGS` carry the target's optimisation level, which the
makefile keeps.

## Tests

`make test` at the top level builds for the host against
`tests/host-mbedtls` and runs the openssl comparison suite; see
[`tests/README.md`](../tests/README.md).
