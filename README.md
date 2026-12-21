MbedTLS Command-Line Utility (MbedTLS-CLU)
==========================================

MbedTLS-CLU is a C application which makes use of the [MbedTLS SSL library][1] for the creation of Public Key Infrastructure. It suits systems that ship Mbed TLS rather than OpenSSL, such as embedded Linux and router firmware.

What version of mbedtls does it compile against?
-----------
MbedTLS-CLU needs the mbedtls 3.6 LTS branch (any 3.6.x); it is tested against v3.6.3. The build stops with a clear error against any other version. See [docs/building.md](docs/building.md).

What is it?
-----------

MbedTLS-CLU is a minimal set of command line tools for building and running a PKI, for example with [OpenVPN EasyRSA 3][3]. It is one program, `mbedtls <utility> [options]`, whose utilities can:
- Generate RSA and EC private keys, encrypted or not (`genpkey`, `ecparam`)
- Convert, inspect and check keys (`pkey`)
- Generate Diffie-Hellman parameters (`dhparam`)
- Create certificate requests and self-signed certificates (`req`)
- Act as a *mini* Certificate Authority: sign requests, keep an OpenSSL-compatible database, revoke certificates and issue CRLs (`ca`)
- Display and convert certificates and CRLs (`x509`, `crl`)
- Verify certificate chains, with CRLs (`verify`)
- Encrypt and decrypt files, compatible with `openssl enc` (`enc`)
- Generate random bytes (`rand`)

It is designed to be *mostly* compatible with the equivalent [OpenSSL utilities (openssl)][4]: the same options, and the same output where scripts read it. EasyRSA 3 runs on it in place of `openssl`.

What isn't it?
--------------

MbedTLS-CLU is **not** a full replacement for the equivalent [OpenSSL utilities][4]. Not all features are supported: [`tests/KNOWN_DIFFERENCES.md`](tests/KNOWN_DIFFERENCES.md) lists where it differs.

Building and installing
-----------------------

```sh
make -C src                    # needs the mbedtls 3.6 headers and libraries
make -C src install            # installs /usr/local/bin/mbedtls
```

Point the build at mbedtls with `CPPFLAGS=-I…` and `LDFLAGS=-L…` if it isn't in the system paths. [docs/building.md](docs/building.md) has the details. OpenWrt-based firmware can build it as an `mbedtls-clu` package, installed as `/usr/bin/mbedtls`.

Using it
--------

```sh
mbedtls help                   # the utilities
mbedtls req -help              # one utility's options
```

Each utility has a page in [docs/](docs/README.md).

Testing
-------

`make test` builds it and runs it side by side with `openssl`, checking the two agree. See [tests/README.md](tests/README.md).

License
-------

GPL, version 2 or later; see [COPYING](COPYING). `src/x509_create.c` is adapted from mbedtls and keeps its Apache-2.0 OR GPL-2.0-or-later licence.

Changes and contributing
------------------------

[CHANGELOG.md](CHANGELOG.md) lists what changed in each release. To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md); to report a security problem, [SECURITY.md](SECURITY.md).

[1]: <https://github.com/Mbed-TLS/mbedtls> "MbedTLS Git"
[3]: <https://github.com/OpenVPN/easy-rsa> "OpenVPN EasyRSA"
[4]: <https://github.com/openssl/openssl> "OpenSSL Git"
