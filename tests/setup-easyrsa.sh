#!/bin/sh
# setup-easyrsa.sh - one-time, MANUAL setup step that unpacks EasyRSA for the
# tests/cases/easyrsa/ cases, patched as Gargoyle ships it.
#
# EasyRSA is the main consumer of mbedtls-clu (Gargoyle's OpenVPN setup runs
# it with EASYRSA_OPENSSL pointing at mbedtls), so the suite replays its
# commands. The version, URL and checksum below are the ones in Gargoyle's
# package/openvpn-easy-rsa/Makefile; the patch is Gargoyle's
# 200-add_mbedtls_support.patch, kept in tests/fixtures/easyrsa/. Its other
# patch only touches the release build script, which we don't use.
#
# Like setup-host-mbedtls.sh this is never run automatically, because it may
# download a file. It touches nothing outside tests/host-easyrsa/.
#
# Usage:
#   sh tests/setup-easyrsa.sh                 # download, verify, unpack, patch
#   sh tests/setup-easyrsa.sh <tarball>       # use a local copy (e.g. Gargoyle's
#                                             # downloaded/openvpn-gargoyle-easy-rsa-3.1.7.tar.gz)
#
# Requires: curl or wget (to download), sha256sum (or shasum), tar, patch.

set -eu

EASYRSA_VERSION=3.1.7
EASYRSA_TARBALL_SHA256=438206426324e6d34380d09da265b9ea1e2e2c0b301865dfef1ee89cb394602a
EASYRSA_TARBALL_URL="https://codeload.github.com/OpenVPN/easy-rsa/tar.gz/v${EASYRSA_VERSION}"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HOST_DIR="$SCRIPT_DIR/host-easyrsa"
SRC_DIR="$HOST_DIR/src"
TARBALL="$HOST_DIR/easy-rsa-${EASYRSA_VERSION}.tar.gz"
PATCH="$SCRIPT_DIR/fixtures/easyrsa/200-add_mbedtls_support.patch"

if [ $# -gt 1 ]; then
    echo "usage: $0 [tarball]" >&2
    exit 2
fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "setup-easyrsa.sh: need sha256sum or shasum to verify the tarball" >&2
        exit 1
    fi
}

mkdir -p "$HOST_DIR"
if [ $# -eq 1 ]; then
    cp "$1" "$TARBALL.partial"
    mv "$TARBALL.partial" "$TARBALL"
elif [ ! -f "$TARBALL" ]; then
    echo "setup-easyrsa.sh: downloading EasyRSA ${EASYRSA_VERSION}..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$TARBALL.partial" "$EASYRSA_TARBALL_URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$TARBALL.partial" "$EASYRSA_TARBALL_URL"
    else
        echo "setup-easyrsa.sh: need curl or wget to download EasyRSA" >&2
        exit 1
    fi
    mv "$TARBALL.partial" "$TARBALL"
fi

actual_sha256=$(sha256_of "$TARBALL")
if [ "$actual_sha256" != "$EASYRSA_TARBALL_SHA256" ]; then
    echo "setup-easyrsa.sh: CHECKSUM MISMATCH for $TARBALL" >&2
    echo "  expected: $EASYRSA_TARBALL_SHA256" >&2
    echo "  actual:   $actual_sha256" >&2
    rm -f "$TARBALL"
    exit 1
fi
echo "setup-easyrsa.sh: checksum OK"

rm -rf "$SRC_DIR"
mkdir -p "$SRC_DIR"
tar -xzf "$TARBALL" -C "$SRC_DIR" --strip-components=1
patch -s -p1 -d "$SRC_DIR" < "$PATCH"

echo "setup-easyrsa.sh: done. EasyRSA is in $SRC_DIR/easyrsa3"
echo "Next: sh tests/run.sh easyrsa"
