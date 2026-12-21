. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# EasyRSA commands beyond the server setup's (easyrsa/01, 02): verify-cert, set-pass, show-*, revoke, renew and show-expire.
# They read certificates back through x509 -subject/-nameopt, -text/-certopt,
# -serial and -enddate/-dateopt, and show-req through req -text/-reqopt, so
# their output must match openssl's
steps="init-pki|build-ca nopass|build-server-full server nopass|build-client-full alice nopass|build-client-full bob nopass|verify-cert bob|set-pass bob nopass|show-req alice|show-cert alice|show-cert alice full|show-ca|revoke alice|gen-crl|show-revoke|show-crl|renew server nopass|--days=9999 show-expire|update-db"
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    IFS='|'
    for step in $steps; do
        unset IFS
        easyrsa_steps "$tool" "$step"
        cp "$LAST_STDOUT" "$tool.$(echo "$step" | tr ' ' '_').stdout"
        IFS='|'
    done
    unset IFS
done
IFS='|'
# shellcheck disable=SC2086
set -- $steps
unset IFS
easyrsa_assert_steps "$@"

# Output, but for what differs between any two runs: paths, times, the CA's
# random serial and key material
normalise() {
    sed -e 's/serial:[0-9A-Fa-f]\{2\}$/serial:HEX/' \
        -e "s#$WORKDIR/[a-z]*/#DIR/#g" \
        -e 's/[A-Z][a-z][a-z] [ 0-9][0-9] [0-9:]\{8\} [0-9]\{4\} GMT/DATE/g' \
        -e 's/[0-9]\{4\}-[0-9][0-9]-[0-9][0-9] [0-9:]\{8\}Z/DATE/g' \
        -e 's/[0-9]\{4\}-[0-9][0-9]-[0-9][0-9]/DAY/g' \
        -e 's/\([0-9a-fA-F][0-9a-fA-F]:\)\{3,\}[0-9a-fA-F]*/HEX/g' \
        -e 's/^\( *\)[0-9a-fA-F:]\{2,\}$/\1HEX/' "$1"
}
for step in "verify-cert bob" "show-req alice" "show-cert alice" "show-cert alice full" "show-ca" "show-revoke" "show-crl" "--days=9999 show-expire"; do
    tag=$(echo "$step" | tr ' ' '_')
    normalise "ossl.$tag.stdout" > "ossl.$tag.norm"
    normalise "clu.$tag.stdout" > "clu.$tag.norm"
    [ -s "ossl.$tag.norm" ] || fail "openssl's easyrsa $step printed nothing"
    cmp -s "ossl.$tag.norm" "clu.$tag.norm" ||
        fail "easyrsa $step output differs from openssl's: $(diff "ossl.$tag.norm" "clu.$tag.norm" | head -20 | tr '\n' ' ')"
done
grep -q 'TLS Web Client Authentication' clu.show-cert_alice.stdout || fail "show-cert should show alice's EKU"
for tool in ossl clu; do
    head -1 "$tool/keys/private/bob.key" | grep -q 'BEGIN PRIVATE KEY' || fail "set-pass should rewrite $tool's key as PKCS#8"
done
grep -q 'alice' clu.show-revoke.stdout || fail "show-revoke should list alice"
grep -q 'server' clu.--days=9999_show-expire.stdout || fail "show-expire should list the server certificate"

# The PKI holds the same files as openssl's: new_certs_dir copies, moved
# aside by revoke and renew. Serials are random
tree() { (cd "$1/keys" && find . -type f ! -name '*.old' | sed 's/[0-9A-F]\{6,\}/SERIAL/' | sort); }
assert_eq "$(tree clu)" "$(tree ossl)" "the PKI should hold the same files as openssl's"

# renew issues a new server certificate and keeps the old one aside
LAST_CMD_DESC="easyrsa renew"
for f in issued/server.crt renewed/issued/server.crt; do
    [ -s "clu/keys/$f" ] || fail "renew should leave keys/$f"
done
cmp -s clu/keys/issued/server.crt clu/keys/renewed/issued/server.crt && fail "renew should issue a new certificate"
run_openssl verify -CAfile clu/keys/ca.crt clu/keys/issued/server.crt
assert_exit_zero "$LAST_EXIT" "the renewed certificate should verify"
db() { awk -F'\t' '{ print $1 "\t" $4 "\t" $6 }' "$1/keys/index.txt"; }
assert_eq "$(db clu)" "$(db ossl)" "the database after renew should match openssl's"
