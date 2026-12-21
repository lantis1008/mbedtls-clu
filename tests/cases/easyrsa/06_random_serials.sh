. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# EasyRSA's default random serials (EASYRSA_RAND_SN=yes; the other cases set no):
# before signing, it checks each new serial with ca -status for
# "not present in db"
steps="init-pki|build-ca nopass|build-server-full server nopass|build-client-full alice nopass|revoke alice|gen-crl|renew server nopass"
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    sed -i 's/^set_var EASYRSA_RAND_SN "no"$/set_var EASYRSA_RAND_SN "yes"/' "$WORKDIR/$tool/vars"
    grep -q 'EASYRSA_RAND_SN "yes"' "$WORKDIR/$tool/vars" || fail "the vars should ask for random serials"
    IFS='|'
    for step in $steps; do
        unset IFS
        easyrsa_steps "$tool" "$step"
        IFS='|'
    done
    unset IFS
done
IFS='|'
# shellcheck disable=SC2086
set -- $steps
unset IFS
easyrsa_assert_steps "$@"

k=clu/keys
# Random 16-byte serials, one database line each
assert_eq "$(cut -f4 "$k/index.txt" | grep -c '^[0-9A-F]\{32\}$')" "3" \
    "each certificate (server, alice, the renewed server) and none else should have a random serial"
for c in server; do
    run_openssl verify -CAfile "$k/ca.crt" "$k/issued/$c.crt"
    assert_exit_zero "$LAST_EXIT" "$c's certificate should verify"
done
run_openssl crl -in "$k/crl.pem" -CAfile "$k/ca.crt" -noout -text
assert_exit_zero "$LAST_EXIT" "the CRL should verify"
alice=$(awk -F'\t' '$1 == "R" && $6 ~ /CN=alice/ { print $4 }' "$k/index.txt")
[ -n "$alice" ] || fail "alice should be revoked in the database"
assert_contains "$LAST_STDOUT" "Serial Number: $alice" "the CRL should list alice's random serial"
