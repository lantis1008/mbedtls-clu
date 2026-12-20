. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# EasyRSA without nopass (its default): encrypted keys from genpkey and
# req -newkey, read back by ca, req and pkey with the pass phrases given by
# --passin/--passout. Gargoyle always passes nopass
ca="--passin=pass:capass"
steps="init-pki|$ca --passout=pass:capass build-ca|$ca --passout=pass:srvpass build-server-full server|$ca --passout=pass:alicepass build-client-full alice|$ca revoke alice|$ca gen-crl|--passin=pass:srvpass --passout=pass:newpass set-pass server|$ca --passout=pass:bobpass build-client-full bob|$ca renew bob nopass"
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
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
for pair in "ca capass" "server newpass"; do
    set -- $pair
    assert_eq "$(head -1 "$k/private/$1.key")" "-----BEGIN ENCRYPTED PRIVATE KEY-----" "$1's key should be encrypted, as openssl's"
    openssl_out pkey -in "$k/private/$1.key" -passin "pass:$2" -noout > /dev/null || fail "openssl should open $1's key with $2"
done
# renew keeps the key
assert_eq "$(head -1 "$k/private/bob.key")" "$(head -1 ossl/keys/private/bob.key)" "bob's key should be in the form openssl's run left it"
openssl_out pkey -in "$k/private/bob.key" -passin pass:bobpass -noout > /dev/null || fail "openssl should open bob's key"
for c in server bob; do
    run_openssl verify -CAfile "$k/ca.crt" "$k/issued/$c.crt"
    assert_exit_zero "$LAST_EXIT" "$c's certificate should verify"
done
run_openssl crl -in "$k/crl.pem" -CAfile "$k/ca.crt" -noout
assert_exit_zero "$LAST_EXIT" "the CRL should verify"
