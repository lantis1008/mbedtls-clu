. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# EasyRSA with EC keys (--use-algo=ec): it makes the curve's parameters with
# ecparam -name -out, then keys with genpkey -paramfile and req -newkey ec:
steps="init-pki|build-ca nopass|build-server-full server nopass|build-client-full alice nopass|--curve=prime256v1 build-client-full bob nopass|revoke alice|gen-crl|verify-cert server|renew server nopass"
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    printf '%s\n' 'set_var EASYRSA_ALGO ec' 'set_var EASYRSA_CURVE secp384r1' >> "$WORKDIR/$tool/vars"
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
for pair in "ca secp384r1" "server secp384r1" "bob prime256v1"; do
    set -- $pair
    key="$k/private/$1.key"
    assert_eq "$(head -1 "$key")" "-----BEGIN PRIVATE KEY-----" "$1's key should be PKCS#8, as openssl's"
    assert_eq "$(openssl_out pkey -in "$key" -noout -text | grep 'ASN1 OID')" "ASN1 OID: $2" "$1's key should be on $2"
done
for crt in ca.crt issued/server.crt issued/bob.crt; do
    easyrsa_cert_exts "ossl/keys/$crt" > ossl.exts
    easyrsa_cert_exts "$k/$crt" > clu.exts
    cmp -s ossl.exts clu.exts || fail "$crt extensions differ from openssl's: $(diff ossl.exts clu.exts | tr '\n' ' ')"
done
for c in server bob; do
    run_openssl verify -CAfile "$k/ca.crt" "$k/issued/$c.crt"
    assert_exit_zero "$LAST_EXIT" "$c's certificate should verify against the EC CA"
done
run_openssl crl -in "$k/crl.pem" -CAfile "$k/ca.crt" -noout
assert_exit_zero "$LAST_EXIT" "the CRL should verify against the EC CA"
run_openssl crl -in "$k/crl.pem" -noout -text
assert_contains "$LAST_STDOUT" "ecdsa-with-SHA256" "the CRL should be signed with the EC key"
