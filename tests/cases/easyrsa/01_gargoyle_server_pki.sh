. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# Gargoyle's OpenVPN server setup (openvpn.sh), run with openssl and with
# mbedtls-clu. mbedtls-clu must produce the same usable PKI
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    gargoyle_server "$tool"
done
easyrsa_assert_steps init-pki gen-dh "build-ca nopass" "build-server-full server nopass" gen-crl

LAST_STDERR="clu.build-server-full_server_nopass.stderr"
LAST_CMD_DESC="easyrsa build-server-full"
for f in issued/server.crt private/server.key ca.crt private/ca.key dh.pem index.txt index.txt.attr serial crl.pem; do
    [ -s "clu/keys/$f" ] || fail "mbedtls-clu run is missing keys/$f, which Gargoyle copies"
done

# The CA and server certificates carry the extensions openssl's do, in the
# same order: EasyRSA's default subjectAltName (DNS:<commonName>), and the
# authority key identifier with the CA's issuer and serial (issuer:always)
for crt in ca.crt issued/server.crt; do
    easyrsa_cert_exts "ossl/keys/$crt" > ossl.exts
    easyrsa_cert_exts "clu/keys/$crt" > clu.exts
    cmp -s ossl.exts clu.exts || fail "$crt extensions differ from openssl's: $(diff ossl.exts clu.exts | tr '\n' ' ')"
done
grep -q 'DNS:server' ossl.exts || fail "openssl's server certificate should have DNS:server"
grep -q 'DirName:/C=??/' ossl.exts || fail "openssl's server certificate AKI should name the CA's issuer"

run_openssl verify -CAfile clu/keys/ca.crt clu/keys/issued/server.crt
assert_exit_zero "$LAST_EXIT" "the server certificate should verify against the CA"
run_openssl crl -in clu/keys/crl.pem -CAfile clu/keys/ca.crt -noout
assert_exit_zero "$LAST_EXIT" "the CRL should verify against the CA"
run_openssl dhparam -in clu/keys/dh.pem -check -noout
assert_exit_zero "$LAST_EXIT" "dh.pem should pass openssl's check"

# The inline file EasyRSA writes holds the certificate, which needs its type
# read from x509 -text
grep -q '^<cert>' clu/keys/inline/server.inline || fail "the inline file should hold the certificate"
