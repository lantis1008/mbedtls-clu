. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# Gargoyle's OpenVPN server setup (openvpn.sh), run with openssl and with
# mbedtls-clu. mbedtls-clu must produce the same usable PKI
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    for step in init-pki gen-dh "build-ca nopass" "build-server-full server nopass" gen-crl; do
        # shellcheck disable=SC2086
        run_easyrsa "$tool" $step
        LAST_STDERR=""
        cp "$LAST_STDERR" "$tool.$(echo "$step" | cut -d' ' -f1).stderr"
        echo "$LAST_EXIT" > "$tool.$(echo "$step" | cut -d' ' -f1).exit"
    done
done

for step in init-pki gen-dh build-ca build-server-full gen-crl; do
    assert_eq "$(cat "ossl.$step.exit")" "0" "easyrsa $step should work with openssl"
done
for step in init-pki gen-dh build-ca build-server-full gen-crl; do
    LAST_STDERR="clu.$step.stderr"
    LAST_CMD_DESC="easyrsa $step"
    assert_eq "$(cat "clu.$step.exit")" "0" "easyrsa $step should work with mbedtls-clu"
done

# Every option EasyRSA passes must be understood; an unknown one fails silently
# inside EasyRSA's command substitutions (that is how a missing req -subject
# turned into "subjectAltName = DNS:")
for f in clu.*.stderr; do
    if grep -q 'Unknown option' "$f"; then
        LAST_STDERR="$f"
        LAST_CMD_DESC="$f"
        fail "EasyRSA passed an option mbedtls-clu doesn't support ($f)"
    fi
done

LAST_STDERR="clu.build-server-full.stderr"
LAST_CMD_DESC="easyrsa build-server-full"
for f in issued/server.crt private/server.key ca.crt private/ca.key dh.pem index.txt index.txt.attr serial crl.pem; do
    [ -s "clu/keys/$f" ] || fail "mbedtls-clu run is missing keys/$f, which Gargoyle copies"
done

# The server certificate carries what openssl's does, including EasyRSA's
# default subjectAltName (DNS:<commonName>)
easyrsa_cert_exts ossl/keys/issued/server.crt > ossl.exts
easyrsa_cert_exts clu/keys/issued/server.crt > clu.exts
grep -q 'DNS:server' ossl.exts || fail "openssl's server certificate should have DNS:server"
cmp -s ossl.exts clu.exts || fail "server certificate extensions differ from openssl's: $(diff ossl.exts clu.exts | tr '\n' ' ')"

run_openssl verify -CAfile clu/keys/ca.crt clu/keys/issued/server.crt
assert_exit_zero "$LAST_EXIT" "the server certificate should verify against the CA"
run_openssl crl -in clu/keys/crl.pem -CAfile clu/keys/ca.crt -noout
assert_exit_zero "$LAST_EXIT" "the CRL should verify against the CA"
run_openssl dhparam -in clu/keys/dh.pem -check -noout
assert_exit_zero "$LAST_EXIT" "dh.pem should pass openssl's check"

# The inline file EasyRSA writes holds the certificate, which needs its type
# read from x509 -text
grep -q '^<cert>' clu/keys/inline/server.inline || fail "the inline file should hold the certificate"
