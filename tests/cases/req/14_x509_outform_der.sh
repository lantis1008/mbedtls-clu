. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -outform DER must apply to -x509 certificates, not just CSRs
run_clu req -x509 -sha256 -new -key "$FIXTURES/keys/rsa2048.key.pem" \
    -subj "C=GB,O=mbedtls-clu Tests,CN=der.example.com" -outform DER -out cert.der
assert_exit_zero "$LAST_EXIT" "req -x509 -outform DER should exit 0"

case "$(head -c 5 cert.der)" in
    -----) fail "-outform DER wrote PEM" ;;
esac

run_openssl x509 -inform DER -in cert.der -noout -subject -nameopt oneline
assert_exit_zero "$LAST_EXIT" "openssl should parse the DER certificate"
assert_contains "$LAST_STDOUT" "CN = der.example.com" "DER certificate should carry the requested subject"
