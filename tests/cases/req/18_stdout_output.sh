. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

key="$FIXTURES/keys/rsa2048.key.pem"

# Without -out the request goes to stdout, as with openssl
run_clu req -new -sha256 -key "$key" -subj "CN=stdout.example.com"
assert_exit_zero "$LAST_EXIT" "req with no -out should exit 0"
cp "$LAST_STDOUT" req.pem
assert_csr_verify_ok req.pem "the CSR written to stdout should verify"

# -x509 writes only the certificate to stdout, in the requested format
run_clu req -x509 -sha256 -new -key "$key" -subj "CN=stdout.example.com" -outform DER
assert_exit_zero "$LAST_EXIT" "req -x509 -outform DER with no -out should exit 0"
cp "$LAST_STDOUT" cert.der
run_openssl x509 -inform DER -in cert.der -noout -subject -nameopt oneline
assert_exit_zero "$LAST_EXIT" "openssl should parse the DER certificate written to stdout"
assert_contains "$LAST_STDOUT" "CN = stdout.example.com" "the certificate should carry the subject"

run_clu req
assert_exit_nonzero "$LAST_EXIT" "req with no arguments should fail"
assert_contains "$LAST_STDERR" "usage: req" "req with no arguments should print usage on stderr"
