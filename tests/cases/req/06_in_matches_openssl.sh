. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -in reads a request and writes it back out (PEM or DER, to -out or
# stdout) unless -noout, as openssl does. No key, digest or subject is
# needed. -text adds a text dump (mbedtls's format, not openssl's)
csr="$FIXTURES/csr/rsa2048.csr.pem"
export OPENSSL_CONF=/dev/null
unset MBEDTLS_CONF

for form in PEM DER; do
    run_clu req -in "$csr" -outform "$form" -out clu.out
    assert_exit_zero "$LAST_EXIT" "req -in -outform $form should exit 0"
    run_openssl req -in "$csr" -outform "$form" -out ossl.out
    assert_files_equal clu.out ossl.out "req -in -outform $form should match openssl"
done

run_clu req -in "$csr"
assert_exit_zero "$LAST_EXIT" "req -in with no -out should exit 0"
cp "$LAST_STDOUT" clu.pem
run_openssl req -in "$csr" -out ossl.pem
assert_files_equal clu.pem ossl.pem "without -out the request should go to stdout"

run_clu req -in "$csr" -noout
assert_exit_zero "$LAST_EXIT" "req -in -noout should exit 0"
[ -s "$LAST_STDOUT" ] && fail "req -in -noout should write nothing"

# (req/31 compares the text with openssl's)
run_clu req -in "$csr" -noout -text
assert_contains "$LAST_STDOUT" "Certificate Request:" "-text should print the request"

run_clu req -in "$csr" -x509 -key "$FIXTURES/keys/rsa2048.key.pem" -out cert.pem
assert_exit_nonzero "$LAST_EXIT" "-x509 with -in is not supported"
assert_contains "$LAST_STDERR" "sign the request with ca" "the error should say what to do instead"
