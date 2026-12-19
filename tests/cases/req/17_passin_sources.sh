. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# -passin takes an openssl pass phrase source, for both encrypted key formats
run_openssl pkey -in "$FIXTURES/keys/rsa2048.key.pem" -aes256 -passout pass:s3cret -out p8.key
assert_exit_zero "$LAST_EXIT" "openssl should write a PKCS#8 encrypted key"
run_openssl rsa -in "$FIXTURES/keys/rsa2048.key.pem" -aes256 -traditional -passout pass:s3cret -out trad.key
assert_exit_zero "$LAST_EXIT" "openssl should write a traditional encrypted key"

printf 's3cret\n' > pw.txt
export CLU_TEST_PW=s3cret
for key in p8.key trad.key; do
    for src in pass:s3cret file:pw.txt env:CLU_TEST_PW; do
        rm -f r.csr
        run_clu req -sha256 -key "$key" -passin "$src" -subj CN=pw -out r.csr
        assert_exit_zero "$LAST_EXIT" "req -key $key -passin $src should exit 0"
        assert_csr_verify_ok r.csr "the CSR signed with $key ($src) should verify"
    done
done

# A bare value is not a source, as with openssl (it used to be the password)
run_clu req -sha256 -key p8.key -passin s3cret -subj CN=pw -out bare.csr
assert_exit_nonzero "$LAST_EXIT" "a -passin without a source prefix should fail"
assert_contains "$LAST_STDERR" "Invalid pass phrase source" "a bare -passin should say why"

run_clu req -sha256 -key p8.key -passin pass:wrong -subj CN=pw -out wrong.csr
assert_exit_nonzero "$LAST_EXIT" "a wrong pass phrase should fail"
assert_contains "$LAST_STDERR" "password" "a wrong pass phrase should be reported as such"
[ ! -e wrong.csr ] || fail "no CSR should be written with a wrong pass phrase"
