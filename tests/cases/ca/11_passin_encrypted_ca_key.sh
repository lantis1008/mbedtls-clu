. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# A pass phrase protected CA key, unlocked with -passin
run_openssl pkey -in ca.key.pem -aes256 -passout pass:cakey -out ca.enc.key
assert_exit_zero "$LAST_EXIT" "openssl should encrypt the CA key"

run_clu ca -config ca.cnf -keyfile ca.enc.key -passin pass:cakey -cert ca.cert.pem \
    -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem -days 30 -md sha256
assert_exit_zero "$LAST_EXIT" "ca with an encrypted CA key and -passin should exit 0"
assert_verify_ok signed.pem ca.cert.pem "the certificate should verify against the CA"

run_clu ca -config ca.cnf -keyfile ca.enc.key -passin pass:wrong -cert ca.cert.pem \
    -gencrl -out crl.pem
assert_exit_nonzero "$LAST_EXIT" "a wrong CA pass phrase should fail"
assert_contains "$LAST_STDERR" "Loading the CA private key failed" "a wrong CA pass phrase should say what failed"
