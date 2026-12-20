. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# Without -out the certificate goes to stdout, as with openssl
run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in "$FIXTURES/csr/rsa2048.csr.pem" -days 30 -md sha256
assert_exit_zero "$LAST_EXIT" "ca with no -out should exit 0"
cp "$LAST_STDOUT" signed.pem
assert_verify_ok signed.pem ca.cert.pem "the certificate written to stdout should verify"
assert_eq "$(wc -l < index.txt | tr -d ' ')" "1" "the database should still record the certificate"

run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -gencrl -crl_days 30
assert_exit_zero "$LAST_EXIT" "ca -gencrl with no -out should exit 0"
cp "$LAST_STDOUT" crl.pem
run_openssl crl -in crl.pem -noout -CAfile ca.cert.pem -verify
assert_exit_zero "$LAST_EXIT" "the CRL written to stdout should verify"

# With no serial file a random serial is used, and stdout holds only the
# certificate (the serial used to be printed there too)
grep -v '^serial' ca.cnf > noserial.cnf
run_clu ca -config noserial.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in "$FIXTURES/csr/rsa2048.csr.pem" -days 30 -md sha256 -notext
assert_exit_zero "$LAST_EXIT" "ca with no serial file should exit 0"
assert_eq "$(head -1 "$LAST_STDOUT")" "-----BEGIN CERTIFICATE-----" "stdout should start with the certificate"
