. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -gencrl -out crl.pem -crl_days 30
assert_exit_zero "$LAST_EXIT" "ca -gencrl should exit 0"

# Without -out or -noout the CRL goes to stdout, after any fields (openssl's order)
run_clu crl -in crl.pem
assert_exit_zero "$LAST_EXIT" "crl with no -out should exit 0"
assert_files_equal crl.pem "$LAST_STDOUT" "the CRL should be written to stdout unchanged"

run_clu crl -in crl.pem -issuer
assert_contains "$LAST_STDOUT" "^issuer=" "the requested field should be printed"
assert_eq "$(tail -1 "$LAST_STDOUT")" "-----END X509 CRL-----" "the PEM should follow the fields"
openssl_out crl -in crl.pem -issuer > ossl.txt
assert_eq "$(grep -c 'BEGIN X509 CRL' "$LAST_STDOUT")" "$(grep -c 'BEGIN X509 CRL' ossl.txt)" "the PEM should appear as often as with openssl"

run_clu crl -in crl.pem -issuer -noout
assert_eq "$(grep -c 'BEGIN' "$LAST_STDOUT")" "0" "-noout should suppress the CRL"
