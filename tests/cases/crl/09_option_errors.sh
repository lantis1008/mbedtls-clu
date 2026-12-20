. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -gencrl -out crl.pem -crl_days 30
assert_exit_zero "$LAST_EXIT" "ca -gencrl should exit 0"

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit
for args in "-in crl.pem -bogus" "-in crl.pem -out" "-in crl.pem -outform XML -out x" \
            "-in crl.pem -verify" "-in crl.pem extra" ""; do
    run_clu crl $args
    assert_exit_nonzero "$LAST_EXIT" "crl $args should fail"
    assert_empty_file "$LAST_STDOUT" "crl $args should print nothing on stdout"
done

run_clu crl -in crl.pem -outform XML -out x
assert_contains "$LAST_STDERR" "Invalid format" "a bad -outform should be reported"
run_clu crl -in crl.pem -verify
assert_contains "$LAST_STDERR" "Error getting CRL issuer certificate" "-verify without -CAfile should fail as openssl"

run_clu crl -help
assert_exit_zero "$LAST_EXIT" "crl -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: crl" "-help should print usage on stdout"
