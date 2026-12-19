. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit
cert="$FIXTURES/certs/ca.cert.pem"
for args in "-in $cert -bogus" "-in" "-in $cert extra" ""; do
    run_clu x509 $args
    assert_exit_nonzero "$LAST_EXIT" "x509 $args should fail"
    assert_empty_file "$LAST_STDOUT" "x509 $args should print nothing on stdout"
done

run_clu x509 -in "$cert" -bogus
assert_contains "$LAST_STDERR" "Unknown option: -bogus" "unknown options should be named"

run_clu x509 -help
assert_exit_zero "$LAST_EXIT" "x509 -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: x509" "-help should print usage on stdout"
