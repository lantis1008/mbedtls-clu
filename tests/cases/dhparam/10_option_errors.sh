. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -noout/-text used to be rejected when given as the last argument
run_clu dhparam -out p.pem 256 -text
assert_exit_zero "$LAST_EXIT" "-text as the last argument should be accepted"
assert_contains "$LAST_STDOUT" "DH Parameters: \(256 bit\)" "-text as the last argument should print the parameters"
run_clu dhparam -in p.pem -out q.pem -noout
assert_exit_zero "$LAST_EXIT" "-noout as the last argument should be accepted"

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit.
# Unknown options used to be ignored silently.
for args in "-out x.pem -bogus 256" "-out x.pem abc" "-out x.pem 256 512" "-outform XML -out x.pem 256" "-out"; do
    run_clu dhparam $args
    assert_exit_nonzero "$LAST_EXIT" "dhparam $args should fail"
    assert_empty_file "$LAST_STDOUT" "dhparam $args should print nothing on stdout"
done
[ -e x.pem ] && fail "a rejected command line should not write output"

run_clu dhparam -out x.pem -bogus 256
assert_contains "$LAST_STDERR" "Unknown option: -bogus" "unknown options should be named"

run_clu dhparam -help
assert_exit_zero "$LAST_EXIT" "dhparam -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: dhparam" "-help should print usage on stdout"
