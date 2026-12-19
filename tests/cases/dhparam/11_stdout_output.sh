. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Without -out the parameters go to stdout; progress goes to stderr
run_clu dhparam 512
assert_exit_zero "$LAST_EXIT" "dhparam with no -out should exit 0"
assert_contains "$LAST_STDERR" "Generating DH parameters" "progress should go to stderr"
cp "$LAST_STDOUT" dh.pem
assert_eq "$(head -1 dh.pem)" "-----BEGIN DH PARAMETERS-----" "stdout should hold only the parameters"
run_openssl dhparam -in dh.pem -noout
assert_exit_zero "$LAST_EXIT" "openssl should parse the parameters written to stdout"

# With -text: the text, then the PEM once (openssl's order)
run_clu dhparam -in dh.pem -text
assert_exit_zero "$LAST_EXIT" "dhparam -text with no -out should exit 0"
assert_eq "$(grep -c 'BEGIN DH PARAMETERS' "$LAST_STDOUT")" "1" "the PEM should appear once"
assert_contains "$LAST_STDOUT" "DH Parameters: \(512 bit\)" "the text should be printed"
assert_eq "$(tail -1 "$LAST_STDOUT")" "-----END DH PARAMETERS-----" "the PEM should come last"
