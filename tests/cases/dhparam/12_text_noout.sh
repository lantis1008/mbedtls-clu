. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -text -noout prints the parameters as text and nothing else, as openssl
# does (it used to print nothing)
openssl dhparam -out dh.pem 512 2>/dev/null || fail "openssl should make DH parameters"
run_clu dhparam -in dh.pem -text -noout
assert_exit_zero "$LAST_EXIT" "dhparam -text -noout should exit 0"
assert_contains "$LAST_STDOUT" "DH Parameters: \(512 bit\)" "the text should be printed"
grep -q "BEGIN DH PARAMETERS" "$LAST_STDOUT" && fail "-noout should still suppress the PEM"
exit 0
