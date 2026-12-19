. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# "-in x -check" with no -out reports on stderr and, as with openssl, writes
# the parameters to stdout (it used to write nothing at all)
run_clu dhparam -2 -out orig.pem 512
assert_exit_zero "$LAST_EXIT" "generating the input params should exit 0"

run_clu dhparam -in orig.pem -check
assert_exit_zero "$LAST_EXIT" "dhparam -in ... -check with no -out should exit 0"
assert_contains "$LAST_STDERR" "OK" "-check should report the params are OK on stderr"
assert_files_equal orig.pem "$LAST_STDOUT" "the parameters should be written to stdout unchanged"

run_clu dhparam -in orig.pem -check -noout
assert_exit_zero "$LAST_EXIT" "dhparam -check -noout should exit 0"
assert_empty_file "$LAST_STDOUT" "-noout should suppress the stdout output"
