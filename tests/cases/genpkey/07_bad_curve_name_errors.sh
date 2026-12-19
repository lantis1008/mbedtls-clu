. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# An unknown curve name is rejected cleanly (it once crashed instead)
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:nosuchcurve -out ec.key
assert_exit_nonzero "$LAST_EXIT" "an unrecognized curve name should be rejected cleanly, not crash"
assert_contains "$LAST_STDERR" "Unknown curve: nosuchcurve" "the curve should be named"
[ ! -f ec.key ] || fail "should not have produced an output file"
