. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Edge case: 0 bytes requested should not crash. Real openssl rejects
# "rand -hex 0" outright (requires a positive count); mbedtls-clu accepts it
# and writes no hex digits, just the LF.
run_clu rand -hex 0
assert_exit_zero "$LAST_EXIT" "rand -hex 0 should exit 0, not crash"
hex=$(cat "$LAST_STDOUT" | tr -d '[:space:]')
assert_eq "$hex" "" "rand -hex 0 should produce no hex digits"

run_clu rand 0
assert_exit_zero "$LAST_EXIT" "rand 0 should exit 0"
assert_empty_file "$LAST_STDOUT" "rand 0 should write nothing"
