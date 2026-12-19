. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Option errors follow OpenSSL: a one-line reason plus "Use -help for summary."
# on stderr, nothing on stdout, non-zero exit. -help goes to stdout.
for args in "-bogus 8" "8 9" "abc"; do
    run_clu rand $args
    assert_exit_nonzero "$LAST_EXIT" "rand $args should fail"
    assert_empty_file "$LAST_STDOUT" "rand $args should print nothing on stdout"
done

run_clu rand -bogus 8
assert_contains "$LAST_STDERR" "Unknown option: -bogus" "unknown options should be named"
assert_contains "$LAST_STDERR" "Use -help for summary" "errors should point at -help"

run_clu rand -help
assert_exit_zero "$LAST_EXIT" "rand -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: rand" "-help should print usage on stdout"

# Options may follow the byte count, as with openssl
run_clu rand 8 -hex
assert_exit_zero "$LAST_EXIT" "rand 8 -hex should exit 0"
hex=$(tr -d '[:space:]' < "$LAST_STDOUT")
assert_eq "${#hex}" "16" "rand 8 -hex should print 16 hex digits"
