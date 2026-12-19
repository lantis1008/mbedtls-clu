. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

run_clu version
assert_exit_zero "$LAST_EXIT" "version should exit 0"
assert_contains "$LAST_STDOUT" "^MbedTLS-CLU " "version should print the version"

for cmd in help -help; do
    run_clu $cmd
    assert_exit_zero "$LAST_EXIT" "$cmd should exit 0"
    assert_contains "$LAST_STDOUT" "usage: mbedtls \\[" "$cmd should print usage on stdout"
    assert_contains "$LAST_STDOUT" "rand" "$cmd should list every utility"
done

run_clu bogus
assert_exit_nonzero "$LAST_EXIT" "an unknown command should fail"
assert_empty_file "$LAST_STDOUT" "an unknown command should print nothing on stdout"
assert_contains "$LAST_STDERR" "Invalid command 'bogus'" "an unknown command should be named"

run_clu
assert_exit_nonzero "$LAST_EXIT" "no command should fail"
assert_empty_file "$LAST_STDOUT" "no command should print usage on stderr only"
