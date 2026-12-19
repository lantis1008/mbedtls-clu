. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

echo "hello" > pt.txt
unset X

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit
for args in "-aes-999 -k x" "-aes-256-cbc -pass env:X" "-aes-256-cbc -kfile missing.txt" \
            "-aes-256-cbc -iter abc -k x" "-aes-256-cbc" "-k x" "-aes-256-cbc -k x stray"; do
    run_clu enc $args -in pt.txt
    assert_exit_nonzero "$LAST_EXIT" "enc $args should fail"
    assert_empty_file "$LAST_STDOUT" "enc $args should print nothing on stdout"
done

run_clu enc -aes-999 -k x -in pt.txt
assert_contains "$LAST_STDERR" "Unknown option: -aes-999" "an unknown cipher should be named"
run_clu enc -aes-256-cbc -in pt.txt
assert_contains "$LAST_STDERR" "passphrase .* or key .* is required" "a missing passphrase should say so"
run_clu enc -k x -in pt.txt
assert_contains "$LAST_STDERR" "cipher is required" "a missing cipher should say so"

# The last passphrase option wins, whichever form it takes
printf 'secret\n' > pw.txt
run_clu enc -aes-256-cbc -pbkdf2 -k wrong -pass file:pw.txt -in pt.txt -out ct.bin
assert_exit_zero "$LAST_EXIT" "enc with several passphrase options should exit 0"
run_openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:secret -in ct.bin -out rt.txt
assert_exit_zero "$LAST_EXIT" "openssl should decrypt with the last passphrase given"
assert_files_equal pt.txt rt.txt "the round trip should return the plaintext"

run_clu enc -help
assert_exit_zero "$LAST_EXIT" "enc -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: enc" "-help should print usage on stdout"

# env: is a pass phrase source too
export CLU_TEST_PW=secret
run_clu enc -aes-256-cbc -pbkdf2 -pass env:CLU_TEST_PW -in pt.txt -out ct2.bin
assert_exit_zero "$LAST_EXIT" "enc -pass env: should exit 0"
run_openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:secret -in ct2.bin -out rt2.txt
assert_files_equal pt.txt rt2.txt "openssl should decrypt with the env: pass phrase"
