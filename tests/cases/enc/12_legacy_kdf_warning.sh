. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# openssl warns on stderr whenever a key comes from a pass phrase through the
# legacy KDF; -pbkdf2, -iter and an explicit -K don't
printf 'hello' > plain.txt
openssl_out enc -aes-256-cbc -pass pass:x -in plain.txt -out legacy.enc
K=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
IV=00112233445566778899aabbccddeeff
warnings() { grep 'deprecated key derivation\|^Using -iter' "$1" || true; }
for args in "-e -pass pass:x" "-d -pass pass:x -in legacy.enc" "-e -k x -nosalt" "-e -pass pass:x -P" \
            "-e -pass pass:x -pbkdf2" "-e -pass pass:x -iter 5" "-e -K $K -iv $IV"; do
    case "$args" in *-in\ *) in= ;; *) in="-in plain.txt" ;; esac
    # shellcheck disable=SC2086
    run_openssl enc -aes-256-cbc $args $in -out out.bin
    warnings "$LAST_STDERR" > want.txt
    # shellcheck disable=SC2086
    run_clu enc -aes-256-cbc $args $in -out out.bin
    assert_exit_zero "$LAST_EXIT" "enc $args should work"
    warnings "$LAST_STDERR" > got.txt
    assert_files_equal got.txt want.txt "enc $args should warn as openssl does"
done
