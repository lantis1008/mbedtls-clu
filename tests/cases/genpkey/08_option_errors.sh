. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit,
# and no key file left behind
for args in "-algorithm dsa" "-pkeyopt rsa_keygen_bits:512" "-pkeyopt rsa_keygen_bits:abc" \
            "-pkeyopt foo:1" "-pkeyopt nocolon" "-outform XML" "-bogus" "stray"; do
    run_clu genpkey $args -out k.pem
    assert_exit_nonzero "$LAST_EXIT" "genpkey $args should fail"
    assert_empty_file "$LAST_STDOUT" "genpkey $args should print nothing on stdout"
    [ ! -e k.pem ] || fail "genpkey $args should not write a key"
done

run_clu genpkey -pkeyopt rsa_keygen_bits:512 -out k.pem
assert_contains "$LAST_STDERR" "Invalid RSA key size" "a bad key size should say why"
run_clu genpkey -algorithm dsa -out k.pem
assert_contains "$LAST_STDERR" "Unsupported algorithm: dsa" "an unsupported algorithm should be named"

run_clu genpkey -help
assert_exit_zero "$LAST_EXIT" "genpkey -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: genpkey" "-help should print usage on stdout"
assert_contains "$LAST_STDOUT" "prime256v1, P-256" "-help should list the available curves, by openssl's names"
