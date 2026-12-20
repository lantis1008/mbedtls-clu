. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

key="$FIXTURES/keys/rsa2048.key.pem"

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit
check() {
    expect="$1"; shift
    run_clu req "$@"
    assert_exit_nonzero "$LAST_EXIT" "req $* should fail"
    assert_empty_file "$LAST_STDOUT" "req $* should print nothing on stdout"
    assert_contains "$LAST_STDERR" "$expect" "req $* should explain why"
    [ ! -e r.csr ] || fail "req $* should not write output"
}
check "Unknown option: -bogus"             -bogus -sha256 -key "$key" -subj CN=x -out r.csr
check "Unknown option: -sha999"            -sha999 -key "$key" -subj CN=x -out r.csr
check "Invalid format"                     -sha256 -key "$key" -subj CN=x -outform XML -out r.csr
check "-new and -in cannot be used"        -new -in x.csr -out r.csr
check "-key and -newkey cannot be used"    -key "$key" -newkey rsa:2048 -keyout k.pem -out r.csr
check "No subject"                         -sha256 -key "$key" -out r.csr
check "Invalid -newkey RSA size"           -sha256 -newkey rsa:512 -keyout k.pem -subj CN=x -out r.csr
check "Unsupported -newkey value"          -sha256 -newkey dsa:p.pem -keyout k.pem -subj CN=x -out r.csr
check "-days must be greater than 0"       -x509 -days 0 -sha256 -key "$key" -subj CN=x -out r.csr

# Digest flags are case-insensitive, as in openssl
run_clu req -SHA256 -key "$key" -subj CN=x -out r.csr
assert_exit_zero "$LAST_EXIT" "req -SHA256 should be accepted"

run_clu req -help
assert_exit_zero "$LAST_EXIT" "req -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: req" "-help should print usage on stdout"

# Without -keyout the new key goes to stdout, ahead of the request, as openssl
run_clu req -sha256 -newkey rsa:1024 -nodes -subj CN=x
assert_exit_zero "$LAST_EXIT" "req -newkey without -keyout should work"
assert_eq "$(grep '^-----BEGIN' "$LAST_STDOUT" | tr '\n' ' ')" "-----BEGIN PRIVATE KEY----- -----BEGIN CERTIFICATE REQUEST----- " \
    "the key should come first on stdout"
