. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Without -out the key goes to stdout, as with openssl
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256r1
assert_exit_zero "$LAST_EXIT" "genpkey with no -out should exit 0"
cp "$LAST_STDOUT" key.pem
run_openssl pkey -in key.pem -noout
assert_exit_zero "$LAST_EXIT" "openssl should parse the key written to stdout"

# With -text: the key once, then the text (openssl's order)
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256r1 -text
assert_exit_zero "$LAST_EXIT" "genpkey -text with no -out should exit 0"
assert_eq "$(grep -c 'BEGIN PRIVATE KEY' "$LAST_STDOUT")" "1" "the key should appear once"
assert_eq "$(head -1 "$LAST_STDOUT")" "-----BEGIN PRIVATE KEY-----" "the key should come before the text"
assert_contains "$LAST_STDOUT" "^Private-Key: \(256 bit\)" "the text should follow"
cp "$LAST_STDOUT" text.out
openssl_out pkey -in text.out -text > want.txt
assert_files_equal text.out want.txt "the key and text should be what openssl prints"

run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256r1 -outform DER
assert_exit_zero "$LAST_EXIT" "genpkey -outform DER with no -out should exit 0"
cp "$LAST_STDOUT" key.der
run_openssl pkey -inform DER -in key.der -noout
assert_exit_zero "$LAST_EXIT" "openssl should parse the DER key written to stdout"
