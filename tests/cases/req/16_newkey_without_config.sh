. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# -newkey used to require default_keyfile in a config file, even with -keyout
run_clu req -sha256 -newkey rsa:2048 -nodes -keyout new.key.pem -subj "CN=newkey.example.com" -out new.csr
assert_exit_zero "$LAST_EXIT" "req -newkey without a config should exit 0"
assert_csr_verify_ok new.csr "the CSR from a fresh key should verify"

# The CSR must carry the public half of the key written to -keyout
csr_pub=$(openssl_out req -in new.csr -noout -pubkey)
key_pub=$(openssl_out pkey -in new.key.pem -pubout)
assert_eq "$csr_pub" "$key_pub" "the CSR should be signed with the -keyout key"

# A key generation failure must stop req, not carry on with no key
run_clu req -sha256 -newkey rsa:2048 -nodes -keyout missing-dir/k.pem -subj CN=x -out bad.csr
assert_exit_nonzero "$LAST_EXIT" "a failed key generation should fail req"
[ ! -e bad.csr ] || fail "no CSR should be written when key generation fails"
