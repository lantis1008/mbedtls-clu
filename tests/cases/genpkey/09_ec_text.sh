. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -text on an EC key used to overflow a heap buffer building the public point
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp384r1 -out ec.key -text
assert_exit_zero "$LAST_EXIT" "genpkey -algorithm ec -text should exit 0, not crash"
assert_contains "$LAST_STDOUT" "Private-Key: \(384 bit\)" "-text should print the key size"

# The printed public point must match openssl's view of the written key
clu_pub=$(sed -n '/^pub:/,/^ASN1 OID/p' "$LAST_STDOUT" | grep -v '^pub:\|^ASN1' | tr -d ' \t\n:' | tr 'A-F' 'a-f')
ossl_pub=$(openssl_out pkey -in ec.key -noout -text | sed -n '/^pub:/,/^ASN1 OID/p' | grep -v '^pub:\|^ASN1' | tr -d ' \t\n:')
assert_eq "$clu_pub" "$ossl_pub" "the printed public point should match openssl's"
