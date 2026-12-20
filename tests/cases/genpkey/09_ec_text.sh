. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -text on an EC key used to overflow a heap buffer building the public point.
# With -out, the key and then its text go into the file, exactly as openssl's
# pkey -text prints that key
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp384r1 -out ec.key -text
assert_exit_zero "$LAST_EXIT" "genpkey -algorithm ec -text should exit 0, not crash"
assert_empty_file "$LAST_STDOUT" "nothing should go to stdout with -out"
assert_contains ec.key "^Private-Key: \(384 bit\)" "-text should print the key size into the file"
openssl_out pkey -in ec.key -text > want.txt
assert_files_equal ec.key want.txt "the key and text should be what openssl prints"
