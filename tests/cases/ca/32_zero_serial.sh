. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# A serial of 0 is written as INTEGER 0, as openssl: mbedtls's writer leaves
# the INTEGER empty, which no one can read
ca_db_init
echo 00 > serial
openssl_out req -new -newkey rsa:1024 -nodes -keyout /dev/null -subj "/CN=zero/O=mbedtls-clu Tests/C=GB" -out z.csr
run_clu ca -batch -config ca.cnf -in z.csr -out z.pem
assert_exit_zero "$LAST_EXIT" "ca should sign with serial 00"
assert_eq "$(openssl_out x509 -in z.pem -noout -serial)" "serial=00" "the certificate's serial should be 0"
assert_eq "$(cut -f4 index.txt)" "00" "the database should record 00"
