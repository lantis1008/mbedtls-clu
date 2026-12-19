. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# req -x509 used to round-trip its subject through a 256-byte buffer, so a
# long subject failed. The issuer is the subject, exactly.
key="$FIXTURES/keys/rsa2048.key.pem"
long=$(printf 'x%.0s' $(seq 1 60))
subj="/C=GB/ST=S$long/L=L$long/O=O$long/OU=U$long/CN=c$long"

run_clu req -x509 -new -key "$key" -sha256 -subj "$subj" -out clu.pem
assert_exit_zero "$LAST_EXIT" "req -x509 with a long subject should exit 0"
run_openssl req -x509 -new -key "$key" -sha256 -subj "$subj" -out ossl.pem
assert_exit_zero "$LAST_EXIT" "openssl req -x509 with a long subject should exit 0"

names() { openssl_out x509 -in "$1" -noout "$2" -nameopt RFC2253,show_type | sed 's/^[a-z]*=//'; }
assert_eq "$(names clu.pem -subject)" "$(names ossl.pem -subject)" "the subject should match openssl's"
assert_eq "$(names clu.pem -issuer)" "$(names clu.pem -subject)" "the issuer should be the subject"
assert_verify_ok clu.pem clu.pem "the self-signed certificate should verify"
