. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# With unique_subject = yes in index.txt.attr, a subject already in the
# database is refused, as openssl does; a different one is signed
echo "unique_subject = yes" > index.txt.attr
key="$FIXTURES/keys/rsa2048.key.pem"
csr_for() { OPENSSL_CONF=/dev/null run_openssl req -new -key "$key" -subj "$1" -out "$2"; }

csr_for "/C=GB/OU=One/OU=Two/CN=unique.example.com" first.csr
run_clu ca -config ca.cnf -in first.csr -out first.pem
assert_exit_zero "$LAST_EXIT" "the first certificate should be signed"

run_clu ca -config ca.cnf -in first.csr -out again.pem
assert_exit_nonzero "$LAST_EXIT" "the same subject should be refused"
assert_contains "$LAST_STDERR" "already found" "the duplicate should be reported"
run_openssl ca -batch -config ca.cnf -in first.csr -out ossl.pem
assert_exit_nonzero "$LAST_EXIT" "openssl should also refuse the same subject"

# Differs only in the first of the repeated OUs
csr_for "/C=GB/OU=Three/OU=Two/CN=unique.example.com" second.csr
run_clu ca -config ca.cnf -in second.csr -out second.pem
assert_exit_zero "$LAST_EXIT" "a different subject should be signed"
assert_eq "$(wc -l < index.txt | tr -d ' ')" "2" "the database should hold both certificates"

# Only valid entries count, as in openssl: once revoked, a subject can be
# issued again
run_clu ca -config ca.cnf -revoke first.pem
assert_exit_zero "$LAST_EXIT" "the first certificate should be revoked"
run_clu ca -config ca.cnf -in first.csr -out reissued.pem
assert_exit_zero "$LAST_EXIT" "a revoked subject should be issued again"
