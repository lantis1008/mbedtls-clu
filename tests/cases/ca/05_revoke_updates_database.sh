. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# -revoke finds the entry this tool just issued. It used to compare the
# colon-separated serial ("10:00") with the database's ("1000") and never
# matched.
run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem -days 365 -md sha256
assert_exit_zero "$LAST_EXIT" "ca signing should exit 0"

run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -revoke signed.pem
assert_exit_zero "$LAST_EXIT" "ca -revoke should exit 0"

line=$(head -1 index.txt)
status=$(printf '%s' "$line" | cut -f1)
assert_eq "$status" "R" "revoked cert's database status should become 'R': $line"
