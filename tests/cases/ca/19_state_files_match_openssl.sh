. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Both tools sign and then revoke in their own CA directory; the database,
# attribute and serial files (and their .old copies) must end up alike
csr="$FIXTURES/csr/rsa2048.csr.pem"
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init)
done

cd ossl
run_openssl ca -batch -config ca.cnf -in "$csr" -out signed.pem
assert_exit_zero "$LAST_EXIT" "openssl ca should sign"
run_openssl ca -config ca.cnf -revoke signed.pem
assert_exit_zero "$LAST_EXIT" "openssl ca should revoke"
cd ../clu
run_clu ca -config ca.cnf -in "$csr" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca should sign"
run_clu ca -config ca.cnf -revoke signed.pem
assert_exit_zero "$LAST_EXIT" "ca should revoke"
cd ..

# Dates differ by the seconds between runs, so compare their shape. The CR
# strip is for our CRLF serial file (Phase 5D)
shape() { tr -d '\r' < "$1" | sed -E 's/[0-9]{12}Z/<date>/g'; }
for f in index.txt index.txt.old index.txt.attr index.txt.attr.old serial serial.old; do
    [ -f "ossl/$f" ] || fail "openssl should have written $f"
    [ -f "clu/$f" ] || fail "ca should have written $f"
    assert_eq "$(shape "clu/$f")" "$(shape "ossl/$f")" "$f should match openssl's"
done
assert_eq "$(cut -f1 clu/index.txt)" "R" "the database should show the revocation"
assert_eq "$(cut -f1 clu/index.txt.old)" "V" "the .old database should be the one before revoking"

# A failure before anything is written leaves the CA state untouched
cd clu
cp index.txt before.txt
cp serial serial.before
run_clu ca -config ca.cnf -in "$csr" -out /nonexistent/dir/signed.pem
assert_exit_nonzero "$LAST_EXIT" "ca should fail to write to a missing directory"
assert_files_equal index.txt before.txt "the database should be unchanged after a failed signing"
assert_files_equal serial serial.before "the serial should be unchanged after a failed signing"
