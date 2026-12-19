. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

csr="$FIXTURES/csr/rsa2048.csr.pem"

# A line without 6 tab-separated fields is rejected, as openssl does
# (this used to crash), and the database is left alone
for bad in 'V	491231235959Z		01' 'V	491231235959Z		01	unknown	/CN=a	extra'; do
    printf '%s\n' "$bad" > index.txt
    cp index.txt before.txt
    run_clu ca -config ca.cnf -in "$csr" -out signed.pem
    assert_exit_nonzero "$LAST_EXIT" "a malformed database line should be rejected"
    assert_contains "$LAST_STDERR" "line 1 is malformed" "the bad line should be reported"
    assert_files_equal index.txt before.txt "the database should be unchanged"
    run_openssl ca -batch -config ca.cnf -in "$csr" -out ossl.pem
    assert_exit_nonzero "$LAST_EXIT" "openssl should also reject the database"
done

# If the new database can't be written, the old one stays in place.
# Root ignores the read-only directory, so this part needs a normal user.
[ "$(id -u)" = 0 ] && exit 0
: > index.txt
mkdir db
mv index.txt index.txt.attr db/
sed 's#^database .*#database = ./db/index.txt#' ca.cnf > ro.cnf
chmod 555 db
run_clu ca -config ro.cnf -in "$csr" -out ro.pem
chmod 755 db
assert_exit_nonzero "$LAST_EXIT" "an unwritable database directory should fail"
[ -f db/index.txt ] || fail "index.txt should still exist after a failed save"
[ -f db/index.txt.new ] && fail "no index.txt.new should be left behind"
assert_empty_file db/index.txt "the database should be unchanged"
# Nothing is committed when the save fails, as in openssl
assert_eq "$(cat serial)" "1000" "the serial should not advance"
[ -e ro.pem ] && fail "no certificate should be written"
[ -e serial.new ] && fail "no serial.new should be left behind"
exit 0
