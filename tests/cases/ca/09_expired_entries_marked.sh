. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Expired entries are marked E only by -updatedb, as openssl: signing leaves
# them. Seed past and future dates in both UTCTime (YYMMDDHHMMSSZ) and
# GeneralizedTime (YYYYMMDDHHMMSSZ)
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init &&
        printf 'V\t200101000000Z\t\t01\tunknown\t/CN=expired-utctime\n' >> index.txt &&
        printf 'V\t20200101000000Z\t\t02\tunknown\t/CN=expired-generalized\n' >> index.txt &&
        printf 'V\t491231235959Z\t\t03\tunknown\t/CN=valid-utctime-2049\n' >> index.txt &&
        printf 'V\t20991231235959Z\t\t04\tunknown\t/CN=valid-generalized\n' >> index.txt)
done

serial_status() {
    awk -F '\t' -v s="$1" '$4 == s { print $1 }' index.txt
}

cd clu
run_clu ca -config ca.cnf -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca signing should exit 0"
assert_eq "$(serial_status 01)" "V" "signing should not mark entries expired, as openssl"
assert_eq "$(serial_status 1000)" "V" "newly issued cert should be valid"

run_clu ca -config ca.cnf -updatedb
assert_exit_zero "$LAST_EXIT" "ca -updatedb should exit 0"
assert_eq "$(serial_status 01)" "E" "past UTCTime entry should be marked expired"
assert_eq "$(serial_status 02)" "E" "past GeneralizedTime entry should be marked expired"
assert_eq "$(serial_status 03)" "V" "2049 UTCTime entry should stay valid"
assert_eq "$(serial_status 04)" "V" "future GeneralizedTime entry should stay valid"
grep "=Expired" "$LAST_STDERR" > clu.updatedb.stderr
cd ../ossl
run_openssl ca -config ca.cnf -updatedb
grep "=Expired" "$LAST_STDERR" > ossl.updatedb.stderr
cd ..
assert_files_equal clu/clu.updatedb.stderr ossl/ossl.updatedb.stderr "-updatedb should report what it marked as openssl does"
assert_eq "$(sed -n 1,4p clu/index.txt)" "$(cat ossl/index.txt)" "-updatedb should mark what openssl marks"

# Nothing left to mark: nothing reported, the database untouched
cd clu
cp index.txt before.txt
cp index.txt.old before.old
run_clu ca -config ca.cnf -updatedb
assert_exit_zero "$LAST_EXIT" "ca -updatedb with nothing to do should exit 0"
grep -q "=Expired" "$LAST_STDERR" && fail "-updatedb with nothing to do should report nothing"
assert_files_equal index.txt.old before.old "-updatedb with nothing to do shouldn't rewrite the database"

# With another operation, -updatedb runs first
printf 'V\t200101000000Z\t\t05\tunknown\t/CN=expired-later\n' >> index.txt
run_clu ca -config ca.cnf -updatedb -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "ca -updatedb -gencrl should exit 0"
assert_eq "$(serial_status 05)" "E" "-updatedb should run along with -gencrl"
[ -s crl.pem ] || fail "-gencrl should still write the CRL"
