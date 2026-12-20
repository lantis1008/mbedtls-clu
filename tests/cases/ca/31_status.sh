. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -status reports a serial's database entry as openssl does: on stderr, with
# openssl's padding and case, ignoring leading zeros, and without doing
# anything else; openssl exits 1 whatever the answer, and so do we.
# EasyRSA's random serials (EASYRSA_RAND_SN) depend on "not present in db"
ca_db_init
printf 'V\t300101000000Z\t\t1000\tunknown\t/CN=valid\n' >> index.txt
printf 'R\t300101000000Z\t250101000000Z\t1001\tunknown\t/CN=revoked\n' >> index.txt
printf 'E\t200101000000Z\t\t1002\tunknown\t/CN=expired\n' >> index.txt
printf 'V\t200101000000Z\t\t0A0B\tunknown\t/CN=stale\n' >> index.txt
printf 'X\t300101000000Z\t\t1004\tunknown\t/CN=odd\n' >> index.txt
cp index.txt index.before
# Neither the CA key nor its certificate is needed
grep -v '^private_key\|^certificate' ca.cnf > nokey.cnf

same() {
    run_openssl ca "$@"
    grep -v ':error:\|^Using configuration from ' "$LAST_STDERR" > want.err
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu ca "$@"
    grep -v '^Calling \|^cl: \|^conf: \|^Final \|^CA DB Size: \|^  \. ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "ca $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "ca $* stdout differs from openssl: $(diff want.out "$LAST_STDOUT" | head -5 | tr '\n' ' ')"
    cmp -s got.err want.err || fail "ca $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}
for s in 1000 1001 1002 1004 0A0B a0b 0a0b 00001000 1005 99 abc 0x1000 zz ""; do
    same -config ca.cnf -status "$s"
done
same -config nokey.cnf -status 1000
# Nothing else happens: not -updatedb (0A0B has expired), -revoke or -gencrl
same -config ca.cnf -status 0A0B -updatedb
same -config ca.cnf -status 1005 -gencrl
assert_files_equal index.txt index.before "-status should leave the database alone"
