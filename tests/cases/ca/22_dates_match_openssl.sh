. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Two-digit years pivot at 50 (RFC 5280), and dates from 2050 are stored
# with a 4-digit year, as openssl does
csr="$FIXTURES/csr/rsa2048.csr.pem"
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init && sed -i 's/^\[ *CA_default *\]/&\ndefault_crl_days = 30/' ca.cnf)
done

# sign <start> <end> - both tools sign; the cert dates and the database
# expiry must match
sign() {
    cd ossl
    run_openssl ca -batch -config ca.cnf -startdate "$1" -enddate "$2" -in "$csr" -out cert.pem
    assert_exit_zero "$LAST_EXIT" "openssl ca should sign $1 to $2"
    cd ../clu
    run_clu ca -config ca.cnf -startdate "$1" -enddate "$2" -in "$csr" -out cert.pem
    assert_exit_zero "$LAST_EXIT" "ca should sign $1 to $2"
    cd ..
    assert_eq "$(openssl_out x509 -in clu/cert.pem -noout -dates)" "$(openssl_out x509 -in ossl/cert.pem -noout -dates)" \
        "the certificate dates should match openssl's for $1 to $2"
    assert_eq "$(tail -1 clu/index.txt | cut -f2)" "$(tail -1 ossl/index.txt | cut -f2)" \
        "the database expiry should match openssl's for $2"
}

sign 250101000000Z 20510101000000Z
sign 250101000000Z 491231235959Z
sign 20250101000000Z 21000101000000Z
# 50 is 1950, not 2050
sign 450101000000Z 500101000000Z

# -updatedb marks only the 1950 one expired, as openssl
(cd ossl && run_openssl ca -config ca.cnf -updatedb)
(cd clu && run_clu ca -config ca.cnf -updatedb)
assert_eq "$(cut -f1 clu/index.txt | tr -d '\n')" "VVVE" "only the 1950 certificate should be marked expired"
assert_eq "$(cut -f1 clu/index.txt | tr -d '\n')" "$(cut -f1 ossl/index.txt | tr -d '\n')" "-updatedb should match openssl"

# A CRL reads both kinds of revocation date from the database. openssl
# can't read a 4-digit one (it writes them from 2050), so that's ours only
for t in ossl clu; do
    printf 'R\t20510101000000Z\t480101000000Z\t0A\tunknown\t/CN=a\n' > $t/index.txt
    printf 'R\t20510101000000Z\t990101000000Z\t0C\tunknown\t/CN=c\n' >> $t/index.txt
done
cd ossl
run_openssl ca -config ca.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "openssl ca should write a CRL"
cd ../clu
run_clu ca -config ca.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "ca should write a CRL"
cd ..
dates() { openssl_out crl -in "$1" -noout -text | grep "Revocation Date"; }
assert_eq "$(dates clu/crl.pem)" "$(dates ossl/crl.pem)" "the CRL revocation dates should match openssl's"

printf 'R\t20510101000000Z\t20500101000000Z\t0B\tunknown\t/CN=b\n' >> clu/index.txt
cd clu
run_clu ca -config ca.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "ca should read a 4-digit revocation date"
cd ..
dates clu/crl.pem > dates.txt
assert_contains dates.txt "Jan  1 00:00:00 2050 GMT" "the 2050 revocation date should be in the CRL"
