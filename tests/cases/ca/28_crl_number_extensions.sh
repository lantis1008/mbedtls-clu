. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# CRLs as openssl writes them: v1 with no extensions by default, v2 for a
# revocation reason, crl_extensions (or -crlexts) and the crlnumber file
csr="$FIXTURES/csr/rsa2048.csr.pem"
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init &&
        sed -i '/^serial/a crlnumber = ./crlnumber\ncrl_extensions = crl_ext' ca.cnf &&
        printf '%s\n' '[crl_ext]' 'authorityKeyIdentifier = keyid,issuer:always' 'keyUsage = cRLSign' \
            '[other_ext]' 'authorityKeyIdentifier = keyid' >> ca.cnf &&
        grep -v '^crl' ca.cnf > plain.cnf &&
        echo 0F > crlnumber)
done

# Both tools' CRLs, field by field: the dates and signature differ
der() { openssl_out asn1parse -in "$1" | grep -v 'UTCTIME\|BIT STRING' | sed 's/^ *[0-9]*://'; }
same() {
    assert_eq "$(der "clu/$1")" "$(der "ossl/$1")" "$2"
}

cd ossl
run_openssl ca -config plain.cnf -gencrl -out v1.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a plain CRL"
run_openssl ca -config ca.cnf -gencrl -out v2.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a CRL with extensions"
run_openssl ca -config ca.cnf -gencrl -crlexts other_ext -crlhours 2 -out other.pem
assert_exit_zero "$LAST_EXIT" "openssl should take -crlexts"
run_openssl ca -batch -config plain.cnf -in "$csr" -out signed.pem
run_openssl ca -config plain.cnf -revoke signed.pem -crl_reason keyCompromise
run_openssl ca -config plain.cnf -gencrl -out reason.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a CRL with a reason"
cd ../clu
run_clu ca -config plain.cnf -gencrl -out v1.pem
assert_exit_zero "$LAST_EXIT" "ca should write a plain CRL"
run_clu ca -config ca.cnf -gencrl -out v2.pem
assert_exit_zero "$LAST_EXIT" "ca should write a CRL with extensions"
run_clu ca -config ca.cnf -gencrl -crlexts other_ext -crlhours 2 -out other.pem
assert_exit_zero "$LAST_EXIT" "ca should take -crlexts"
run_clu ca -config plain.cnf -in "$csr" -out signed.pem
run_clu ca -config plain.cnf -revoke signed.pem -crl_reason keyCompromise
run_clu ca -config plain.cnf -gencrl -out reason.pem
assert_exit_zero "$LAST_EXIT" "ca should write a CRL with a reason"
cd ..

same v1.pem "a CRL without crl_extensions or crlnumber should be v1, without extensions, as openssl's"
same v2.pem "crl_extensions and the CRL number should match openssl's"
same other.pem "-crlexts should replace crl_extensions, as openssl"
same reason.pem "a revocation reason should make the CRL v2, as openssl"
openssl_out crl -in clu/v1.pem -noout -text | grep -q 'Version 1 (0x0)' || fail "the plain CRL should be v1"
for f in crlnumber crlnumber.old; do
    assert_eq "$(cat "clu/$f")" "$(cat "ossl/$f")" "$f should match openssl's"
done
assert_eq "$(cat clu/crlnumber)" "11" "the CRL number should go up by one per CRL"

# crl -crlnumber, with and without one
for f in v1.pem v2.pem other.pem; do
    run_openssl crl -in "clu/$f" -noout -crlnumber
    want=$(cat "$LAST_STDOUT")
    run_clu crl -in "clu/$f" -noout -crlnumber
    assert_exit_zero "$LAST_EXIT" "crl -crlnumber should exit 0"
    assert_eq "$(cat "$LAST_STDOUT")" "$want" "crl -crlnumber should match openssl for $f"
done
echo "$(printf 'AB%.0s' $(seq 40))" > clu/crlnumber
(cd clu && run_clu ca -config ca.cnf -gencrl -out long.pem)
run_openssl crl -in clu/long.pem -noout -crlnumber
want=$(cat "$LAST_STDOUT")
run_clu crl -in clu/long.pem -noout -crlnumber
assert_eq "$(cat "$LAST_STDOUT")" "$want" "a long CRL number should wrap as openssl's"

# Errors, with openssl's messages
cd clu
echo 20 > crlnumber
run_clu ca -config ca.cnf -gencrl -crlexts nosuch -out x.pem
assert_exit_nonzero "$LAST_EXIT" "a missing CRL extension section should fail"
assert_contains "$LAST_STDERR" "Error checking CRL extension section nosuch" "the error should match openssl's"
grep -v '^default_crl_days' ca.cnf > nodays.cnf
run_clu ca -config nodays.cnf -gencrl -out x.pem
assert_exit_nonzero "$LAST_EXIT" "a CRL with no next update time should fail, as openssl"
assert_contains "$LAST_STDERR" "cannot lookup how long until the next CRL is issued" "the error should match openssl's"
run_clu ca -config ca.cnf -gencrl -out /nonexistent/dir/crl.pem
assert_exit_nonzero "$LAST_EXIT" "ca should fail to write to a missing directory"
assert_eq "$(cat crlnumber)" "20" "the CRL number should be unchanged after a failed CRL"
[ -f x.pem ] && fail "a failed CRL should leave no output"
rm crlnumber
run_clu ca -config ca.cnf -gencrl -out x.pem
assert_exit_nonzero "$LAST_EXIT" "a missing crlnumber file should fail, as openssl"
assert_contains "$LAST_STDERR" "error while loading CRL number" "the error should match openssl's"
