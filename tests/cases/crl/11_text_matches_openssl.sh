. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# crl prints exactly what openssl's does: -text (X509_CRL_print_ex), the
# fields in command-line order with -nameopt/-dateopt, and where each goes
csr="$FIXTURES/csr/rsa2048.csr.pem"
sed -i '/^serial/a crlnumber = ./crlnumber\ncrl_extensions = crl_ext' ca.cnf
printf '%s\n' '[crl_ext]' 'authorityKeyIdentifier = keyid,issuer:always' >> ca.cnf
grep -v '^crl' ca.cnf > plain.cnf
echo 0F > crlnumber

run_openssl ca -batch -config plain.cnf -gencrl -out v1.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a v1 CRL"
for reason in keyCompromise certificateHold removeFromCRL ""; do
    run_openssl ca -batch -config ca.cnf -in "$csr" -out cert.pem
    if [ -n "$reason" ]; then
        run_openssl ca -config ca.cnf -revoke cert.pem -crl_reason "$reason"
    else
        run_openssl ca -config ca.cnf -revoke cert.pem
    fi
    assert_exit_zero "$LAST_EXIT" "openssl should revoke ($reason)"
done
run_openssl ca -config ca.cnf -gencrl -out v2.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a v2 CRL"
printf 'AB%.0s' $(seq 20) > crlnumber
echo >> crlnumber
run_openssl ca -config ca.cnf -gencrl -out bignum.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a CRL with a 160-bit number"
openssl_out crl -in v2.pem -outform DER -out v2.der
# One from ca -gencrl too
run_clu ca -config ca.cnf -gencrl -out own.pem
assert_exit_zero "$LAST_EXIT" "ca should write a CRL"

# same <args...> - both tools' stdout (and exit) must be identical
same() {
    run_openssl crl "$@"
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu crl "$@"
    assert_eq "$LAST_EXIT" "$want_exit" "crl $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "crl $* differs from openssl: $(diff want.out "$LAST_STDOUT" | head -20 | tr '\n' ' ')"
}
for f in v1.pem v2.pem bignum.pem own.pem; do
    same -in "$f" -noout -text
done
same -in v2.pem -noout -text -nameopt multiline
same -in v2.pem -noout -text -nameopt RFC2253
same -in v2.pem -noout -nextupdate -crlnumber -issuer -lastupdate
same -in v2.pem -noout -lastupdate -nextupdate -dateopt iso_8601
same -in v2.pem -noout -issuer -nameopt RFC2253,show_type -lastupdate -issuer
same -in v2.pem -noout -fingerprint -sha256
same -in v2.pem -noout -fingerprint
same -in v2.pem -noout -text -issuer -crlnumber
same -in v2.pem
same -in v2.der -inform DER -noout -text
same -in v2.pem -outform DER
same -in v1.pem -noout -crlnumber

# stdin without -in
openssl_out crl -noout -issuer < v2.pem > want.out
"$MBEDTLS_CLU_BIN" crl -noout -issuer < v2.pem > got.out 2>/dev/null
assert_files_equal got.out want.out "crl should read stdin without -in"

# With -out the text goes ahead of the CRL into the file; fields stay on stdout
run_openssl crl -in v2.pem -issuer -text -out ossl.out
cp "$LAST_STDOUT" ossl.stdout
run_clu crl -in v2.pem -issuer -text -out clu.out
assert_files_equal "$LAST_STDOUT" ossl.stdout "the fields should go to stdout, as openssl"
assert_files_equal clu.out ossl.out "the text and CRL should go to -out, as openssl"

# -inform is enforced, as openssl
run_clu crl -in v2.pem -inform DER -noout
assert_exit_nonzero "$LAST_EXIT" "a PEM CRL with -inform DER should fail"
assert_contains "$LAST_STDERR" "Could not find CRL from v2.pem" "the error should match openssl's"

# Verification: -CAfile alone implies it; messages on stderr as openssl's
run_clu crl -in v2.pem -noout -CAfile ca.cert.pem
assert_exit_zero "$LAST_EXIT" "-CAfile should verify"
assert_contains "$LAST_STDERR" "^verify OK$" "a good CRL should print verify OK"
openssl_out req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=other -out other.pem
run_clu crl -in v2.pem -noout -verify -CAfile other.pem
assert_exit_nonzero "$LAST_EXIT" "an unrelated CA should fail"
assert_contains "$LAST_STDERR" "Error getting CRL issuer certificate" "the error should match openssl's"
cp v2.der bad.der
off=$(( $(wc -c < v2.der) - 3 ))
byte=$(od -An -tu1 -j "$off" -N1 v2.der | tr -d ' ')
printf "\\$(printf '%03o' $(( byte ^ 1 )))" | dd of=bad.der bs=1 seek="$off" conv=notrunc 2>/dev/null
run_clu crl -in bad.der -inform DER -noout -verify -CAfile ca.cert.pem -issuer
assert_exit_nonzero "$LAST_EXIT" "a bad signature should fail"
assert_contains "$LAST_STDERR" "^verify failure$" "the error should match openssl's"
assert_empty_file "$LAST_STDOUT" "nothing should be printed after a failed verify"
