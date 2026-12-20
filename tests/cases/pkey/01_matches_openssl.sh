. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# pkey writes and prints keys as openssl's does: PKCS#8 by default, the
# traditional form for -traditional or DER, public keys, the text, -check,
# encrypted input and the errors; stdout, stderr (less openssl's error stack)
# and the exit code
cp "$FIXTURES/keys/ec-p256.key.pem" ec.pem
cp "$FIXTURES/keys/rsa2048.key.pem" rsa.pem
openssl_out genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem
openssl_out genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out p521.pem
openssl_out genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -pkeyopt rsa_keygen_pubexp:3 -out rsa3.pem
openssl_out pkey -in ec.pem -traditional -out ec.trad.pem
openssl_out pkey -in rsa.pem -outform DER -out rsa.der
openssl_out pkey -in ec.pem -pubout -out ec.pub.pem
openssl_out pkey -in rsa.pem -pubout -outform DER -out rsa.pub.der
openssl_out pkey -in ec.pem -aes256 -passout pass:secret -out ec.p8enc.pem
openssl_out pkey -in rsa.pem -traditional -aes256 -passout pass:secret -out rsa.encpem.pem
echo secret > pass.txt
# An EC key whose public point isn't its private key's
openssl_out genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out other.pem
openssl_out pkey -in ec.pem -traditional -outform DER -out a.der
openssl_out pkey -in other.pem -traditional -outform DER -out b.der
size=$(wc -c < a.der)
{ head -c $(( size - 66 )) a.der; tail -c 66 b.der; } > mismatch.der
[ -s rsa.encpem.pem ] && [ -s mismatch.der ] || fail "the fixtures should have been made"

same() {
    run_openssl pkey "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu pkey "$@"
    grep -v '^Calling \|^  \. ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "pkey $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "pkey $* stdout differs from openssl: $(diff want.out "$LAST_STDOUT" | head -10 | tr '\n' ' ')"
    cmp -s got.err want.err || fail "pkey $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}
for k in ec.pem rsa.pem p384.pem p521.pem rsa3.pem ec.trad.pem rsa.der; do
    same -in "$k"
    same -in "$k" -traditional
    same -in "$k" -outform DER
    same -in "$k" -pubout
    same -in "$k" -pubout -outform DER
    same -in "$k" -text
    same -in "$k" -text_pub -noout
    same -in "$k" -pubout -text
    same -in "$k" -pubin
    same -in "$k" -check -noout
    same -in "$k" -pubcheck
done
for k in ec.pub.pem rsa.pub.der; do
    same -pubin -in "$k"
    same -pubin -in "$k" -text -outform DER
    same -pubin -in "$k" -text -noout -outform DER
    same -pubin -in "$k" -check
    same -in "$k"
done
# Encrypted input: PKCS#8 and legacy PEM
same -in ec.p8enc.pem -passin pass:secret
same -in ec.p8enc.pem -passin file:pass.txt -text -noout
same -in ec.p8enc.pem -passin pass:wrong
same -in rsa.encpem.pem -passin pass:secret
same -in rsa.encpem.pem -passin pass:wrong
# -check, -inform, warnings and errors
same -in mismatch.der -check
same -in mismatch.der -pubcheck -noout
same -in rsa.der -inform DER -noout -text_pub
same -in rsa.der -inform PEM
same -in ec.pem -inform DER
same -in nosuch.pem
same -in ec.pem -traditional -noout
same -in ec.pem -traditional -outform DER
same -in ec.pem -text -text_pub -noout
same -in ec.pem -passout pass:x
same -in ec.pem -outform DER -aes256
same -in ec.pem -text -outform DER -passout pass:x -traditional

# -text and -check go into -out, after the check and the key
run_openssl pkey -in ec.pem -check -text -out want.pem
run_clu pkey -in ec.pem -check -text -out got.pem
assert_exit_zero "$LAST_EXIT" "pkey -out should work"
assert_files_equal got.pem want.pem "-out should hold what openssl writes"
assert_empty_file "$LAST_STDOUT" "nothing should go to stdout with -out"

# stdin without -in
openssl_out pkey -pubout < rsa.pem > want.out
"$MBEDTLS_CLU_BIN" pkey -pubout < rsa.pem > got.out 2>/dev/null
assert_files_equal got.out want.out "pkey should read stdin without -in"

# An encrypted key in the traditional form isn't supported: a clear error, no key
run_clu pkey -in ec.pem -aes256 -passout pass:x -traditional
assert_exit_nonzero "$LAST_EXIT" "an encrypted traditional key can't be written"
assert_contains "$LAST_STDERR" "not supported" "the error should say why"
assert_empty_file "$LAST_STDOUT" "no key should be written"
for opt in "-ec_conv_form compressed" "-ec_param_enc explicit"; do
    run_clu pkey -in ec.pem $opt
    assert_exit_nonzero "$LAST_EXIT" "$opt can't be written by mbedtls"
    assert_contains "$LAST_STDERR" "not supported" "$opt should say why"
done
run_clu pkey -in ec.pem -ec_conv_form uncompressed -ec_param_enc named_curve
assert_exit_zero "$LAST_EXIT" "the forms mbedtls writes should be accepted"

run_clu pkey -help
assert_exit_zero "$LAST_EXIT" "pkey -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: pkey" "-help should print usage on stdout"
