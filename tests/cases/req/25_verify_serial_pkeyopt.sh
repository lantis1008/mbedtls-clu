. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset MBEDTLS_CONF
export OPENSSL_CONF=/dev/null

key="$FIXTURES/keys/rsa2048.key.pem"
openssl_out req -new -key "$key" -subj /CN=x -out good.csr
# A request whose signature doesn't verify: one byte of it changed
openssl_out req -in good.csr -outform DER -out good.der
cp good.der bad.der
off=$(( $(wc -c < good.der) - 3 ))
printf '\000' | dd of=bad.der bs=1 seek="$off" conv=notrunc 2>/dev/null
openssl_out req -in bad.der -inform DER -out bad.csr
openssl_out req -in bad.csr -noout -verify > /dev/null 2>&1 && fail "the damaged request shouldn't verify"

same() {
    run_openssl req "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu req "$@"
    grep -v '^Calling \|^\[ req \] not found\|^Final \|^subject: \|^  \. ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "req $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "req $* stdout differs from openssl: $(diff want.out "$LAST_STDOUT" | head -6 | tr '\n' ' ')"
    cmp -s got.err want.err || fail "req $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}

# -verify: "verify OK" on stdout ahead of anything else, failure on stderr with
# nothing written; a bad signature is warned about whenever a request is read
same -in good.csr -verify -noout
same -in good.csr -verify
same -in good.csr -verify -subject -noout
same -in good.csr -verify -text -noout
same -in good.csr -verify -out v.pem
same -in bad.csr -verify -noout
same -in bad.csr -verify -text -subject
same -in bad.der -inform DER -verify -noout
same -in bad.csr -noout
same -in bad.csr -noout -subject
rm -f x.pem
run_clu req -in bad.csr -verify -out x.pem
[ ! -e x.pem ] || fail "a request that fails -verify shouldn't be written"
# A new request verifies too
run_clu req -new -key "$key" -subj /CN=y -sha256 -verify -out new.csr
assert_exit_zero "$LAST_EXIT" "-new -verify should work"
assert_eq "$(cat "$LAST_STDOUT")" "Certificate request self-signature verify OK" "a new request should verify"
# openssl fails with -x509 -new -verify, verifying the certificate as a request
run_clu req -x509 -new -key "$key" -subj /CN=y -sha256 -verify -out c.pem
assert_exit_nonzero "$LAST_EXIT" "-x509 -new -verify should fail, as openssl"

# -set_serial: decimal or 0x hex, as openssl's
for s in 10 0x10 0X1f 0xABCDEF 00012 0x00ff 0 0x80 1461501637330902918203684832716283019655932542975; do
    run_clu req -x509 -new -key "$key" -subj /CN=x -sha256 -set_serial "$s" -out c.pem
    assert_exit_zero "$LAST_EXIT" "-set_serial $s should work"
    openssl_out req -x509 -new -key "$key" -subj /CN=x -set_serial "$s" -out want.pem
    assert_eq "$(openssl_out x509 -in c.pem -noout -serial)" "$(openssl_out x509 -in want.pem -noout -serial)" \
        "-set_serial $s should give openssl's serial"
done
for s in abc 0x 0xzz 1e3 "" " 5"; do
    run_clu req -x509 -new -key "$key" -subj /CN=x -sha256 -set_serial "$s" -out c.pem
    assert_exit_nonzero "$LAST_EXIT" "-set_serial '$s' should be refused, as openssl"
    assert_contains "$LAST_STDERR" "Use -help for summary" "as an option error"
done
# What mbedtls can't write: negative serials and over 20 bytes
for s in -5 -0x10 99999999999999999999999999999999999999999999999999; do
    run_clu req -x509 -new -key "$key" -subj /CN=x -sha256 -set_serial "$s" -out c.pem
    assert_exit_nonzero "$LAST_EXIT" "-set_serial $s should be refused"
    assert_contains "$LAST_STDERR" "mbedtls" "and say why"
done

# -newkey and -pkeyopt, as openssl: ec with a curve, any-case names, a bare
# size, options after the spec (the last wins), and openssl's errors
openssl_out ecparam -name secp384r1 -out p384.pem
newkey() {
    run_clu req -new "$@" -subj /CN=x -nodes -keyout nk.pem -sha256 -out nk.csr
}
keydesc() {
    openssl_out pkey -in nk.pem -noout -text | grep 'Private-Key\|ASN1 OID\|publicExponent' | tr '\n' ' '
}
check_key() {
    want="$1"; shift
    newkey "$@"
    assert_exit_zero "$LAST_EXIT" "req -newkey $* should work"
    assert_eq "$(keydesc)" "$want" "req -newkey $* should make that key"
    assert_eq "$(openssl_out pkey -in nk.pem -pubout)" "$(openssl_out req -in nk.csr -noout -pubkey)" \
        "the request should carry the key"
}
check_key "Private-Key: (256 bit) ASN1 OID: prime256v1 " -newkey ec -pkeyopt ec_paramgen_curve:P-256
check_key "Private-Key: (384 bit) ASN1 OID: secp384r1 " -newkey EC -pkeyopt group:secp384r1
check_key "Private-Key: (384 bit) ASN1 OID: secp384r1 " -newkey ec -pkeyopt group:P-256 -pkeyopt group:secp384r1
check_key "Private-Key: (384 bit) ASN1 OID: secp384r1 " -newkey ec:p384.pem -pkeyopt ec_paramgen_curve:P-256
check_key "Private-Key: (256 bit) ASN1 OID: prime256v1 " -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve
check_key "Private-Key: (1536 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey rsa -pkeyopt rsa_keygen_bits:1536
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey rsa:2048 -pkeyopt rsa_keygen_bits:1024
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 3 (0x3) " -newkey rsa:1024 -pkeyopt rsa_keygen_pubexp:3
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey rsa:1024 -pkeyopt rsa_keygen_pubexp:0x10001
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey rsa:1024 -pkeyopt rsa_keygen_primes:2
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey RSA:1024
check_key "Private-Key: (1024 bit, 2 primes) publicExponent: 65537 (0x10001) " -newkey 1024
for args in "-newkey rsa -pkeyopt bogus:1" "-newkey rsa -pkeyopt nocolon" "-newkey rsa -pkeyopt ec_paramgen_curve:P-256" \
            "-newkey rsa -pkeyopt rsa_keygen_bits:abc" "-newkey rsa:1024 -pkeyopt rsa_keygen_pubexp:abc" \
            "-newkey ec" "-newkey ec -pkeyopt ec_paramgen_curve:bogus"; do
    # shellcheck disable=SC2086
    same -new $args -subj /CN=x -nodes -keyout nk.pem -out nk.csr
done
# An even exponent fails at once (mbedtls would search for primes forever)
newkey -newkey rsa:1024 -pkeyopt rsa_keygen_pubexp:4
assert_exit_nonzero "$LAST_EXIT" "an even exponent should fail"
assert_contains "$LAST_STDERR" "^req: Error generating rsa key$" "with openssl's message"
# -pkeyopt without -newkey is ignored, as openssl
run_clu req -new -key "$key" -pkeyopt rsa_keygen_bits:4096 -subj /CN=x -sha256 -out k.csr
assert_exit_zero "$LAST_EXIT" "-pkeyopt without -newkey should be ignored"

# -keyout with -key writes a copy of the key, encrypted unless -nodes, as openssl
run_clu req -new -key "$key" -subj /CN=x -sha256 -nodes -keyout copy.pem -out k.csr
assert_exit_zero "$LAST_EXIT" "-key with -keyout should work"
openssl_out pkey -in "$key" > want.pem
assert_files_equal copy.pem want.pem "-keyout should hold -key's key"
run_clu req -new -key "$key" -subj /CN=x -sha256 -passout pass:secret -keyout enc.pem -out k.csr
assert_eq "$(head -1 enc.pem)" "-----BEGIN ENCRYPTED PRIVATE KEY-----" "the copy should be encrypted without -nodes"
openssl_out pkey -in enc.pem -passin pass:secret > dec.pem
assert_files_equal dec.pem want.pem "the encrypted copy should be the key"
