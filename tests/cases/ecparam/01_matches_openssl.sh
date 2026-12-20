. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# ecparam writes and prints named-curve parameters as openssl's does, with
# its errors: stdout, stderr (less openssl's error stack) and the exit code
openssl_out ecparam -name prime256v1 -out p256.pem
openssl_out ecparam -name secp521r1 -outform DER -out p521.der
printf 'junk\n' > lead.pem
cat p256.pem >> lead.pem
printf 'garbage' > garbage.pem
openssl_out genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
openssl_out ecparam -name prime256v1 -param_enc explicit -out explicit.pem

same() {
    run_openssl ecparam "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu ecparam "$@"
    grep -v '^Calling ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "ecparam $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "ecparam $* stdout differs from openssl: $(diff want.out "$LAST_STDOUT" | head -10 | tr '\n' ' ')"
    cmp -s got.err want.err || fail "ecparam $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}

# Every curve mbedtls has, by openssl's names (secp224k1's order is 225 bits)
for n in secp192k1 secp224k1 secp224r1 secp256k1 secp384r1 secp521r1 prime192v1 prime256v1 \
         brainpoolP256r1 brainpoolP384r1 brainpoolP512r1; do
    same -name "$n"
    same -name "$n" -text -noout
done
# NIST names, any case, and the two names openssl renames with a message
for n in P-256 P-384 P-521 P-224 P-192 PRIME256V1 secp256r1 secp192r1; do
    same -name "$n" -text
done
same -name bogus
same -name x25519
same -name prime256v1 -outform DER
same -name secp384r1 -text -outform DER

# Reading
same -in p256.pem
same -in p256.pem -text
same -in p256.pem -outform DER -noout -text
same -in p521.der -inform DER -text
same -in p521.der
same -in lead.pem -noout -text
same -in nosuch.pem
same -in garbage.pem
same -in key.pem

# -check, -check_named, choices and accepted no-ops
same -name prime256v1 -check
same -name prime256v1 -check -check_named -text -noout
same -in p256.pem -check_named -noout
same -name prime256v1 -param_enc bogus
same -name prime256v1 -param_enc named_curve
same -name prime256v1 -conv_form bogus
same -name prime256v1 -conv_form compressed -noout -text
same -name prime256v1 -no_seed
same -name prime256v1 -out nodir/p.pem
same -name prime256v1 -genkey -noout -out nodir/p.pem
same -name prime256v1 -bogus

# -list_curves: openssl's lines for the curves mbedtls has
openssl_out ecparam -list_curves | grep -E '^  (secp192k1|secp224k1|secp224r1|secp256k1|secp384r1|secp521r1|prime192v1|prime256v1|brainpoolP(256|384|512)r1) *:' > want.list
run_clu ecparam -list_curves -name prime256v1 -out list.txt
assert_exit_zero "$LAST_EXIT" "-list_curves should work"
assert_files_equal list.txt want.list "-list_curves should print openssl's lines, into -out"

# -genkey: the text and parameters, then a traditional EC key that openssl
# re-encodes byte for byte, all into -out
for n in prime256v1 secp384r1 secp521r1 secp256k1; do
    run_clu ecparam -name "$n" -genkey -text -out gk.pem
    assert_exit_zero "$LAST_EXIT" "ecparam -name $n -genkey should work"
    openssl_out ecparam -name "$n" -text > want.params
    head -n "$(wc -l < want.params)" gk.pem > got.params
    assert_files_equal got.params want.params "$n: the text and parameters should come first"
    sed -n '/BEGIN EC PRIVATE KEY/,$p' gk.pem > gk.key
    assert_eq "$(head -1 gk.key)" "-----BEGIN EC PRIVATE KEY-----" "$n: the key should be traditional, as openssl"
    openssl_out ec -in gk.key > want.key
    assert_files_equal gk.key want.key "$n: the key should be what openssl writes"
done
run_clu ecparam -name P-256 -genkey -noout -outform DER -out gk.der
assert_exit_zero "$LAST_EXIT" "-genkey -outform DER should work"
openssl_out ec -in gk.der -inform DER -outform DER > want.der
assert_files_equal gk.der want.der "a DER key should be what openssl writes"
openssl_out ecparam -in p256.pem -genkey -noout > /dev/null
run_clu ecparam -in p256.pem -genkey -noout
assert_contains "$LAST_STDOUT" "BEGIN EC PRIVATE KEY" "-genkey should take the curve from -in"

# What mbedtls can't write is refused, where openssl writes it
run_clu ecparam -name prime256v1 -param_enc explicit
assert_exit_nonzero "$LAST_EXIT" "-param_enc explicit should be refused"
assert_contains "$LAST_STDERR" "explicit is not supported" "with the reason"
run_clu ecparam -name prime256v1 -genkey -conv_form compressed
assert_exit_nonzero "$LAST_EXIT" "-genkey -conv_form compressed should be refused"
assert_contains "$LAST_STDERR" "compressed is not supported" "with the reason"
run_clu ecparam -in explicit.pem
assert_exit_nonzero "$LAST_EXIT" "explicit parameters can't be read"
assert_contains "$LAST_STDERR" "^Unable to load parameters from explicit.pem$" "openssl's message"
assert_contains "$LAST_STDERR" "Explicit EC parameters are not supported" "and why"
