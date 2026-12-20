. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -paramfile takes the curve from an ecparam file (PEM only), as openssl:
# EasyRSA's EC keys are made this way
for n in prime256v1 secp384r1 secp521r1; do
    openssl_out ecparam -name "$n" -out "$n.pem"
    run_clu genpkey -paramfile "$n.pem" -out "$n.key"
    assert_exit_zero "$LAST_EXIT" "genpkey -paramfile ($n) should work"
    assert_eq "$(openssl_out pkey -in "$n.key" -noout -text | grep 'ASN1 OID')" "ASN1 OID: $n" "the key should be on $n"
done

# Our own ecparam's file works too, and the file's curve wins over
# ec_paramgen_curve, as openssl
run_clu ecparam -name secp384r1 -out own.pem
run_clu genpkey -paramfile own.pem -pkeyopt ec_paramgen_curve:P-256 -text -out own.key
assert_exit_zero "$LAST_EXIT" "genpkey -paramfile with our ecparam file should work"
assert_contains own.key "^ASN1 OID: secp384r1$" "the file's curve should be used"

# Errors, as openssl's
openssl_out ecparam -name prime256v1 -outform DER -out p256.der
printf 'garbage' > garbage.pem
openssl_out genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
same() {
    run_openssl genpkey "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    want_exit=$LAST_EXIT
    run_clu genpkey "$@"
    # less the debug build's lines
    grep -v '^Calling \|^\(out\|outform\|text\|algo\|rsa_bits\|ec_curve\|ec_param_enc\|usedevrandom\): \|^$\|^  \. ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "genpkey $* should exit as openssl"
    cmp -s got.err want.err || fail "genpkey $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}
same -paramfile p256.der -out x.pem
same -paramfile nosuch.pem -out x.pem
same -paramfile garbage.pem -out x.pem
same -paramfile key.pem -out x.pem
same -paramfile prime256v1.pem -algorithm EC -out x.pem
same -algorithm EC -paramfile prime256v1.pem -out x.pem
same -paramfile prime256v1.pem -pkeyopt rsa_keygen_bits:2048 -out x.pem

# Explicit parameters, which mbedtls can't use, say why
openssl_out ecparam -name prime256v1 -param_enc explicit -out explicit.pem
run_clu genpkey -paramfile explicit.pem -out x.pem
assert_exit_nonzero "$LAST_EXIT" "explicit parameters should be refused"
assert_contains "$LAST_STDERR" "^Error reading parameter file explicit.pem$" "openssl's message"
assert_contains "$LAST_STDERR" "Explicit EC parameters are not supported" "and why"
