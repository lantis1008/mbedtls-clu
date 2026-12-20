. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# openssl's spellings work: curve aliases, group:, and any-case algorithms
for spec in "EC ec_paramgen_curve:prime256v1 prime256v1" "ec ec_paramgen_curve:P-256 prime256v1" \
            "Ec group:secp384r1 secp384r1" "ec ec_paramgen_curve:P-521 secp521r1"; do
    set -- $spec
    run_clu genpkey -algorithm "$1" -pkeyopt "$2" -out key.pem
    assert_exit_zero "$LAST_EXIT" "genpkey -algorithm $1 -pkeyopt $2 should exit 0"
    assert_eq "$(openssl_out pkey -in key.pem -noout -text | grep 'ASN1 OID')" "ASN1 OID: $3" "$2 should give $3"
done
run_clu genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out rsa.pem
assert_exit_zero "$LAST_EXIT" "-algorithm RSA should exit 0"

# EC needs a curve, as in openssl, with a clear error
run_clu genpkey -algorithm ec -out nocurve.pem
assert_exit_nonzero "$LAST_EXIT" "-algorithm ec without a curve should fail"
assert_contains "$LAST_STDERR" "needs a curve" "the error should say what's missing"
[ -f nocurve.pem ] && fail "no key should be written"

# Explicit parameters can't be written, so they're refused rather than ignored
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:explicit -out ex.pem
assert_exit_nonzero "$LAST_EXIT" "ec_param_enc:explicit should be refused"
assert_contains "$LAST_STDERR" "explicit is not supported" "the error should say why"
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out named.pem
assert_exit_zero "$LAST_EXIT" "ec_param_enc:named_curve should be accepted"

# The -text values are fixed width, so they match openssl's even when one
# has leading zero bytes (about 1 key in 128 on P-256)
i=0
while [ $i -lt 200 ]; do
    run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out ec$i.pem -text
    openssl_out pkey -in ec$i.pem -text > want.txt
    cmp -s ec$i.pem want.txt || fail "the key and text should be what openssl prints (key $i): $(diff want.txt ec$i.pem | tr '\n' ' ')"
    i=$((i + 1))
done
