. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -newkey rsa takes default_bits (else 2048) when no size is given, and
# ec:<file> takes the curve from an openssl ecparam file, as openssl does
unset MBEDTLS_CONF
export OPENSSL_CONF=/dev/null
bits() { openssl_out pkey -in "$1" -noout -text | head -1; }
same_key() {
    assert_eq "$(openssl_out req -in "$2" -noout -pubkey)" "$(openssl_out pkey -in "$1" -pubout)" \
        "the request should carry the new key ($1)"
}

run_clu req -new -newkey rsa -nodes -keyout rsa.key -subj /CN=rsa -sha256 -out rsa.csr
assert_exit_zero "$LAST_EXIT" "-newkey rsa should exit 0"
assert_contains rsa.key "BEGIN PRIVATE KEY" "the key should be written, as PKCS#8 like openssl 3"
case "$(bits rsa.key)" in *"(2048 bit"*) ;; *) fail "-newkey rsa should make a 2048 bit key, got: $(bits rsa.key)" ;; esac
same_key rsa.key rsa.csr

printf '%s\n' '[req]' 'default_bits = 3072' > bits.cnf
run_clu req -config bits.cnf -new -newkey rsa -nodes -keyout bits.key -subj /CN=bits -sha256 -out bits.csr
assert_exit_zero "$LAST_EXIT" "-newkey rsa with default_bits should exit 0"
case "$(bits bits.key)" in *"(3072 bit"*) ;; *) fail "default_bits should set the size, got: $(bits bits.key)" ;; esac

for curve in prime256v1 secp384r1; do
    openssl ecparam -name "$curve" -out "$curve.pem"
    run_clu req -new -newkey "ec:$curve.pem" -nodes -keyout "$curve.key" -subj /CN=ec -sha256 -out "$curve.csr"
    assert_exit_zero "$LAST_EXIT" "-newkey ec:$curve should exit 0"
    assert_eq "$(openssl_out pkey -in "$curve.key" -noout -text | grep 'ASN1 OID')" "ASN1 OID: $curve" \
        "the key should be on $curve"
    same_key "$curve.key" "$curve.csr"
done

# The parameter file is PEM only, with openssl's errors
openssl ecparam -name prime256v1 -outform DER -out p256.der
run_clu req -new -newkey ec:p256.der -nodes -keyout der.key -subj /CN=ec -sha256 -out der.csr
assert_exit_nonzero "$LAST_EXIT" "DER EC parameters should be refused, as openssl"
assert_contains "$LAST_STDERR" "^Error reading parameter file p256.der$" "openssl's message"
run_clu req -new -newkey ec:nosuch.pem -nodes -keyout none.key -subj /CN=ec -sha256 -out none.csr
assert_exit_nonzero "$LAST_EXIT" "a missing parameter file should fail"
assert_contains "$LAST_STDERR" "^Cannot open parameter file nosuch.pem$" "openssl's message"

openssl ecparam -name prime256v1 -param_enc explicit -out explicit.pem
run_clu req -new -newkey ec:explicit.pem -nodes -keyout explicit.key -subj /CN=ec -sha256 -out explicit.csr
assert_exit_nonzero "$LAST_EXIT" "explicit EC parameters should be refused"
assert_contains "$LAST_STDERR" "^Error reading parameter file explicit.pem$" "openssl's message"
assert_contains "$LAST_STDERR" "Explicit EC parameters are not supported" "and why"

# An empty MBEDTLS_CONF counts as unset, as with OPENSSL_CONF in openssl
MBEDTLS_CONF= run_clu req -new -key rsa.key -subj /CN=empty -sha256 -out empty.csr
assert_exit_zero "$LAST_EXIT" "an empty MBEDTLS_CONF should be ignored"
