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

run_clu req -new -newkey rsa -keyout rsa.key -subj /CN=rsa -sha256 -out rsa.csr
assert_exit_zero "$LAST_EXIT" "-newkey rsa should exit 0"
assert_contains rsa.key "BEGIN PRIVATE KEY" "the key should be written, as PKCS#8 like openssl 3"
case "$(bits rsa.key)" in *"(2048 bit"*) ;; *) fail "-newkey rsa should make a 2048 bit key, got: $(bits rsa.key)" ;; esac
same_key rsa.key rsa.csr

printf '%s\n' '[req]' 'default_bits = 3072' > bits.cnf
run_clu req -config bits.cnf -new -newkey rsa -keyout bits.key -subj /CN=bits -sha256 -out bits.csr
assert_exit_zero "$LAST_EXIT" "-newkey rsa with default_bits should exit 0"
case "$(bits bits.key)" in *"(3072 bit"*) ;; *) fail "default_bits should set the size, got: $(bits bits.key)" ;; esac

for curve in prime256v1 secp384r1; do
    for form in PEM DER; do
        openssl ecparam -name "$curve" -outform "$form" -out "$curve.$form"
        run_clu req -new -newkey "ec:$curve.$form" -keyout "$curve.$form.key" -subj /CN=ec -sha256 -out "$curve.$form.csr"
        assert_exit_zero "$LAST_EXIT" "-newkey ec:$curve ($form) should exit 0"
        assert_eq "$(openssl_out pkey -in "$curve.$form.key" -noout -text | grep 'ASN1 OID')" "ASN1 OID: $curve" \
            "the key should be on $curve"
        same_key "$curve.$form.key" "$curve.$form.csr"
    done
done

openssl ecparam -name prime256v1 -param_enc explicit -out explicit.pem
run_clu req -new -newkey ec:explicit.pem -keyout explicit.key -subj /CN=ec -sha256 -out explicit.csr
assert_exit_nonzero "$LAST_EXIT" "explicit EC parameters should be refused"
assert_contains "$LAST_STDERR" "explicit parameters aren't supported" "the error should say why"

# An empty MBEDTLS_CONF counts as unset, as with OPENSSL_CONF in openssl
MBEDTLS_CONF= run_clu req -new -key rsa.key -subj /CN=empty -sha256 -out empty.csr
assert_exit_zero "$LAST_EXIT" "an empty MBEDTLS_CONF should be ignored"
