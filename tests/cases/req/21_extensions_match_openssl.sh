. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# req -x509 with the same extension section must write the same extensions
# as openssl
key="$FIXTURES/keys/rsa2048.key.pem"

# same_exts <name> <ext lines...>
same_exts() {
    name="$1"; shift
    printf '%s\n' '[req]' 'distinguished_name = dn' 'default_md = sha256' \
        "x509_extensions = $name" '[dn]' "[$name]" "$@" > "$name.cnf"
    run_openssl req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -set_serial 4660 -out "$name.ossl.pem"
    assert_exit_zero "$LAST_EXIT" "openssl req -x509 should work with [$name]"
    run_clu req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -set_serial 4660 -out "$name.clu.pem"
    assert_exit_zero "$LAST_EXIT" "req -x509 should work with [$name]"
    ext_summary "$name.ossl.pem" > "$name.ossl.txt"
    ext_summary "$name.clu.pem" > "$name.clu.txt"
    cmp -s "$name.ossl.txt" "$name.clu.txt" ||
        fail "[$name] extensions differ from openssl's: $(diff "$name.ossl.txt" "$name.clu.txt" | tr '\n' ' ')"
}

# EasyRSA's CA certificate extensions
same_exts easyrsa_ca \
    'basicConstraints = critical,CA:true' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid:always,issuer:always' \
    'keyUsage = cRLSign, keyCertSign'

same_exts leaf \
    'basicConstraints = CA:FALSE' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid:always' \
    'keyUsage = digitalSignature, keyEncipherment' \
    'nsCertType = server'

# extendedKeyUsage used to be ignored by req -x509
same_exts eku \
    'basicConstraints = CA:FALSE' \
    'keyUsage = critical, digitalSignature' \
    'extendedKeyUsage = serverAuth, clientAuth, 1.3.6.1.5.5.7.3.17' \
    'subjectKeyIdentifier = hash'
