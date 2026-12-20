. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# EasyRSA's sign-req: the server x509-type plus a subjectAltName, given with
# -extfile. Both tools must write the same extensions
csr="$FIXTURES/csr/rsa2048.csr.pem"

# same_extfile <name> <extfile lines...>
same_extfile() {
    name="$1"; shift
    printf '%s\n' \
        'basicConstraints = CA:FALSE' \
        'subjectKeyIdentifier = hash' \
        'authorityKeyIdentifier = keyid,issuer:always' \
        'extendedKeyUsage = serverAuth' \
        'keyUsage = digitalSignature,keyEncipherment' "$@" > "$name.ext"
    run_openssl ca -batch -notext -config ca.cnf -extfile "$name.ext" -in "$csr" -out "$name.ossl.pem"
    assert_exit_zero "$LAST_EXIT" "openssl ca should sign with $name.ext"
    run_clu ca -config ca.cnf -extfile "$name.ext" -in "$csr" -out "$name.clu.pem"
    assert_exit_zero "$LAST_EXIT" "ca should sign with $name.ext"
    ext_summary "$name.ossl.pem" > "$name.ossl.txt"
    ext_summary "$name.clu.pem" > "$name.clu.txt"
    grep -q 'Subject Alternative Name' "$name.clu.txt" || fail "$name: no subjectAltName written"
    cmp -s "$name.ossl.txt" "$name.clu.txt" ||
        fail "$name extensions differ from openssl's: $(diff "$name.ossl.txt" "$name.clu.txt" | tr '\n' ' ')"
}

same_extfile dns 'subjectAltName = DNS:server.example.com'
same_extfile ip 'subjectAltName = IP:192.0.2.10'
same_extfile many 'subjectAltName = DNS:a.example.com,DNS:b.example.com,IP:10.1.2.3,IP:fe80::1'
# The @section is looked up in the extfile, not ca.cnf
same_extfile section 'subjectAltName = @alt' '[alt]' 'DNS.1 = a.example.com' 'IP.1 = 10.9.8.7'
