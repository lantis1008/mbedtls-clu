. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# Both tools sign the same CSR with the same extension section (EasyRSA's
# x509-types) and must write the same extensions
csr="$FIXTURES/csr/rsa2048.csr.pem"

# same_exts <name> <ext lines...>
same_exts() {
    name="$1"; shift
    { cat ca.cnf; printf '%s\n' '[CA_default]' "x509_extensions = $name" "[$name]" "$@"; } > "$name.cnf"
    run_openssl ca -batch -notext -config "$name.cnf" -in "$csr" -out "$name.ossl.pem"
    assert_exit_zero "$LAST_EXIT" "openssl ca should sign with [$name]"
    run_clu ca -config "$name.cnf" -in "$csr" -out "$name.clu.pem"
    assert_exit_zero "$LAST_EXIT" "ca should sign with [$name]"
    ext_summary "$name.ossl.pem" nocrit > "$name.ossl.txt"
    ext_summary "$name.clu.pem" nocrit > "$name.clu.txt"
    cmp -s "$name.ossl.txt" "$name.clu.txt" ||
        fail "[$name] extensions differ from openssl's: $(diff "$name.ossl.txt" "$name.clu.txt" | tr '\n' ' ')"
}

same_exts server \
    'basicConstraints = CA:FALSE' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid,issuer:always' \
    'extendedKeyUsage = serverAuth' \
    'keyUsage = digitalSignature,keyEncipherment'

same_exts client \
    'basicConstraints = CA:FALSE' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid,issuer:always' \
    'extendedKeyUsage = clientAuth' \
    'keyUsage = digitalSignature'

same_exts serverClient \
    'basicConstraints = CA:FALSE' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid,issuer:always' \
    'extendedKeyUsage = serverAuth,clientAuth' \
    'keyUsage = digitalSignature,keyEncipherment'

same_exts subca \
    'basicConstraints = critical,CA:true,pathlen:0' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid:always,issuer:always' \
    'keyUsage = cRLSign, keyCertSign'

same_exts legacy \
    'basicConstraints = CA:FALSE' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid' \
    'nsCertType = server, client' \
    'keyUsage = nonRepudiation, dataEncipherment, keyAgreement'
