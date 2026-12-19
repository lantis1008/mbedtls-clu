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
    ext_summary "$name.ossl.pem" > "$name.ossl.txt"
    ext_summary "$name.clu.pem" > "$name.clu.txt"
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

# Criticality follows the config, and EKU takes dotted OIDs. SKI/AKI are
# listed because openssl adds them by default (KNOWN_DIFFERENCES.md)
same_exts critical \
    'basicConstraints = critical,CA:FALSE' \
    'keyUsage = critical,digitalSignature' \
    'extendedKeyUsage = critical,serverAuth' \
    'nsCertType = critical,client' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid'

same_exts eku_oids \
    'extendedKeyUsage = clientAuth, emailProtection, codeSigning, timeStamping, OCSPSigning, 1.3.6.1.4.1.311.20.2.2' \
    'keyUsage = encipherOnly, decipherOnly, keyAgreement' \
    'subjectKeyIdentifier = hash' \
    'authorityKeyIdentifier = keyid'

# Unknown values are rejected, as openssl does
# bad_ext <name> <ext line>
bad_ext() {
    { cat ca.cnf; printf '%s\n' '[CA_default]' "x509_extensions = $1" "[$1]" "$2"; } > "$1.cnf"
    run_openssl ca -batch -notext -config "$1.cnf" -in "$csr" -out "$1.ossl.pem"
    assert_exit_nonzero "$LAST_EXIT" "openssl ca should reject: $2"
    run_clu ca -config "$1.cnf" -in "$csr" -out "$1.clu.pem"
    assert_exit_nonzero "$LAST_EXIT" "ca should reject: $2"
    assert_contains "$LAST_STDERR" "Error in extension" "the bad extension should be reported: $2"
}
bad_ext bad_ku 'keyUsage = digitalSignature, bogus'
bad_ext bad_eku 'extendedKeyUsage = serverAuth, notAPurpose'
bad_ext bad_bc 'basicConstraints = CA:maybe'
bad_ext bad_ns 'nsCertType = server, nobody'
