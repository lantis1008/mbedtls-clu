. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# With -preserveDN the certificate's subject is the CSR's, and its issuer is
# the CA's, exactly: order, repeated attributes, string types and long names
key="$FIXTURES/keys/rsa2048.key.pem"
names() { openssl_out "$1" -in "$2" -noout "$3" -nameopt RFC2253,show_type; }

# sign_as <name> <subj> [req args...] - CSR via openssl, signed by mbedtls-clu
sign_as() {
    name="$1"; subj="$2"; shift 2
    OPENSSL_CONF=/dev/null run_openssl req -new -key "$key" -subj "$subj" "$@" -out "$name.csr"
    assert_exit_zero "$LAST_EXIT" "openssl req should make the $name CSR"
    run_clu ca -config ca.cnf -preserveDN -in "$name.csr" -out "$name.pem"
    assert_exit_zero "$LAST_EXIT" "ca should sign the $name CSR"
    assert_eq "$(names x509 "$name.pem" -subject)" "$(names req "$name.csr" -subject)" "[$name] the subject should match the CSR's"
    assert_eq "$(names x509 "$name.pem" -issuer | sed 's/^issuer=//')" \
        "$(names x509 ca.cert.pem -subject | sed 's/^subject=//')" "[$name] the issuer should be the CA's subject"
}

sign_as repeated "/C=GB/OU=One/OU=Two/CN=repeated.example.com"
sign_as comma "/C=GB/O=Acme, Inc./CN=comma.example.com"
sign_as utf8 "/C=GB/O=Café Ltd/CN=utf8.example.com" -utf8
long=$(printf 'x%.0s' $(seq 1 60))
sign_as long "/C=GB/ST=S$long/L=L$long/O=O$long/OU=U$long/CN=c$long"

# The CRL's issuer is the CA's subject too
run_clu ca -config ca.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "ca -gencrl should exit 0"
assert_eq "$(names crl crl.pem -issuer | sed 's/^issuer=//')" \
    "$(names x509 ca.cert.pem -subject | sed 's/^subject=//')" "the CRL issuer should be the CA's subject"

# mbedtls can't write a multi-valued RDN: its values become separate RDNs
OPENSSL_CONF=/dev/null run_openssl req -new -key "$key" -subj "/C=GB/CN=multi+serialNumber=42" -out multi.csr
run_clu ca -config ca.cnf -preserveDN -in multi.csr -out multi.pem
assert_exit_zero "$LAST_EXIT" "ca should sign a multi-valued RDN CSR"
assert_contains "$LAST_STDERR" "Multi-valued RDN" "splitting the RDN should be warned about"
names x509 multi.pem -subject > multi.txt
assert_contains multi.txt "CN=UTF8STRING:multi" "the CN value should be kept intact"
assert_contains multi.txt "serialNumber=PRINTABLESTRING:42" "the serialNumber value should be kept intact"
