. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# req -text prints as openssl's X509_REQ_print_ex, byte for byte: requests
# with and without extensions or attributes, RSA and EC keys, every -reqopt
# section flag, -nameopt, and the order of -text, -subject and the request
# in the output. EasyRSA reads a request's subjectAltName from this text
key="$FIXTURES/keys/rsa2048.key.pem"
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf
printf '%s\n' '[req]' 'distinguished_name = dn' 'attributes = attr' 'prompt = no' '[dn]' 'CN = attr' \
    '[attr]' 'challengePassword = secret123' 'unstructuredName = Some Name' > attr.cnf
run_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out ec.key
run_openssl req -new -key "$key" -config plain.cnf -subj /CN=plain -out plain.csr
run_openssl req -new -key "$key" -config attr.cnf -addext 'subjectAltName = DNS:a.example.com' -out attr.csr
run_openssl req -new -key ec.key -config plain.cnf -subj '/C=GB/O=Org/CN=ec' -addext 'basicConstraints = critical,CA:TRUE' \
    -addext 'nsComment = hello' -addext 'subjectKeyIdentifier = hash' -addext 'extendedKeyUsage = serverAuth, 1.2.3.4' -out ec.csr
run_openssl req -new -key ec.key -config plain.cnf -subj /CN=empty -addext 'authorityKeyIdentifier = none' \
    -addext 'subjectAltName = IP:192.0.2.1, email:a@example.com, URI:http://example.com/' -out empty.csr
run_openssl req -in plain.csr -outform DER -out plain.der

n=0
# same <req args...>: the same stdout and exit as openssl
same() {
    n=$((n + 1))
    run_openssl req "$@"
    cp "$LAST_STDOUT" "o$n.txt"
    oe=$LAST_EXIT
    run_clu req "$@"
    cp "$LAST_STDOUT" "c$n.txt"
    assert_eq "$LAST_EXIT" "$oe" "[$*]: exit should match openssl's"
    cmp -s "o$n.txt" "c$n.txt" || fail "[$*]: output differs from openssl's: $(diff "o$n.txt" "c$n.txt" | head -10 | tr '\n' ' ')"
}

for csr in plain.csr attr.csr ec.csr empty.csr; do
    same -in "$csr" -noout -text
done
same -in plain.der -inform DER -noout -text
for opt in no_header no_version no_subject no_pubkey no_attributes no_extensions no_sigdump \
    no_attributes,no_extensions ext_default ext_error ext_dump ca_default compatible; do
    same -in attr.csr -noout -text -reqopt "$opt"
    same -in empty.csr -noout -text -reqopt "$opt"
done
for nameopt in multiline oneline RFC2253 compat; do
    same -in ec.csr -noout -text -nameopt "$nameopt"
done
same -in ec.csr -text -subject
same -in attr.csr -text
# A new request's text; its signature differs between any two runs
same -new -key "$key" -config plain.cnf -subj /CN=new -addext 'basicConstraints = critical,CA:TRUE' -text -subject -noout -reqopt no_sigdump
grep -q 'X509v3 Basic Constraints: critical' "c$n.txt" || fail "a new request's text should show its extensions"
