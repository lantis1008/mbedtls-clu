. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# -subj keeps repeated attributes, in order, as openssl does. mbedtls's own
# subject parser keeps only the last of each.
key="$FIXTURES/keys/rsa2048.key.pem"
names() { openssl_out "$1" -in "$2" -noout -subject -nameopt RFC2253,show_type; }

# same_subject <what> <clu -subj> <openssl -subj>
same_subject() {
    run_openssl req -new -key "$key" -sha256 -subj "$3" -out ossl.csr
    assert_exit_zero "$LAST_EXIT" "openssl req should accept $1"
    expected=$(names req ossl.csr)

    run_clu req -new -key "$key" -sha256 -subj "$2" -out clu.csr
    assert_exit_zero "$LAST_EXIT" "req should accept $1"
    assert_eq "$(names req clu.csr)" "$expected" "the CSR subject should match openssl's ($1)"

    run_clu req -x509 -new -key "$key" -sha256 -subj "$2" -out clu.pem
    assert_exit_zero "$LAST_EXIT" "req -x509 should accept $1"
    assert_eq "$(names x509 clu.pem)" "$expected" "the certificate subject should match openssl's ($1)"
}

same_subject "repeated OUs (slash form)" "/C=GB/OU=One/OU=Two/CN=r.example.com" "/C=GB/OU=One/OU=Two/CN=r.example.com"
same_subject "repeated OUs (comma form)" "C=GB, OU=One, OU=Two, CN=r.example.com" "/C=GB/OU=One/OU=Two/CN=r.example.com"
same_subject "an escaped comma" 'C=GB,O=Acme\, Inc.,OU=A,OU=B,CN=c.example.com' "/C=GB/O=Acme, Inc./OU=A/OU=B/CN=c.example.com"

# A trailing fragment with no "=" is an error, not silently dropped
run_clu req -new -key "$key" -sha256 -subj "C=GB,CN=a,junk" -out junk.csr
assert_exit_nonzero "$LAST_EXIT" "a subject fragment with no = should be rejected"
