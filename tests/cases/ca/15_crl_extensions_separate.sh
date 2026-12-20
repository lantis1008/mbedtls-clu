. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# crl_extensions must not leak into the certificate's x509_extensions
printf '%s\n' \
    '[ ca ]' \
    'default_ca = my_ca' \
    '' \
    '[ my_ca ]' \
    'database        = ./index.txt' \
    'new_certs_dir   = ./newcerts' \
    'serial          = ./serial' \
    'certificate     = ./ca.cert.pem' \
    'private_key     = ./ca.key.pem' \
    'default_days    = 30' \
    'default_crl_days = 30' \
    'default_md      = sha256' \
    'policy          = pol' \
    'x509_extensions = cert_ext' \
    'crl_extensions  = crl_ext' \
    '' \
    '[ pol ]' \
    'commonName = supplied' \
    '' \
    '[ cert_ext ]' \
    'basicConstraints = CA:FALSE' \
    'keyUsage = digitalSignature' \
    '' \
    '[ crl_ext ]' \
    'keyUsage = cRLSign' \
    'authorityKeyIdentifier = keyid:always' > crlext.cnf

run_clu ca -config crlext.cnf -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca with crl_extensions set should exit 0"
openssl_out x509 -in signed.pem -noout -text > cert.txt
assert_contains cert.txt "Digital Signature" "keyUsage should come from x509_extensions"
grep -q "CRL Sign" cert.txt && fail "keyUsage from crl_extensions should not reach the certificate"

run_clu ca -config crlext.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "ca -gencrl should exit 0"
run_openssl crl -in crl.pem -noout -CAfile ca.cert.pem -verify
assert_exit_zero "$LAST_EXIT" "the CRL should verify"
