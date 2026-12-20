. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# The [ca] -> default_ca indirection and the values ca reads from it
csr="$FIXTURES/csr/rsa2048.csr.pem"
printf '%s\n' \
    '[ ca ]' \
    'default_ca = my_ca   # indirection' \
    '' \
    '[ my_ca ]' \
    'database      = ./index.txt' \
    'new_certs_dir = ./newcerts' \
    'serial        = ./serial' \
    'certificate   = ./ca.cert.pem' \
    'private_key   = ./ca.key.pem' \
    'default_days  = 10' \
    'default_md    = sha384' \
    'policy        = my_policy' \
    'x509_extensions = my_ext' \
    '' \
    '[ my_policy ]' \
    'commonName    = supplied' \
    'countryName   = optional' \
    'organizationName = optional' \
    '' \
    '[ my_ext ]' \
    'basicConstraints = CA:FALSE' \
    'keyUsage = critical,digitalSignature' \
    'extendedKeyUsage = serverAuth' > syntax.cnf

run_clu ca -config syntax.cnf -in "$csr" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca using only config defaults should exit 0"
assert_verify_ok signed.pem ca.cert.pem "the certificate should verify"

openssl_out x509 -in signed.pem -noout -text > cert.txt
assert_contains cert.txt "Signature Algorithm: sha384WithRSAEncryption" "default_md should be used"
assert_contains cert.txt "TLS Web Server Authentication" "x509_extensions should be applied"
assert_contains cert.txt "Digital Signature" "keyUsage should come from the extension section"

# default_days = 10: valid for 9 more days, expired within 11
run_openssl x509 -in signed.pem -noout -checkend $((9 * 86400))
assert_exit_zero "$LAST_EXIT" "default_days should keep the cert valid for 9 days"
run_openssl x509 -in signed.pem -noout -checkend $((11 * 86400))
assert_exit_nonzero "$LAST_EXIT" "default_days should expire the cert within 11 days"

# -extfile replaces the config's extension section, as in openssl
printf '%s\n' 'keyUsage = critical,keyEncipherment' > ext.cnf
run_clu ca -config syntax.cnf -extfile ext.cnf -in "$csr" -out ext.pem
assert_exit_zero "$LAST_EXIT" "ca -extfile should exit 0"
openssl_out x509 -in ext.pem -noout -text > ext.txt
assert_contains ext.txt "Key Encipherment" "-extfile keyUsage should apply"
grep -q "Digital Signature" ext.txt && fail "-extfile keyUsage should replace the config's"
# (ca/25 compares -extfile output with openssl's)
if grep -q "TLS Web Server Authentication" ext.txt; then
    fail "config extensions not in -extfile should not be written"
fi
