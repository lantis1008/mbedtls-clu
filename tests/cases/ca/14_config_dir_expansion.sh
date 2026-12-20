. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# $dir in the CA section, as in openssl.cnf and EasyRSA's config
mkdir pki
(cd pki && ca_db_init)
printf '%s\n' \
    '[ ca ]' \
    'default_ca = CA_default' \
    '' \
    '[ CA_default ]' \
    'dir           = ./pki' \
    'database      = $dir/index.txt' \
    'new_certs_dir = $dir/newcerts' \
    'serial        = ${dir}/serial' \
    'certificate   = $dir/ca.cert.pem' \
    'private_key   = $dir/ca.key.pem' \
    'default_days  = 30' \
    'default_md    = sha256' \
    'policy        = pol' \
    '[ pol ]' \
    'commonName    = supplied' > dir.cnf

run_clu ca -config dir.cnf -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca with \$dir paths should exit 0"
assert_verify_ok signed.pem pki/ca.cert.pem "the certificate should verify"
assert_eq "$(wc -l < pki/index.txt | tr -d ' ')" "1" "the database under \$dir should record the certificate"
assert_eq "$(cat pki/serial)" "1001" "the serial under \$dir should advance"
[ -f pki/newcerts/1000.pem ] || fail "the copy should be in new_certs_dir under \$dir"
