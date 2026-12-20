. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# The database's DN column is written as openssl writes it: values as-is,
# with / and + escaped and non-ASCII bytes as \xHH
key="$FIXTURES/keys/rsa2048.key.pem"
for t in ossl clu; do
    mkdir "$t"
    cd "$t"
    ca_db_init
    printf '%s\n' '[policy_any]' 'serialNumber = optional' >> ca.cnf
    cd ..
done

# dn_of <subj> [req args...] - the DN each tool records for this subject
dn_of() {
    subj="$1"; shift
    OPENSSL_CONF=/dev/null run_openssl req -new -key "$key" -subj "$subj" "$@" -out req.csr
    assert_exit_zero "$LAST_EXIT" "openssl req should accept $subj"
    cd ossl
    run_openssl ca -batch -preserveDN -config ca.cnf -in ../req.csr -out cert.pem
    assert_exit_zero "$LAST_EXIT" "openssl ca should sign $subj"
    cd ../clu
    run_clu ca -config ca.cnf -preserveDN -in ../req.csr -out cert.pem
    assert_exit_zero "$LAST_EXIT" "ca should sign $subj"
    cd ..
    assert_eq "$(tail -1 clu/index.txt | cut -f6)" "$(tail -1 ossl/index.txt | cut -f6)" "the database DN should match openssl's for $subj"
}

dn_of "/C=GB/O=Acme, Inc./CN=comma.example.com"
dn_of "/C=GB/OU=a\/b/CN=slash.example.com"
dn_of "/C=GB/O=Caf$(printf '\303\251') Ltd/CN=utf8.example.com" -utf8
dn_of "/C=GB/OU=One/OU=Two/CN=repeat.example.com/emailAddress=qa@example.com"
dn_of "/C=GB/CN=multi+serialNumber=42" -multivalue-rdn
