. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# -crl_reason is stored after the revocation date ("date,reason", in
# openssl's spelling whatever the case given) and written to the CRL as a
# reasonCode entry extension; with no reason, no extension
csr="$FIXTURES/csr/rsa2048.csr.pem"
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init)
done

reasons="unspecified KEYCOMPROMISE CACompromise affiliationChanged superseded cessationOfOperation certificateHold removeFromCRL -"
for r in $reasons; do
    [ "$r" = - ] && set -- || set -- -crl_reason "$r"
    cd ossl
    run_openssl ca -batch -config ca.cnf -in "$csr" -out cert.pem
    run_openssl ca -config ca.cnf -revoke cert.pem "$@"
    assert_exit_zero "$LAST_EXIT" "openssl ca should revoke with $r"
    cd ../clu
    run_clu ca -config ca.cnf -in "$csr" -out cert.pem
    run_clu ca -config ca.cnf -revoke cert.pem "$@"
    assert_exit_zero "$LAST_EXIT" "ca should revoke with $r"
    cd ..
done
assert_eq "$(cut -f3 clu/index.txt | cut -c14-)" "$(cut -f3 ossl/index.txt | cut -c14-)" "the stored reasons should match openssl's"

# Each tool writes a CRL from its own database and from the other's
entries() { openssl_out crl -in "$1" -noout -text | grep -E "Serial Number|Reason Code|^ {16}[A-Z]"; }
for db in ossl clu; do
    cp "$db/index.txt" shared.txt
    cp shared.txt ossl/index.txt
    cp shared.txt clu/index.txt
    (cd ossl && run_openssl ca -config ca.cnf -gencrl -crldays 30 -out crl.pem)
    assert_exit_zero "$LAST_EXIT" "openssl ca should write a CRL from the $db database"
    (cd clu && run_clu ca -config ca.cnf -gencrl -crldays 30 -out crl.pem)
    assert_exit_zero "$LAST_EXIT" "ca should write a CRL from the $db database"
    assert_eq "$(entries clu/crl.pem)" "$(entries ossl/crl.pem)" "the CRL entries should match openssl's ($db database)"
done

# A certificate can only be revoked once, as in openssl
cd clu
cp index.txt before.txt
run_clu ca -config ca.cnf -revoke cert.pem -crl_reason superseded
assert_exit_nonzero "$LAST_EXIT" "revoking twice should fail"
assert_contains "$LAST_STDERR" "Already revoked" "the error should say why"
assert_files_equal index.txt before.txt "the database should be unchanged"

# -crl_days still works, and -notext is accepted
run_clu ca -config ca.cnf -gencrl -crl_days 30 -out old-spelling.pem
assert_exit_zero "$LAST_EXIT" "-crl_days should still be accepted"
run_clu ca -config ca.cnf -notext -in "$csr" -out notext.pem
assert_exit_zero "$LAST_EXIT" "-notext should be accepted"
