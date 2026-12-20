. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# As openssl: each certificate is also written to new_certs_dir as
# <serial>.pem, both with X509_print's text ahead of the PEM unless -notext
csr="$FIXTURES/csr/rsa2048.csr.pem"
openssl_out req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout odd.key \
    -subj '/C=GB/O=Comma, Inc./OU=caf\xc3\xa9/CN=odd' -utf8 -out odd.csr ||
    fail "openssl should make the request"
for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init)
done

# The text, with the dates and signature masked
text() { sed -n '/BEGIN CERTIFICATE/q;p' "$1" | sed -E 's/(Not Before|Not After) *:.*/\1/; /Signature Value/,$d'; }

cd ossl
run_openssl ca -batch -config ca.cnf -in "$csr" -out signed.pem
assert_exit_zero "$LAST_EXIT" "openssl should sign"
run_openssl ca -batch -config ca.cnf -in ../odd.csr -out odd.pem
assert_exit_zero "$LAST_EXIT" "openssl should sign the odd request"
cd ../clu
run_clu ca -config ca.cnf -in "$csr" -out signed.pem
assert_exit_zero "$LAST_EXIT" "ca should sign"
run_clu ca -config ca.cnf -in ../odd.csr -out odd.pem
assert_exit_zero "$LAST_EXIT" "ca should sign the odd request"
cd ..

head -1 clu/signed.pem | grep -q '^Certificate:$' || fail "the certificate should start with its text, as openssl's"
for f in signed.pem odd.pem; do
    assert_eq "$(text "clu/$f")" "$(text "ossl/$f")" "the text ahead of $f should match openssl's"
done
assert_verify_ok clu/signed.pem clu/ca.cert.pem "the certificate with text should still verify"
for t in ossl clu; do
    [ -f "$t/newcerts/1000.pem" ] && [ -f "$t/newcerts/1001.pem" ] || fail "$t should keep copies in new_certs_dir"
done
assert_files_equal clu/newcerts/1000.pem clu/signed.pem "the copy should be the certificate as written"
assert_files_equal clu/newcerts/1001.pem clu/odd.pem "the second copy should be named by its serial"

# -notext writes only the PEM, to both
cd clu
run_clu ca -config ca.cnf -notext -in "$csr" -out plain.pem
assert_exit_zero "$LAST_EXIT" "ca -notext should sign"
assert_eq "$(head -1 plain.pem)" "-----BEGIN CERTIFICATE-----" "-notext should leave out the text"
assert_files_equal newcerts/1002.pem plain.pem "the -notext copy should match too"

# -outdir replaces new_certs_dir
mkdir other
run_clu ca -config ca.cnf -outdir other -notext -in "$csr" -out o.pem
assert_exit_zero "$LAST_EXIT" "ca -outdir should sign"
[ -f other/1003.pem ] || fail "-outdir should receive the copy"
[ -f newcerts/1003.pem ] && fail "-outdir should replace new_certs_dir"

# Errors leave the CA state alone, with openssl's messages
cp index.txt before.txt
grep -v '^new_certs_dir' ca.cnf > nodir.cnf
run_clu ca -config nodir.cnf -in "$csr" -out x.pem
assert_exit_nonzero "$LAST_EXIT" "ca without new_certs_dir should fail, as openssl"
assert_contains "$LAST_STDERR" "there needs to be defined a directory for new certificate to be placed in" "the error should match openssl's"
run_clu ca -config ca.cnf -outdir ./missing -in "$csr" -out x.pem
assert_exit_nonzero "$LAST_EXIT" "a missing new_certs_dir should fail"
assert_contains "$LAST_STDERR" "ca: ./missing is not a directory" "the error should match openssl's"
run_clu ca -config ca.cnf -in "$csr" -out /nonexistent/dir/x.pem
assert_exit_nonzero "$LAST_EXIT" "ca should fail to write to a missing directory"
[ -f newcerts/1004.pem ] && fail "a failed signing should leave no copy in new_certs_dir"
assert_files_equal index.txt before.txt "failures should leave the database alone"
[ -f x.pem ] && fail "failures should leave no output"
cd ..

# A missing index.txt.attr is empty, as openssl: unique_subject comes from
# the config, else yes; the file is then written. A present one wins
for t in ossl clu; do
    mkdir "attr_$t"
    (cd "attr_$t" && ca_db_init && rm index.txt.attr &&
        sed '/^serial/a unique_subject = no' ca.cnf > no.cnf)
done
run_in() {
    d=$1; shift
    if [ "$d" = ossl ]; then (cd attr_ossl && run_openssl ca -batch "$@"); else (cd attr_clu && run_clu ca "$@"); fi
    LAST_EXIT=$?
}
for t in ossl clu; do
    run_in "$t" -config ca.cnf -in "$csr" -out a.pem
    echo "$LAST_EXIT" > "attr_$t/first.exit"
    run_in "$t" -config ca.cnf -in "$csr" -out b.pem
    echo "$LAST_EXIT" > "attr_$t/dup.exit"
    cp "attr_$t/index.txt.attr" "attr_$t/attr.default"
    rm "attr_$t/index.txt.attr"
    run_in "$t" -config no.cnf -in "$csr" -out c.pem
    echo "$LAST_EXIT" > "attr_$t/no.exit"
    echo 'unique_subject = yes' > "attr_$t/index.txt.attr"
    run_in "$t" -config no.cnf -in "$csr" -out d.pem
    echo "$LAST_EXIT" > "attr_$t/wins.exit"
done
assert_eq "$(cat attr_clu/first.exit)" "0" "a missing index.txt.attr should be treated as empty"
assert_ne "$(cat attr_clu/dup.exit)" "0" "with no index.txt.attr unique_subject should default to yes"
assert_eq "$(cat attr_clu/attr.default)" "unique_subject = yes" "index.txt.attr should be written"
assert_eq "$(cat attr_clu/no.exit)" "0" "the config's unique_subject should apply without index.txt.attr"
assert_ne "$(cat attr_clu/wins.exit)" "0" "index.txt.attr should win over the config"
for f in first.exit dup.exit attr.default no.exit wins.exit index.txt.attr; do
    assert_eq "$(cat "attr_clu/$f")" "$(cat "attr_ossl/$f")" "$f should match openssl's"
done
