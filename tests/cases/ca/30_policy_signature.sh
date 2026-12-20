. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# The request's signature is checked, and the subject is built by the config's
# policy (with -policy, preserve/-preserveDN and email_in_dn/-noemailDN), as
# openssl does: same certificate subject, same database DN, same refusals
req() {
    OPENSSL_CONF=/dev/null openssl_out req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /dev/null -subj "$1" -out "$2" || fail "openssl should make $2"
}
req "/CN=x/O=mbedtls-clu Tests/C=GB/serialNumber=5/emailAddress=a@example.com" full.csr
req "/O=only" nocn.csr
req "/C=GB/O=Other/CN=y" other.csr
req "/CN=twice/OU=b/OU=a" twice.csr
# A request whose signature doesn't verify: one bit of it flipped
openssl_out req -in full.csr -outform DER -out full.der
cp full.der bad.der
off=$(( $(wc -c < full.der) - 3 ))
byte=$(od -An -tu1 -j "$off" -N1 full.der | tr -d ' ')
printf "\\$(printf '%03o' $(( byte ^ 1 )))" | dd of=bad.der bs=1 seek="$off" conv=notrunc 2>/dev/null
openssl_out req -in bad.der -inform DER -out bad.csr 2>/dev/null
openssl_out req -in bad.csr -noout -verify >/dev/null 2>&1 && fail "the damaged request shouldn't verify"

for t in ossl clu; do
    mkdir "$t"
    (cd "$t" && ca_db_init &&
        printf '%s\n' '[pmatch]' 'C = match' 'organizationName = match' 'CN = supplied' \
            '[punknown]' 'foo = optional' '[ptype]' 'CN = sometimes' >> ca.cnf &&
        grep -v '^policy' ca.cnf > nopolicy.cnf &&
        sed '/^serial/a preserve = yes' ca.cnf > preserve.cnf &&
        sed '/^serial/a email_in_dn = no' ca.cnf > noemail.cnf)
done

# sign <name> <csr> <ca args...> - both tools sign; subject and database DN must match
sign() {
    name=$1; csr=$2; shift 2
    (cd ossl && run_openssl ca -batch "$@" -in "../$csr" -out "$name.pem")
    [ $? = 0 ] || fail "openssl ca should sign $name: $(cat "$WORKDIR/openssl.stderr")"
    (cd clu && run_clu ca "$@" -in "../$csr" -out "$name.pem")
    [ $? = 0 ] || fail "ca should sign $name: $(cat "$WORKDIR/clu.stderr")"
    assert_eq "$(openssl_out x509 -in "clu/$name.pem" -noout -subject -nameopt RFC2253,show_type)" \
        "$(openssl_out x509 -in "ossl/$name.pem" -noout -subject -nameopt RFC2253,show_type)" "the $name subject should match openssl's"
    assert_eq "$(tail -1 clu/index.txt | cut -f6)" "$(tail -1 ossl/index.txt | cut -f6)" "the $name database DN should match openssl's"
}
sign policy full.csr -config ca.cnf
assert_eq "$(tail -1 clu/index.txt | cut -f6)" "/C=GB/O=mbedtls-clu Tests/CN=x/emailAddress=a@example.com" \
    "the policy should order the subject and drop unlisted fields"
sign match full.csr -config ca.cnf -policy pmatch
sign repeated twice.csr -config ca.cnf
sign preserve full.csr -config ca.cnf -preserveDN
# openssl 3.5 ignores the config's preserve
sign preserve_conf full.csr -config preserve.cnf
sign noemail full.csr -config ca.cnf -noemailDN
sign noemail_conf full.csr -config noemail.cnf
sign both full.csr -config ca.cnf -preserveDN -noemailDN

# refuse <message> <csr> <ca args...> - both tools refuse, with this message
refuse() {
    want=$1; csr=$2; shift 2
    (cd ossl && run_openssl ca -batch "$@" -in "../$csr" -out refused.pem)
    grep -qF "$want" "$WORKDIR/openssl.stderr" || fail "openssl should say [$want]: $(cat "$WORKDIR/openssl.stderr")"
    cd clu
    cp index.txt before.txt
    cp serial serial.before
    run_clu ca "$@" -in "../$csr" -out refused.pem
    assert_exit_nonzero "$LAST_EXIT" "ca should refuse: $want"
    grep -qF "$want" "$LAST_STDERR" || fail "ca should say [$want]: $(cat "$LAST_STDERR")"
    [ -e refused.pem ] && fail "a refused request should leave no output"
    assert_files_equal index.txt before.txt "a refused request should leave the database alone"
    assert_files_equal serial serial.before "a refused request should leave the serial alone"
    cd ..
}
refuse "The commonName field needed to be supplied and was missing" nocn.csr -config ca.cnf
refuse "The mandatory C field was missing" nocn.csr -config ca.cnf -policy pmatch
refuse "The organizationName field is different between" other.csr -config ca.cnf -policy pmatch
grep -qF "CA certificate (mbedtls-clu Tests) and the request (Other)" "$WORKDIR/clu.stderr" ||
    fail "the mismatch should name both values, as openssl"
refuse "foo:unknown object type in 'policy' configuration" full.csr -config ca.cnf -policy punknown
refuse "sometimes:invalid type in 'policy' configuration" full.csr -config ca.cnf -policy ptype
refuse "variable lookup failed for CA_default::policy" full.csr -config nopolicy.cnf
refuse "unable to find 'section' for nosuch" full.csr -config ca.cnf -policy nosuch
# openssl exits 0 here, having issued nothing; we fail (KNOWN_DIFFERENCES.md)
refuse "Signature did not match the certificate request" bad.csr -config ca.cnf
