. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# ca writes extensions as openssl 3.5 does: in the section's order, then the
# default subjectKeyIdentifier and authorityKeyIdentifier (keyid, issuer).
# The AKI's keyid is the CA certificate's own SKI; its issuer name and serial
# are the CA certificate's issuer and serial. Signed by a CA with and without
# an SKI
key="$FIXTURES/keys/rsa2048.key.pem"
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf
printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = v' '[dn]' '[v]' \
    'subjectKeyIdentifier = none' 'basicConstraints = CA:TRUE' > noski.cnf
run_openssl req -x509 -new -key "$key" -config plain.cnf -subj "/O=Example/CN=CA with SKI" -set_serial 0x77 -out ca-ski.pem
assert_exit_zero "$LAST_EXIT" "openssl should make ca-ski.pem"
run_openssl req -x509 -new -key "$key" -config noski.cnf -subj "/O=Example/CN=CA without SKI" -set_serial 0xF00D -out ca-noski.pem
assert_exit_zero "$LAST_EXIT" "openssl should make ca-noski.pem"
run_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out leaf.key
run_openssl req -new -key leaf.key -config plain.cnf -subj "/CN=leaf" -out leaf.csr

n=0
# same <ca cert> ok|fail [ext lines...]; no lines means no x509_extensions
same() {
    ca="$1"; expect="$2"; shift 2
    n=$((n + 1))
    what="$ca [$(printf '%s; ' "$@")]"
    for tool in o c; do
        rm -rf "db$n$tool"
        mkdir -p "db$n$tool/new"
        : > "db$n$tool/index.txt"
        : > "db$n$tool/index.txt.attr"
        echo 05 > "db$n$tool/serial"
        {
            printf '%s\n' '[ca]' 'default_ca = CA_default' '[CA_default]' "dir = db$n$tool" \
                'database = $dir/index.txt' 'new_certs_dir = $dir/new' 'serial = $dir/serial' \
                'default_md = sha256' 'default_days = 30' 'policy = p'
            [ $# -gt 0 ] && printf '%s\n' 'x509_extensions = e' '[e]' "$@"
            printf '%s\n' '[p]' 'commonName = supplied'
        } > "ca$n$tool.cnf"
    done
    run_openssl ca -batch -notext -config "ca$n"o.cnf -cert "$ca" -keyfile "$key" -in leaf.csr -out "o$n.pem"
    oe=$LAST_EXIT
    case "$expect.$oe" in ok.0|fail.[1-9]*) ;; *) fail "$what: openssl should $expect (exit $oe)" ;; esac
    run_clu ca -config "ca$n"c.cnf -cert "$ca" -keyfile "$key" -in leaf.csr -out "c$n.pem"
    if [ "$oe" -ne 0 ]; then
        assert_exit_nonzero "$LAST_EXIT" "$what: openssl fails, so should we"
        return
    fi
    assert_exit_zero "$LAST_EXIT" "$what: openssl succeeds, so should we"
    ext_summary "o$n.pem" > "o$n.txt"
    ext_summary "c$n.pem" > "c$n.txt"
    cmp -s "o$n.txt" "c$n.txt" || fail "$what: extensions differ from openssl's: $(diff "o$n.txt" "c$n.txt" | tr '\n' ' ')"
}

for ca in ca-ski.pem ca-noski.pem; do
    same "$ca" ok
    same "$ca" ok 'basicConstraints = CA:FALSE'
    same "$ca" ok 'authorityKeyIdentifier = keyid'
    same "$ca" ok 'authorityKeyIdentifier = issuer'
    same "$ca" ok 'authorityKeyIdentifier = issuer:always'
    same "$ca" ok 'authorityKeyIdentifier = keyid,issuer'
    same "$ca" ok 'authorityKeyIdentifier = keyid,issuer:always'
    same "$ca" ok 'subjectKeyIdentifier = none' 'authorityKeyIdentifier = none' 'basicConstraints = CA:FALSE'
    same "$ca" ok 'keyUsage = digitalSignature' 'subjectKeyIdentifier = hash' 'extendedKeyUsage = clientAuth'
    same "$ca" ok 'extendedKeyUsage = clientAuth' 'authorityKeyIdentifier = keyid,issuer:always' \
        'basicConstraints = CA:FALSE' 'subjectKeyIdentifier = hash' 'keyUsage = digitalSignature'
done
same ca-ski.pem ok 'authorityKeyIdentifier = keyid:always'
same ca-noski.pem fail 'authorityKeyIdentifier = keyid:always'

# The AKI names the CA certificate's issuer and serial
assert_contains o7.txt "DirName:/O=Example/CN=CA with SKI serial:77" "openssl's AKI should carry the CA's issuer and serial"
