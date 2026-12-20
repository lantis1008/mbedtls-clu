. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# req -x509 writes extensions as openssl 3.5 does: in the section's order,
# with a default subjectKeyIdentifier, the SKI ahead of an AKI listed before
# it, and authorityKeyIdentifier keyid/issuer only with :always (self-signed)
key="$FIXTURES/keys/rsa2048.key.pem"
n=0

# same ok|fail <ext lines...>; no lines means no x509_extensions at all
same() {
    expect="$1"; shift
    n=$((n + 1))
    if [ $# -eq 0 ]; then
        printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > "x$n.cnf"
    else
        printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = v3' '[dn]' '[v3]' "$@" > "x$n.cnf"
    fi
    what="[$(printf '%s; ' "$@")]"
    run_openssl req -x509 -new -key "$key" -config "x$n.cnf" -subj "/CN=self" -set_serial 4660 -out "o$n.pem"
    oe=$LAST_EXIT
    case "$expect.$oe" in ok.0|fail.[1-9]*) ;; *) fail "$what: openssl should $expect (exit $oe)" ;; esac
    run_clu req -x509 -new -key "$key" -config "x$n.cnf" -subj "/CN=self" -set_serial 4660 -out "c$n.pem"
    if [ "$oe" -ne 0 ]; then
        assert_exit_nonzero "$LAST_EXIT" "$what: openssl fails, so should we"
        return
    fi
    assert_exit_zero "$LAST_EXIT" "$what: openssl succeeds, so should we"
    ext_summary "o$n.pem" > "o$n.txt"
    ext_summary "c$n.pem" > "c$n.txt"
    cmp -s "o$n.txt" "c$n.txt" || fail "$what: extensions differ from openssl's: $(diff "o$n.txt" "c$n.txt" | tr '\n' ' ')"
}

same ok
same ok 'basicConstraints = CA:TRUE'
same ok 'subjectKeyIdentifier = none'
same ok 'subjectKeyIdentifier = none' 'authorityKeyIdentifier = keyid:always'
same ok 'authorityKeyIdentifier = keyid'
same ok 'authorityKeyIdentifier = keyid:always'
same ok 'authorityKeyIdentifier = issuer'
same ok 'authorityKeyIdentifier = issuer:always'
same ok 'authorityKeyIdentifier = keyid,issuer'
same ok 'authorityKeyIdentifier = keyid:always,issuer:always'
same ok 'authorityKeyIdentifier = keyid:always,issuer'
same ok 'authorityKeyIdentifier = none'
same ok 'authorityKeyIdentifier = critical,keyid:always'
same ok 'subjectKeyIdentifier = critical,hash'
same ok 'keyUsage = cRLSign' 'basicConstraints = critical,CA:TRUE' 'subjectKeyIdentifier = hash'
same ok 'basicConstraints = CA:TRUE' 'authorityKeyIdentifier = keyid:always' 'keyUsage = cRLSign' 'subjectKeyIdentifier = hash'
same ok 'authorityKeyIdentifier = keyid:always' 'basicConstraints = CA:TRUE' 'subjectKeyIdentifier = hash' 'keyUsage = cRLSign'
same ok 'authorityKeyIdentifier = keyid:always' 'keyUsage = cRLSign'
same ok 'subjectAltName = DNS:a.example.com' 'extendedKeyUsage = serverAuth' 'nsCertType = server' \
    'keyUsage = keyEncipherment' 'basicConstraints = CA:FALSE'
same fail 'authorityKeyIdentifier = bogus'
same fail 'subjectKeyIdentifier = bogus'
