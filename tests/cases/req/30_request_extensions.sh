. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# Extensions in requests, and -addext, as openssl 3.5: req_extensions for a
# request (x509_extensions with -x509), -extensions/-reqexts choosing the
# section, and each -addext replacing the section's value at the end. A
# request gets no default key identifiers; -x509v1 with extensions gives a v3
# certificate without them
key="$FIXTURES/keys/rsa2048.key.pem"
printf '%s\n' '[req]' 'distinguished_name = dn' 'req_extensions = rx' 'x509_extensions = xx' '[dn]' \
    '[rx]' 'keyUsage = digitalSignature' 'subjectAltName = DNS:rx.example.com' \
    '[xx]' 'basicConstraints = CA:FALSE' \
    '[other]' 'extendedKeyUsage = clientAuth' 'subjectAltName = @alt' \
    '[alt]' 'DNS.1 = a.example.com' 'IP.1 = 192.0.2.1' > a.cnf
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf
printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = gone' 'req_extensions = gone' '[dn]' > missing.cnf

# The extensions as openssl prints them: a request's Attributes, a certificate's X509v3 block
exts() {
    case "$1" in
        *.csr) openssl_out req -in "$1" -noout -text | sed -n '/Attributes:/,/Signature Algorithm/p' ;;
        *) openssl_out x509 -in "$1" -noout -text | sed -n '/Version:/p;/X509v3 extensions/,/Signature Algorithm/p' ;;
    esac
}

n=0
# same ok|fail <out suffix> <req args...>
same() {
    expect="$1"; ext="$2"; shift 2
    n=$((n + 1))
    what="[$*]"
    run_openssl req -new -key "$key" -subj /CN=x "$@" -out "o$n.$ext"
    oe=$LAST_EXIT
    case "$expect.$oe" in ok.0|fail.[1-9]*) ;; *) fail "$what: openssl should $expect (exit $oe)" ;; esac
    run_clu req -new -key "$key" -subj /CN=x "$@" -out "c$n.$ext"
    if [ "$oe" -ne 0 ]; then
        assert_exit_nonzero "$LAST_EXIT" "$what: openssl fails, so should we"
        return
    fi
    assert_exit_zero "$LAST_EXIT" "$what: openssl succeeds, so should we"
    exts "o$n.$ext" > "o$n.txt"
    exts "c$n.$ext" > "c$n.txt"
    cmp -s "o$n.txt" "c$n.txt" || fail "$what: extensions differ from openssl's: $(diff "o$n.txt" "c$n.txt" | tr '\n' ' ')"
}

same ok csr -config plain.cnf
same ok csr -config a.cnf
same ok csr -config a.cnf -reqexts other
same ok csr -config a.cnf -extensions other
same ok csr -config a.cnf -addext 'subjectAltName = DNS:add.example.com' -addext 'basicConstraints = critical,CA:TRUE'
same ok csr -config a.cnf -addext 'keyUsage = keyEncipherment'
same ok csr -config plain.cnf -addext 'subjectAltName = DNS:add.example.com, IP:10.0.0.1'
same ok csr -config plain.cnf -addext 'subjectKeyIdentifier = hash'
same ok csr -config plain.cnf -addext 'subjectKeyIdentifier = none'
same ok csr -config plain.cnf -addext 'authorityKeyIdentifier = critical,none'
same fail csr -config plain.cnf -addext 'authorityKeyIdentifier = keyid'
same fail csr -config plain.cnf -addext 'authorityKeyIdentifier = issuer'
same fail csr -config plain.cnf -addext 'subjectAltName = DNS:a' -addext ' subjectAltName = DNS:b'
same fail csr -config plain.cnf -addext 'nonsense'
same fail csr -config plain.cnf -addext 'fooExt = bar'
same fail csr -config plain.cnf -addext 'subjectAltName = @alt'
same fail csr -config missing.cnf
same fail csr -config a.cnf -reqexts nosuch
same ok pem -x509 -set_serial 1 -config a.cnf
same ok pem -x509 -set_serial 1 -config a.cnf -extensions other
same ok pem -x509 -set_serial 1 -config a.cnf -addext 'subjectAltName = DNS:add.example.com' -addext 'basicConstraints = critical,CA:TRUE'
same ok pem -x509 -set_serial 1 -config a.cnf -addext 'subjectKeyIdentifier = none'
same fail pem -x509 -set_serial 1 -config missing.cnf
same ok pem -x509v1 -set_serial 1 -config plain.cnf
same ok pem -x509v1 -set_serial 1 -config plain.cnf -addext 'subjectAltName = DNS:a.example.com'
same ok pem -x509v1 -set_serial 1 -config a.cnf

# The request keeps its extensions through req -in
run_clu req -in c3.csr -outform DER -out c3.der
assert_exit_zero "$LAST_EXIT" "req -in should read a request with extensions"
openssl_out req -in c3.csr -outform DER > o3.der
cmp -s o3.der c3.der || fail "req -in should write the request back unchanged"
