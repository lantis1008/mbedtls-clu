. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# ca's copy_extensions (none, copy, copyall) and -extensions, as openssl 3.5:
# copy appends the request's extensions the certificate lacks, copyall
# replaces the certificate's own; the default key identifiers come last and
# count copied ones. A request with a critical basicConstraints, which mbedtls
# can't parse in a request, is accepted
key="$FIXTURES/keys/rsa2048.key.pem"
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf
run_openssl req -x509 -new -key "$key" -config plain.cnf -subj "/CN=Copy CA" -set_serial 0x77 -out ca.pem
run_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out leaf.key
run_openssl req -new -key leaf.key -config plain.cnf -subj /CN=crit \
    -addext 'keyUsage = critical,keyEncipherment' -addext 'subjectAltName = DNS:crit.example.com' \
    -addext 'subjectKeyIdentifier = hash' -addext 'basicConstraints = critical,CA:TRUE' -out crit.csr
run_openssl req -new -key leaf.key -config plain.cnf -subj /CN=ids \
    -addext 'subjectAltName = DNS:ids.example.com' -addext 'subjectKeyIdentifier = 01:02:03' \
    -addext 'authorityKeyIdentifier = none' -out ids.csr
run_openssl req -new -key leaf.key -config plain.cnf -subj /CN=plain \
    -addext 'subjectAltName = DNS:plain.example.com' -addext 'keyUsage = digitalSignature' -out plain.csr
printf '%s\n' 'keyUsage = cRLSign' '[alt2]' 'basicConstraints = CA:FALSE' > ext.cnf

n=0
# same <csr> ok|fail "<ca args>" [CA section lines...]
same() {
    csr="$1"; expect="$2"; args="$3"; shift 3
    n=$((n + 1))
    what="$csr $args [$(printf '%s; ' "$@")]"
    for tool in o c; do
        rm -rf "db$n$tool"
        mkdir -p "db$n$tool/new"
        : > "db$n$tool/index.txt"
        : > "db$n$tool/index.txt.attr"
        echo 05 > "db$n$tool/serial"
        printf '%s\n' '[ca]' 'default_ca = C' '[C]' "dir = db$n$tool" 'database = $dir/index.txt' \
            'new_certs_dir = $dir/new' 'serial = $dir/serial' 'default_md = sha256' 'default_days = 30' \
            'policy = p' "$@" '[p]' 'commonName = supplied' \
            '[sec]' 'extendedKeyUsage = serverAuth' 'keyUsage = digitalSignature' \
            '[ski]' 'subjectKeyIdentifier = hash' 'extendedKeyUsage = serverAuth' \
            '[alt]' 'basicConstraints = CA:FALSE' > "ca$n$tool.cnf"
    done
    # shellcheck disable=SC2086
    run_openssl ca -batch -notext -config "ca$n"o.cnf -cert ca.pem -keyfile "$key" -in "$csr" -out "o$n.pem" $args
    oe=$LAST_EXIT
    case "$expect.$oe" in ok.0|fail.[1-9]*) ;; *) fail "$what: openssl should $expect (exit $oe)" ;; esac
    # shellcheck disable=SC2086
    run_clu ca -config "ca$n"c.cnf -cert ca.pem -keyfile "$key" -in "$csr" -out "c$n.pem" $args
    if [ "$oe" -ne 0 ]; then
        assert_exit_nonzero "$LAST_EXIT" "$what: openssl fails, so should we"
        return
    fi
    assert_exit_zero "$LAST_EXIT" "$what: openssl succeeds, so should we"
    ext_summary "o$n.pem" > "o$n.txt"
    ext_summary "c$n.pem" > "c$n.txt"
    cmp -s "o$n.txt" "c$n.txt" || fail "$what: extensions differ from openssl's: $(diff "o$n.txt" "c$n.txt" | tr '\n' ' ')"
}

for csr in crit.csr ids.csr plain.csr; do
    for mode in none copy copyall; do
        same "$csr" ok "" "copy_extensions = $mode"
        same "$csr" ok "" "copy_extensions = $mode" 'x509_extensions = sec'
        same "$csr" ok "" "copy_extensions = $mode" 'x509_extensions = ski'
    done
done
same plain.csr ok "" 'copy_extensions = CopyAll'
same plain.csr fail "" 'copy_extensions = bogus'
same plain.csr ok "-extensions alt" 'x509_extensions = sec'
same plain.csr fail "-extensions nosuch" 'x509_extensions = sec'
same plain.csr fail "" 'x509_extensions = gone'
same plain.csr ok "-extensions alt2 -extfile ext.cnf" 'x509_extensions = sec'
same plain.csr fail "-extensions alt -extfile ext.cnf" 'x509_extensions = sec'
same plain.csr ok "-extfile ext.cnf" 'x509_extensions = sec' 'copy_extensions = copy'

same plain.csr ok "" 'copy_extensions = copy'
grep -q 'DNS:plain.example.com' "c$n.txt" || fail "copy should have copied the request's subjectAltName"
