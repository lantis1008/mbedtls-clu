. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# With no digest flag and no default_md, req signs with SHA256, as openssl does
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf

sig_alg() { openssl_out "$1" -in "$2" -noout -text | sed -n 's/^ *Signature Algorithm: //p' | head -1; }

for k in rsa2048 ec-p256; do
    key="$FIXTURES/keys/$k.key.pem"
    for mode in -new -x509; do
        if [ "$mode" = -x509 ]; then cmd=x509; else cmd=req; fi
        run_clu req $mode -key "$key" -subj "/CN=$k" -config plain.cnf -out clu.pem
        assert_exit_zero "$LAST_EXIT" "req $mode with $k and no digest should exit 0"
        run_openssl req $mode -key "$key" -subj "/CN=$k" -config plain.cnf -out ossl.pem
        assert_exit_zero "$LAST_EXIT" "openssl req $mode with $k should exit 0"
        assert_eq "$(sig_alg $cmd clu.pem)" "$(sig_alg $cmd ossl.pem)" "req $mode with $k should default to openssl's digest"
    done
done
