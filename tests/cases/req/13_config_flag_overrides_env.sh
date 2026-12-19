. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# As in OpenSSL, -config takes precedence over MBEDTLS_CONF/OPENSSL_CONF.
# Same keyUsage trim as 07_mbedtls_conf_vs_openssl_conf_precedence.sh.
for who in cli mbedtls openssl; do
    sed "s/conf-test.example.com/$who-wins.example.com/;
         s/keyUsage = critical,digitalSignature,keyCertSign/keyUsage = critical,keyCertSign/" \
        "$FIXTURES/conf/req.cnf" > "$who.cnf"
done

MBEDTLS_CONF="$PWD/mbedtls.cnf" OPENSSL_CONF="$PWD/openssl.cnf" \
    run_clu req -config cli.cnf -x509 -new -key "$FIXTURES/keys/rsa2048.key.pem" -out cli.cert.pem
assert_exit_zero "$LAST_EXIT" "req with -config and both env vars set should exit 0"
subject=$(openssl_out x509 -in cli.cert.pem -noout -subject)
case "$subject" in
    *cli-wins.example.com*) ;;
    *) fail "-config should take precedence over MBEDTLS_CONF and OPENSSL_CONF: $subject" ;;
esac
