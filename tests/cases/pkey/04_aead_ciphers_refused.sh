. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset MBEDTLS_CONF
export OPENSSL_CONF=/dev/null

# AEAD ciphers can't encrypt a PEM key: openssl refuses them by name, in any
# case, whether or not its cipher table knows the name
key="$FIXTURES/keys/rsa2048.key.pem"
for c in aes-256-gcm AES-128-CCM aes-128-ocb aes-128-siv chacha20-poly1305; do
    run_openssl pkey -in "$key" -$c -passout pass:x -out ossl.pem
    want_exit=$LAST_EXIT
    cp "$LAST_STDERR" ossl.err
    run_clu pkey -in "$key" -$c -passout pass:x -out clu.pem
    assert_eq "$LAST_EXIT" "$want_exit" "pkey -$c should exit as openssl does"
    grep -v '^Calling ' "$LAST_STDERR" > clu.err
    assert_files_equal clu.err ossl.err "pkey -$c should refuse it with openssl's message"
done
