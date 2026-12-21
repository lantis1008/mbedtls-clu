. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset MBEDTLS_CONF
export OPENSSL_CONF=/dev/null
umask 022

# As openssl, a new file holding a private key is created owner-only (0600);
# public output keeps the umask's mode, and an existing file keeps its own
key="$FIXTURES/keys/rsa2048.key.pem"
openssl_out pkey -in "$key" -pubout -out pub.pem
mode() { ls -ld "$1" | cut -c1-10; }

# Each line: a label, then the arguments for both tools; OUT is the file checked
check() {
    label="$1"; shift
    rm -f OUT OUT.pub
    # shellcheck disable=SC2068
    run_openssl $@
    want=$(mode OUT)
    rm -f OUT OUT.pub
    run_clu $@
    assert_exit_zero "$LAST_EXIT" "$label should work"
    assert_eq "$(mode OUT)" "$want" "$label should create its file with openssl's mode"
}
check "genpkey -out" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out OUT
check "req -keyout" req -new -newkey rsa:1024 -nodes -subj /CN=x -keyout OUT -out req.pem
check "req -out" req -new -key "$key" -subj /CN=x -sha256 -out OUT
check "pkey" pkey -in "$key" -out OUT
check "pkey -outform DER" pkey -in "$key" -outform DER -out OUT
check "pkey -text -noout" pkey -in "$key" -text -noout -out OUT
check "pkey -pubout" pkey -in "$key" -pubout -out OUT
check "pkey -pubin" pkey -pubin -in pub.pem -out OUT
check "ecparam" ecparam -name prime256v1 -out OUT
check "ecparam -genkey" ecparam -name prime256v1 -genkey -out OUT
assert_eq "$(mode OUT)" "-rw-------" "a new private key should be owner-only"

# genpkey -outpubkey is opened as the private key is, as openssl
rm -f OUT k.pem
run_clu genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out k.pem -outpubkey OUT
assert_eq "$(mode OUT)" "-rw-------" "genpkey -outpubkey should be owner-only, as openssl"

# An existing file keeps its mode, as openssl
rm -f OUT; touch OUT; chmod 644 OUT
run_clu genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out OUT
assert_eq "$(mode OUT)" "-rw-r--r--" "an existing file should keep its mode"
