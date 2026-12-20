. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset MBEDTLS_CONF
export OPENSSL_CONF=/dev/null

# genpkey, req -newkey and pkey write encrypted keys as openssl 3 does:
# ENCRYPTED PRIVATE KEY, PBES2 with PBKDF2 (hmacWithSHA256, 2048 rounds) and
# the cipher. The salt and IV are random, so the structure is compared with
# openssl's, and each tool reads the other's keys
cp "$FIXTURES/keys/ec-p256.key.pem" ec.pem
cp "$FIXTURES/keys/rsa2048.key.pem" rsa.pem
structure() {
    openssl_out asn1parse -in "$1" | sed -e 's/\[HEX DUMP\]:.*/HEX/' -e 's/^ *[0-9]*:d=/d=/'
}
for c in aes128 aes192 aes256 aes-256-cbc AES-128-CBC des3 des-ede3-cbc; do
    for k in ec.pem rsa.pem; do
        run_clu pkey -in "$k" -"$c" -passout pass:secret -out "enc.$c.$k"
        assert_exit_zero "$LAST_EXIT" "pkey -$c on $k should work"
        assert_eq "$(head -1 "enc.$c.$k")" "-----BEGIN ENCRYPTED PRIVATE KEY-----" "pkey -$c should write PKCS#8"
        openssl_out pkey -in "$k" -"$c" -passout pass:secret -out "want.$c.$k"
        structure "want.$c.$k" > want.struct
        structure "enc.$c.$k" > got.struct
        assert_files_equal got.struct want.struct "-$c on $k: the structure should be openssl's"
        openssl_out pkey -in "enc.$c.$k" -passin pass:secret > dec.pem
        openssl_out pkey -in "$k" > plain.pem
        assert_files_equal dec.pem plain.pem "openssl should decrypt our -$c $k"
        run_clu pkey -in "want.$c.$k" -passin pass:secret -out ours.pem
        assert_files_equal ours.pem plain.pem "we should decrypt openssl's -$c $k"
    done
done
# A different pass phrase each time gives a different file
run_clu pkey -in ec.pem -aes256 -passout pass:secret -out again.pem
assert_files_differ again.pem enc.aes256.ec.pem "the salt and IV should be random"
# An empty pass phrase is written as openssl does (mbedtls can't read it back)
run_clu pkey -in ec.pem -aes256 -passout pass: -out empty.pem
openssl_out pkey -in empty.pem -passin pass: > dec.pem
openssl_out pkey -in ec.pem > plain.pem
assert_files_equal dec.pem plain.pem "openssl should read a key encrypted with an empty pass phrase"

# The errors and warnings, as openssl's
same() {
    run_openssl "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    want_exit=$LAST_EXIT
    run_clu "$@"
    grep -v '^Calling \|^\(out\|outform\|text\|algo\|rsa_bits\|ec_curve\|ec_param_enc\|usedevrandom\): \|^$\|^  \. ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "$* should exit as openssl"
    cmp -s got.err want.err || fail "$* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}
G="genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out g.pem"
for cmd in "pkey -in ec.pem -out p.pem" "$G"; do
    pass=-passout
    case "$cmd" in genpkey*) pass=-pass ;; esac
    # shellcheck disable=SC2086
    same $cmd -aes256 -aes128 $pass pass:x
    # shellcheck disable=SC2086
    same $cmd -aes-128-gcm $pass pass:x
    # shellcheck disable=SC2086
    same $cmd -chacha20-poly1305 $pass pass:x
    # shellcheck disable=SC2086
    same $cmd -bogus
done
same pkey -in ec.pem -aes256 -passout pass:x -outform DER
same pkey -in ec.pem -passout pass:x -out p.pem

# genpkey: -pass without a cipher, and DER output, give a plain key
run_clu genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pass pass:x -out plain.pem
assert_eq "$(head -1 plain.pem)" "-----BEGIN PRIVATE KEY-----" "-pass alone should be ignored"
run_clu genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass pass:x -outform DER -out plain.der
openssl_out pkey -in plain.der -inform DER -noout > /dev/null || fail "a DER key should be written unencrypted, as openssl"
run_clu genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -des3 -pass pass:secret -text -out gt.pem
assert_eq "$(head -1 gt.pem)" "-----BEGIN ENCRYPTED PRIVATE KEY-----" "genpkey -des3 should encrypt"
assert_contains gt.pem "^Private-Key: \(1024 bit, 2 primes\)" "the text should follow"
openssl_out pkey -in gt.pem -passin pass:secret -noout -text > want.txt
sed -n '/^Private-Key/,$p' gt.pem > got.txt
assert_files_equal got.txt want.txt "the text should be the key's"

# What we can't do: no prompt, and ciphers mbedtls can't read
for args in "pkey -in ec.pem -aes256" "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256"; do
    # shellcheck disable=SC2086
    run_clu $args
    assert_exit_nonzero "$LAST_EXIT" "$args without a pass phrase should fail"
    assert_contains "$LAST_STDERR" "there is no pass phrase prompt" "and say why"
done
for c in aes-128-ecb camellia128 des; do
    run_clu pkey -in ec.pem -"$c" -passout pass:x
    assert_exit_nonzero "$LAST_EXIT" "-$c should be refused"
    assert_contains "$LAST_STDERR" "Cipher $c is not supported for a private key" "with the reason"
done
run_clu pkey -in ec.pem -aes256 -passout pass:x -traditional
assert_exit_nonzero "$LAST_EXIT" "an encrypted traditional key should be refused"

# req -newkey encrypts with AES-256-CBC unless -nodes/-noenc or the config's
# encrypt_key/encrypt_rsa_key = no; output_password and input_password give
# the pass phrases; without -keyout the key goes to default_keyfile, else stdout
openssl_out ecparam -name prime256v1 -out p256.pem
R="req -new -newkey ec:p256.pem -subj /CN=x -sha256"
# shellcheck disable=SC2086
run_clu $R -keyout rk.pem -passout pass:secret -out r.csr
assert_exit_zero "$LAST_EXIT" "req -newkey -passout should work"
openssl_out req -new -newkey ec:p256.pem -subj /CN=x -keyout want.rk -passout pass:secret -out /dev/null
structure want.rk > want.struct
structure rk.pem > got.struct
assert_files_equal got.struct want.struct "req's key should be AES-256 encrypted, as openssl's"
assert_eq "$(openssl_out pkey -in rk.pem -passin pass:secret -pubout)" "$(openssl_out req -in r.csr -noout -pubkey)" \
    "the request should carry the encrypted key"
# shellcheck disable=SC2086
run_clu $R -keyout rk.pem -out r.csr
assert_exit_nonzero "$LAST_EXIT" "an encrypted key without a pass phrase should fail"
assert_contains "$LAST_STDERR" "there is no prompt" "and say why"
# shellcheck disable=SC2086
run_clu req -new -newkey rsa:512 -subj /CN=x -sha256 -keyout k.pem -out r.csr
assert_contains "$LAST_STDERR" "Invalid -newkey RSA size" "a bad -newkey should be reported first, as openssl"
for opt in -nodes -noenc; do
    # shellcheck disable=SC2086
    run_clu $R -keyout nodes.pem $opt -passout pass:ignored -out r.csr
    assert_eq "$(head -1 nodes.pem)" "-----BEGIN PRIVATE KEY-----" "$opt should leave the key unencrypted"
done
for key in encrypt_key encrypt_rsa_key; do
    printf '[req]\n%s = no\n' "$key" > noenc.cnf
    # shellcheck disable=SC2086
    run_clu $R -config noenc.cnf -keyout noenc.pem -out r.csr
    assert_exit_zero "$LAST_EXIT" "$key = no should need no pass phrase"
    assert_eq "$(head -1 noenc.pem)" "-----BEGIN PRIVATE KEY-----" "$key = no should leave the key unencrypted"
done
printf '[req]\noutput_password = cfgpass\ninput_password = cfgpass\ndefault_keyfile = dk.pem\n' > pw.cnf
# shellcheck disable=SC2086
run_clu $R -config pw.cnf -out r.csr
assert_exit_zero "$LAST_EXIT" "output_password and default_keyfile should be used"
openssl_out pkey -in dk.pem -passin pass:cfgpass -noout > /dev/null || fail "dk.pem should be encrypted with output_password"
run_clu req -config pw.cnf -new -key dk.pem -subj /CN=y -sha256 -out r2.csr
assert_exit_zero "$LAST_EXIT" "input_password should open the key"
