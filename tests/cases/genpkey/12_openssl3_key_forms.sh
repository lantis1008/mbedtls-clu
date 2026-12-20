. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Keys are written as openssl 3 writes them: PEM as PKCS#8 and DER in the
# traditional form, byte for byte as openssl re-encodes the same key; the text
# follows the key in the same output; -outpubkey writes the public key first
for alg in "rsa -pkeyopt rsa_keygen_bits:1024" "ec -pkeyopt ec_paramgen_curve:P-256" "ec -pkeyopt ec_paramgen_curve:P-521"; do
    # shellcheck disable=SC2086
    run_clu genpkey -algorithm $alg -out k.pem -outpubkey pub.pem
    assert_exit_zero "$LAST_EXIT" "genpkey $alg should work"
    assert_eq "$(head -1 k.pem)" "-----BEGIN PRIVATE KEY-----" "$alg PEM should be PKCS#8"
    openssl_out pkey -in k.pem > want.pem
    assert_files_equal k.pem want.pem "$alg PEM should be what openssl writes"
    openssl_out pkey -in k.pem -pubout > want.pub
    assert_files_equal pub.pem want.pub "$alg -outpubkey should be the public key"

    # shellcheck disable=SC2086
    run_clu genpkey -algorithm $alg -outform DER -out k.der -outpubkey pub.der
    assert_exit_zero "$LAST_EXIT" "genpkey $alg -outform DER should work"
    openssl_out pkey -in k.der -inform DER -outform DER > want.der
    assert_files_equal k.der want.der "$alg DER should be the traditional form, as openssl"
    openssl_out pkey -in k.der -pubout -outform DER > want.pubder
    assert_files_equal pub.der want.pubder "$alg -outpubkey should follow -outform"

    # DER, then the text
    # shellcheck disable=SC2086
    run_clu genpkey -algorithm $alg -outform DER -text -out kt.der
    assert_exit_zero "$LAST_EXIT" "genpkey $alg -outform DER -text should work"
    size=$(openssl_out pkey -in kt.der -inform DER -outform DER | wc -c)
    head -c "$size" kt.der > key.der
    tail -c +$((size + 1)) kt.der > text.txt
    openssl_out pkey -in key.der -inform DER -noout -text > want.txt
    assert_files_equal text.txt want.txt "$alg text should follow the DER key"
done

# -outpubkey - puts the public key on stdout ahead of the private key
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -outpubkey -
assert_exit_zero "$LAST_EXIT" "-outpubkey - should work"
assert_eq "$(sed -n '1p' "$LAST_STDOUT")" "-----BEGIN PUBLIC KEY-----" "the public key should come first"
assert_eq "$(grep -c 'BEGIN PRIVATE KEY' "$LAST_STDOUT")" "1" "the private key should follow"

# An -outpubkey that can't be opened: openssl's messages; the private key is
# still written, as openssl, but we exit 1 where openssl exits 0
run_clu genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -outpubkey nodir/pub.pem -out k2.pem
assert_exit_nonzero "$LAST_EXIT" "an unwritable -outpubkey should fail"
assert_contains "$LAST_STDERR" "genpkey: Can't open \"nodir/pub.pem\" for writing, No such file or directory$" "openssl's first message"
assert_contains "$LAST_STDERR" "^Error writing to outpubkey: 'nodir/pub.pem'. Error: No such file or directory$" "openssl's second message"
assert_contains k2.pem "BEGIN PRIVATE KEY" "the private key should still be written"

# req -keyout writes PKCS#8 too
run_clu req -new -newkey rsa:1024 -nodes -keyout rk.pem -subj /CN=x -sha256 -out r.csr -config "$FIXTURES/conf/req.cnf"
assert_exit_zero "$LAST_EXIT" "req -newkey should work"
openssl_out pkey -in rk.pem > want.rk
assert_files_equal rk.pem want.rk "req -keyout should be what openssl writes"
