. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# Config syntax that used to be misread, now parsed as openssl does
key="$FIXTURES/keys/rsa2048.key.pem"

sig_alg() { openssl_out x509 -in "$1" -noout -text | sed -n 's/^ *Signature Algorithm: //p' | head -1; }

# check_md <cnf> <expected> <what> - both tools sign with the expected digest
check_md() {
    rm -f clu.pem ossl.pem
    run_clu req -x509 -new -key "$key" -config "$1" -subj "/CN=x" -out clu.pem
    assert_exit_zero "$LAST_EXIT" "req -config $1 should exit 0 ($3)"
    run_openssl req -x509 -new -key "$key" -config "$1" -subj "/CN=x" -out ossl.pem
    assert_exit_zero "$LAST_EXIT" "openssl req -config $1 should exit 0 ($3)"
    assert_eq "$(sig_alg ossl.pem)" "$2" "openssl: $3"
    assert_eq "$(sig_alg clu.pem)" "$2" "$3"
}

# Each config gets a [dn] section, which openssl requires
cnf() { out="$1"; shift; printf '%s\n' "$@" '[dn]' > "$out"; }

cnf commented.cnf '[req]' 'distinguished_name = dn' 'default_md = sha256' '#default_md = sha512'
check_md commented.cnf sha256WithRSAEncryption "a commented-out key should be ignored"

cnf indented.cnf '  [ req ]' '  distinguished_name = dn' '  default_md = sha384'
check_md indented.cnf sha384WithRSAEncryption "an indented header should be found"

cnf quoted.cnf '[req]' 'distinguished_name = dn' "default_md = 'sha384' # comment"
check_md quoted.cnf sha384WithRSAEncryption "single quotes should be stripped"

cnf cont.cnf '[req]' 'distinguished_name = dn' 'default_md = sha\' '512'
check_md cont.cnf sha512WithRSAEncryption "a trailing backslash should continue the line"

cnf fallback.cnf 'default_md = sha384' '[req]' 'distinguished_name = dn'
check_md fallback.cnf sha384WithRSAEncryption "a key missing from [req] should come from the default section"

cnf merged.cnf '[req]' 'distinguished_name = dn' 'default_md = sha256' '[other]' '[req]' 'default_md = sha512'
check_md merged.cnf sha512WithRSAEncryption "a repeated section should be merged"

# Variable expansion
cnf var.cnf 'md = sha384' '[req]' 'distinguished_name = dn' 'default_md = $md'
check_md var.cnf sha384WithRSAEncryption '$var should expand from the default section'
cnf brace.cnf 'md = 384' '[req]' 'distinguished_name = dn' 'default_md = sha${md}'
check_md brace.cnf sha384WithRSAEncryption '${var} should expand'
cnf sect.cnf '[digests]' 'strong = sha512' '[req]' 'distinguished_name = dn' 'default_md = $digests::strong'
check_md sect.cnf sha512WithRSAEncryption '$section::var should expand'
CLU_TEST_MD=sha384; export CLU_TEST_MD
cnf env.cnf '[req]' 'distinguished_name = dn' 'default_md = $ENV::CLU_TEST_MD'
check_md env.cnf sha384WithRSAEncryption '$ENV::var should read the environment'

# A value containing "=" is kept whole
printf '%s\n' '[req]' 'distinguished_name = dn' 'default_md = sha256' \
    '[dn]' 'commonName = CN' 'commonName_default = a=b.example.com' > equals.cnf
run_clu req -x509 -new -key "$key" -config equals.cnf -out equals.pem
assert_exit_zero "$LAST_EXIT" "req with an = in a value should exit 0"
openssl_out x509 -in equals.pem -noout -subject -nameopt oneline > equals.txt
assert_contains equals.txt "CN = a=b.example.com" "a value containing = should not be cut"

# Errors, as openssl reports them
cnf undef.cnf '[req]' 'default_md = $nope' 'distinguished_name = dn'
run_clu req -x509 -new -key "$key" -config undef.cnf -subj "/CN=x" -out none.pem
assert_exit_nonzero "$LAST_EXIT" "an undefined variable should fail"
assert_contains "$LAST_STDERR" "line 2 .*variable has no value" "the undefined variable should be reported"
run_openssl req -x509 -new -key "$key" -config undef.cnf -subj "/CN=x" -out none.pem
assert_exit_nonzero "$LAST_EXIT" "openssl should also reject an undefined variable"

cnf noeq.cnf '[req]' 'distinguished_name = dn' 'junk line'
run_clu req -x509 -new -key "$key" -config noeq.cnf -subj "/CN=x" -out none.pem
assert_exit_nonzero "$LAST_EXIT" "a line with no = should fail"
assert_contains "$LAST_STDERR" "line 3 .*missing equal sign" "the bad line should be reported"
run_openssl req -x509 -new -key "$key" -config noeq.cnf -subj "/CN=x" -out none.pem
assert_exit_nonzero "$LAST_EXIT" "openssl should also reject a line with no ="

# .include is not supported: warned about, then ignored
cnf include.cnf '.include other.cnf' '[req]' 'distinguished_name = dn' 'default_md = sha256'
run_clu req -x509 -new -key "$key" -config include.cnf -subj "/CN=x" -out include.pem
assert_exit_zero "$LAST_EXIT" ".include should not stop the rest being read"
assert_contains "$LAST_STDERR" "\\.include is not supported" ".include should be warned about"
