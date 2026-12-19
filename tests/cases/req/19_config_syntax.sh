. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# Config syntax that is read correctly today and must stay that way
key="$FIXTURES/keys/rsa2048.key.pem"

# cert_from <cnf> [req args...] - self-signed cert from the config, into cert.pem
cert_from() {
    cnf="$1"; shift
    rm -f cert.pem
    run_clu req -x509 -new -key "$key" -config "$cnf" -out cert.pem "$@"
    assert_exit_zero "$LAST_EXIT" "req -x509 -config $cnf should exit 0"
}
sig_alg() { openssl_out x509 -in cert.pem -noout -text | sed -n 's/^ *Signature Algorithm: //p' | head -1; }
subject() { openssl_out x509 -in cert.pem -noout -subject -nameopt oneline; }

# Spaced headers, padding around "=", tabs, blank lines, comment lines,
# trailing comments, double quotes and unknown keys
printf '%s\n' \
    '# leading comment' \
    '' \
    '[ req ]' \
    '	distinguished_name	=	dn   # trailing comment' \
    'default_md = sha384' \
    'unknown_key = ignored' \
    '' \
    '[ dn ]' \
    'commonName_default = "quoted.example.com"' \
    'countryName_default=GB' > syntax.cnf
cert_from syntax.cnf
assert_eq "$(sig_alg)" "sha384WithRSAEncryption" "default_md should be read past padding and tabs"
subject > subject.txt
assert_contains subject.txt "CN = quoted.example.com" "double quotes should be stripped"
assert_contains subject.txt "C = GB" "a key with no spaces around = should be read"

# A repeated key: the last one wins
printf '%s\n' '[req]' 'distinguished_name = dn' 'default_md = sha256' 'default_md = sha512' \
    '[dn]' 'commonName_default = dup.example.com' > dup.cnf
cert_from dup.cnf
assert_eq "$(sig_alg)" "sha512WithRSAEncryption" "the last of a repeated key should win"

# Keys in another named section do not leak into [req]
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' 'commonName_default = x' \
    '[other]' 'default_md = sha512' > isolated.cnf
run_clu req -x509 -new -key "$key" -config isolated.cnf -out none.pem
assert_exit_nonzero "$LAST_EXIT" "default_md in [other] should not apply to req"
assert_contains "$LAST_STDERR" "No digest" "the digest should be reported missing"

# A missing distinguished_name section is not fatal when -subj is given
printf '%s\n' '[req]' 'distinguished_name = nowhere' 'default_md = sha256' > nodn.cnf
cert_from nodn.cnf -subj "CN=subj.example.com"
assert_contains "$LAST_STDERR" "nowhere ] not found" "the missing section should be warned about"
case "$(subject)" in
    *"CN = subj.example.com"*) ;;
    *) fail "-subj should be used: $(subject)" ;;
esac
