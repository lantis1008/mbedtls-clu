. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# x509's printing options must print what openssl prints, in the order given
# on the command line, then the certificate unless -noout. Exit codes match
# too (-checkend's 1 for "will expire", and errors)
ca="$FIXTURES/certs/ca.cert.pem"
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' '[v3]' 'basicConstraints = CA:FALSE' \
    'subjectAltName = DNS:x.example.com' '1.2.3.4 = DER:01:02:03:7f:80:41:42:43:44:45:46:47:48:49:4a:4b:4c:4d:4e' > ec.cnf
run_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out ec.key
run_openssl req -x509 -new -key ec.key -config ec.cnf -extensions v3 -subj "/C=GB/O=Example/CN=ec" \
    -set_serial -0x0102 -days 1 -out ec.pem
assert_exit_zero "$LAST_EXIT" "openssl should make ec.pem"
run_openssl x509 -in "$ca" -outform DER -out ca.der

n=0
# same <cert> <x509 options...>
same() {
    c="$1"; shift
    n=$((n + 1))
    "$OPENSSL_BIN" x509 -in "$c" "$@" > "o$n.out" 2>/dev/null
    oe=$?
    run_clu x509 -in "$c" "$@"
    assert_eq "$LAST_EXIT" "$oe" "x509 $* on $c: the exit should be openssl's"
    cmp -s "o$n.out" "$LAST_STDOUT" ||
        fail "x509 $* on $c differs from openssl: $(diff "o$n.out" "$LAST_STDOUT" | head -10 | tr '\n' ' ')"
}

for c in "$ca" ec.pem; do
    same "$c" -noout -serial
    same "$c" -noout -subject -issuer
    same "$c" -noout -issuer -serial -subject -serial -noout
    same "$c" -noout -dates
    same "$c" -noout -enddate -startdate -dateopt iso_8601
    same "$c" -noout -startdate -dateopt RFC_822
    same "$c" -noout -fingerprint
    same "$c" -noout -fingerprint -sha256
    same "$c" -noout -fingerprint -SHA512 -serial
    same "$c" -noout -pubkey
    same "$c" -noout -modulus
    same "$c" -noout -subject -nameopt utf8,sep_multiline,space_eq,lname,align
    same "$c" -noout -subject -nameopt utf8,multiline -issuer -nameopt oneline
    same "$c" -noout -text -certopt no_pubkey,no_sigdump
    same "$c" -noout -text -certopt ca_default
    same "$c" -noout -text -certopt no_header,no_version,no_serial,no_signame,no_validity,no_subject,no_issuer
    same "$c" -noout -text -certopt no_extensions -certopt -no_extensions,no_aux,no_attributes
    same "$c" -noout -text -certopt ext_error
    same "$c" -noout -text -certopt ext_dump
    same "$c" -noout -text -certopt ext_dump,ext_default
    same "$c" -noout -text -certopt no_pubkey,compatible
    same "$c" -noout -checkend 0
    same "$c" -noout -checkend 3153600000
    same "$c" -serial -checkend 60
    same "$c"
    same "$c" -outform DER
    same "$c" -serial -subject -text
done
same ca.der -noout -subject -inform DER
same ca.der -noout -subject

# Errors
same "$ca" -noout -dateopt bogus
same "$ca" -noout -certopt bogus
same "$ca" -noout -checkend soon
same "$ca" -noout -fingerprint -nosuchdigest

# -out receives the printed fields and the certificate
"$OPENSSL_BIN" x509 -in "$ca" -serial -subject -out o.pem
run_clu x509 -in "$ca" -serial -subject -out c.pem
assert_exit_zero "$LAST_EXIT" "x509 -out should work"
[ -s "$LAST_STDOUT" ] && fail "nothing should go to stdout with -out"
cmp -s o.pem c.pem || fail "x509 -out differs from openssl's"

# stdin when -in is omitted
run_clu_stdin() { "$MBEDTLS_CLU_BIN" x509 "$@"; }
assert_eq "$(run_clu_stdin -noout -serial < "$ca")" "$("$OPENSSL_BIN" x509 -noout -serial < "$ca")" \
    "x509 should read stdin without -in"
