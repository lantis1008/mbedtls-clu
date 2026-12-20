. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# subjectAltName written by req -x509 must match openssl's, value for value
key="$FIXTURES/keys/rsa2048.key.pem"

# write_cnf <name> <lines after the extension section header...>
write_cnf() {
    name="$1"; shift
    printf '%s\n' '[req]' 'distinguished_name = dn' 'default_md = sha256' \
        "x509_extensions = $name" '[dn]' "[$name]" "$@" > "$name.cnf"
}

# DER layout of the SAN value: tags and lengths
san_der() {
    off=$(openssl_out asn1parse -in "$1" | grep -A2 'Subject Alternative Name' | sed -n 's/^ *\([0-9]*\):.*OCTET STRING.*/\1/p')
    openssl_out asn1parse -in "$1" -strparse "$off"
}

# same_san <name> <lines...>
same_san() {
    name="$1"; shift
    # openssl adds an SKI by default (KNOWN_DIFFERENCES.md)
    write_cnf "$name" 'subjectKeyIdentifier = hash' "$@"
    run_openssl req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -out "$name.ossl.pem"
    assert_exit_zero "$LAST_EXIT" "openssl req -x509 should work with [$name]"
    run_clu req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -out "$name.clu.pem"
    assert_exit_zero "$LAST_EXIT" "req -x509 should work with [$name]"
    ext_summary "$name.ossl.pem" > "$name.ossl.txt"
    ext_summary "$name.clu.pem" > "$name.clu.txt"
    cmp -s "$name.ossl.txt" "$name.clu.txt" ||
        fail "[$name] extensions differ from openssl's: $(diff "$name.ossl.txt" "$name.clu.txt" | tr '\n' ' ')"
    san_der "$name.ossl.pem" > "$name.ossl.der.txt"
    san_der "$name.clu.pem" > "$name.clu.der.txt"
    [ -s "$name.clu.der.txt" ] || fail "[$name] should have a subjectAltName"
    assert_files_equal "$name.ossl.der.txt" "$name.clu.der.txt" "[$name] SAN encoding should match openssl's"
}

# EasyRSA's default server SANs, on their own
same_san dns 'subjectAltName = DNS:server.example.com'
same_san ip 'subjectAltName = IP:192.0.2.10'

# Every supported type, critical, inline
same_san inline \
    'basicConstraints = CA:FALSE' \
    'subjectAltName = critical, DNS:www.example.com, IP:192.0.2.1, IP:2001:db8::1, email:a@example.com, URI:https://example.com/x, RID:1.2.3.4, DNS:*.example.com'

# @section: keys name the type, and a repeated key counts once, at its last place
same_san section \
    'subjectAltName = @alt' \
    '[alt]' \
    'DNS.1 = one.example.com' \
    'DNS.2 = two.example.com' \
    'IP.1 = 10.0.0.1' \
    'email = x@example.com' \
    'DNS.1 = again.example.com'

# Bad values are rejected, as openssl does
# bad_san <name> <lines...>
bad_san() {
    name="$1"; shift
    write_cnf "$name" "$@"
    run_openssl req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -out "$name.ossl.pem"
    assert_exit_nonzero "$LAST_EXIT" "openssl should reject [$name]"
    run_clu req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -out "$name.clu.pem"
    assert_exit_nonzero "$LAST_EXIT" "req should reject [$name]"
    assert_contains "$LAST_STDERR" "Error in extension" "[$name] should be reported"
    [ ! -e "$name.clu.pem" ] || fail "req should not write a certificate for [$name]"
}
bad_san bad_ip 'subjectAltName = IP:300.1.1.1'
bad_san bad_type 'subjectAltName = FOO:bar'
bad_san no_colon 'subjectAltName = www.example.com'
bad_san empty_dns 'subjectAltName = DNS:'
bad_san bad_rid 'subjectAltName = RID:not.an.oid'
bad_san no_section 'subjectAltName = @nowhere'

# openssl writes these; we refuse them rather than write something else
# refused <name> <lines...>
refused() {
    name="$1"; shift
    write_cnf "$name" "$@"
    run_clu req -x509 -new -key "$key" -config "$name.cnf" -subj "/CN=$name" -out "$name.clu.pem"
    assert_exit_nonzero "$LAST_EXIT" "req should refuse [$name]"
    assert_contains "$LAST_STDERR" "unsupported" "[$name] should be reported as unsupported"
}
refused copy 'subjectAltName = email:copy'
refused dirname 'subjectAltName = dirName:dir_sect' '[dir_sect]' 'CN = x'
refused othername 'subjectAltName = otherName:1.2.3.4;UTF8:x'
