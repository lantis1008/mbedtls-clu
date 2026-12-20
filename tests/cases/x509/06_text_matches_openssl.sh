. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# x509 -text must print exactly what openssl prints. Certificates are made by
# openssl, to cover keys, serials, dates and extensions we don't write
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf

# cert <name> <key> <x509 options...>: a self-signed certificate
cert() {
    name="$1"; key="$2"; shift 2
    run_openssl req -x509 -new -key "$key" -config "$name.cnf" -subj "/C=GB/O=Text Tests/CN=$name" -out "$name.pem" "$@"
    assert_exit_zero "$LAST_EXIT" "openssl should make $name.pem"
}
# exts <name> <extension lines...>: a config whose [v3] section holds them
exts() {
    name="$1"; shift
    printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = v3' '[dn]' '[v3]' "$@" > "$name.cnf"
}
# same_text <cert> [x509 options...]
same_text() {
    c="$1"; shift
    "$OPENSSL_BIN" x509 -in "$c" -noout -text "$@" > ossl.txt 2>&1
    run_clu x509 -in "$c" -noout -text "$@"
    assert_exit_zero "$LAST_EXIT" "x509 -text should read $c"
    cmp -s ossl.txt "$LAST_STDOUT" ||
        fail "x509 -text $* on $c differs from openssl: $(diff ossl.txt "$LAST_STDOUT" | head -20 | tr '\n' ' ')"
}

rsa="$FIXTURES/keys/rsa2048.key.pem"

# Keys: EC curves, RSA sizes and exponent, and digests
for curve in prime256v1 secp384r1 secp521r1 secp256k1 brainpoolP256r1; do
    run_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:$curve -out "$curve.key"
    exts "ec_$curve" 'basicConstraints = CA:FALSE'
    cert "ec_$curve" "$curve.key" -sha384
    same_text "ec_$curve.pem"
done
run_openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -pkeyopt rsa_keygen_pubexp:3 -out e3.key
for md in sha1 sha256 sha512; do
    exts "rsa_$md" 'subjectKeyIdentifier = hash'
    cert "rsa_$md" e3.key -$md
    same_text "rsa_$md.pem"
done

# Serials either side of openssl's switch from decimal to hex, and negative ones
for serial in 0 1 127 128 255 256 9223372036854775807 9223372036854775808 18446744073709551615 -1 -5 -9223372036854775808 0x0102030405060708090a0b0c0d0e0f1011121314; do
    exts "serial" 'basicConstraints = CA:FALSE'
    cert "serial" "$rsa" -set_serial "$serial"
    same_text serial.pem
done

# Dates: two-digit days, and a GeneralizedTime past 2049
exts dates 'basicConstraints = CA:FALSE'
cert dates "$rsa" -not_before 20260105030405Z -not_after 20550709101112Z
same_text dates.pem

# Every extension form we decode, critical or not
exts bc 'basicConstraints = critical, CA:TRUE, pathlen:3'
cert bc "$rsa"
same_text bc.pem
exts ku 'keyUsage = critical, digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly, decipherOnly'
cert ku "$rsa"
same_text ku.pem
exts eku 'extendedKeyUsage = serverAuth, clientAuth, codeSigning, emailProtection, timeStamping, OCSPSigning, ipsecIKE, anyExtendedKeyUsage, msSmartcardLogin, 1.3.6.1.5.2.3.5, 1.2.3.4.5'
cert eku "$rsa"
same_text eku.pem
exts ns 'nsCertType = client, server, email, objsign, reserved, sslCA, emailCA, objCA' 'nsComment = "A comment, with punctuation"'
cert ns "$rsa"
same_text ns.pem
exts san 'subjectAltName = critical, DNS:a.example.com, IP:192.0.2.1, IP:2001:db8::1, email:a@example.com, URI:https://example.com/x, RID:1.2.3.4, RID:1.3.6.1.5.5.7.3.1, dirName:dir_sect' 'issuerAltName = DNS:issuer.example.com, email:ca@example.com' '[dir_sect]' 'C = GB' 'O = Dir Org' 'CN = dir'
cert san "$rsa"
same_text san.pem
exts aki 'subjectKeyIdentifier = hash' 'authorityKeyIdentifier = keyid:always, issuer:always'
cert aki "$rsa" -set_serial 0x80ff
same_text aki.pem
exts unknown 'subjectKeyIdentifier = hash' '1.2.3.4 = ASN1:UTF8String:hello' '1.2.3.5 = DER:00:01:7f:80:ff:0a:0d:41'
cert unknown "$rsa"
same_text unknown.pem
cert v1 "$rsa" -config plain.cnf
same_text v1.pem

# Names in the text follow -nameopt
for opt in oneline multiline compat RFC2253 "utf8,sep_multiline,lname" "sname,dn_rev"; do
    same_text san.pem -nameopt "$opt"
done

# EasyRSA reads the certificate type from these sections of -text
exts easyrsa 'basicConstraints = CA:FALSE' 'extendedKeyUsage = serverAuth,clientAuth' 'keyUsage = digitalSignature,keyEncipherment' 'subjectAltName = DNS:server'
cert easyrsa "$rsa"
run_clu x509 -in easyrsa.pem -noout -text
assert_eq "$(sed -n '/X509v3 Extended Key Usage:/{n;s/^ *//g;p;}' "$LAST_STDOUT")" \
    "TLS Web Server Authentication, TLS Web Client Authentication" "EasyRSA should find the EKU"
