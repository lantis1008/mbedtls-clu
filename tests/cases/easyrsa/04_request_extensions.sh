. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# EasyRSA's request extensions: gen-req --subject-alt-name writes them with
# req_extensions, and sign-req --copy-ext copies them with copy_extensions.
# sign-req server, run apart from gen-req, reads the request's SAN back from
# req -text, falling back to DNS:<CN> if it finds none.
# The requests and certificates must carry the extensions openssl's do.
# --force-safe-ssl: without it, EasyRSA hands mbedtls (or LibreSSL) a config
# expanded before sign-req adds copy_extensions (GARGOYLE_FIXES.md)
steps="init-pki|build-ca nopass|--subject-alt-name=DNS:alice.example.com,IP:192.0.2.7 gen-req alice nopass|--force-safe-ssl --copy-ext sign-req client alice|--subject-alt-name=DNS:www.example.com gen-req web nopass|--subject-alt-name=DNS:www.example.com sign-req server web|--subject-alt-name=DNS:mail.example.com,DNS:smtp.example.com gen-req mail nopass|sign-req server mail"
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    IFS='|'
    for step in $steps; do
        unset IFS
        easyrsa_steps "$tool" "$step"
        IFS='|'
    done
    unset IFS
done
IFS='|'
# shellcheck disable=SC2086
set -- $steps
unset IFS
easyrsa_assert_steps "$@"

for name in alice web mail; do
    openssl_out req -in "ossl/keys/reqs/$name.req" -noout -text | sed -n '/Attributes:/,/Signature Algorithm/p' > "ossl.$name.reqexts"
    openssl_out req -in "clu/keys/reqs/$name.req" -noout -text | sed -n '/Attributes:/,/Signature Algorithm/p' > "clu.$name.reqexts"
    cmp -s "ossl.$name.reqexts" "clu.$name.reqexts" ||
        fail "$name's request extensions differ from openssl's: $(diff "ossl.$name.reqexts" "clu.$name.reqexts" | tr '\n' ' ')"
    easyrsa_cert_exts "ossl/keys/issued/$name.crt" > "ossl.$name.exts"
    easyrsa_cert_exts "clu/keys/issued/$name.crt" > "clu.$name.exts"
    cmp -s "ossl.$name.exts" "clu.$name.exts" ||
        fail "$name's certificate extensions differ from openssl's: $(diff "ossl.$name.exts" "clu.$name.exts" | tr '\n' ' ')"
done
grep -q 'DNS:alice.example.com, IP Address:192.0.2.7' ossl.alice.exts || fail "openssl should have copied alice's subjectAltName"
grep -q 'DNS:www.example.com' ossl.web.exts || fail "openssl's web certificate should have its subjectAltName"
grep -q 'DNS:mail.example.com, DNS:smtp.example.com' ossl.mail.exts || fail "openssl's mail certificate should have the request's subjectAltName"
