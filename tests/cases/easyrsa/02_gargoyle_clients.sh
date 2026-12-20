. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
. "$TESTS_DIR/lib/easyrsa.sh"

# Gargoyle's client changes (openvpn.sh): each runs in a fresh EasyRSA tree
# seeded with the PKI files it keeps, then keeps the files EasyRSA changed.
# Add two clients, revoke one, then regenerate the CRL, with each tool
for tool in ossl clu; do
    if [ "$tool" = ossl ]; then bin="$OPENSSL_BIN"; else bin="$MBEDTLS_CLU_BIN"; fi
    easyrsa_init "$tool" "$bin"
    gargoyle_server "$tool"
    for client in alice bob; do
        gargoyle_fresh "$tool"
        easyrsa_steps "$tool" "build-client-full $client nopass" gen-crl
        mv "$WORKDIR/$tool.gen-crl.exit" "$WORKDIR/$tool.gen-crl-$client.exit"
        mv "$WORKDIR/$tool.gen-crl.stderr" "$WORKDIR/$tool.gen-crl-$client.stderr"
        gargoyle_keep "$tool"
    done
    gargoyle_fresh "$tool" alice
    easyrsa_steps "$tool" "revoke alice" gen-crl
    gargoyle_keep "$tool"
    cp "$WORKDIR/$tool/state/crl.pem" "$WORKDIR/$tool.revoked-crl.pem"
    gargoyle_fresh "$tool"
    easyrsa_steps "$tool" gen-crl
    gargoyle_keep "$tool"
done
easyrsa_assert_steps init-pki gen-dh "build-ca nopass" "build-server-full server nopass" \
    "build-client-full alice nopass" gen-crl-alice "build-client-full bob nopass" gen-crl-bob \
    "revoke alice" gen-crl

LAST_CMD_DESC="Gargoyle client changes"
s="clu/state"

# The database matches openssl's, but for dates: serials, status, DNs
db() { awk -F'\t' '{ print $1 "\t" $4 "\t" $5 "\t" $6 }' "$1/state/index.txt"; }
db ossl > ossl.db
db clu > clu.db
grep -q "^R	02	unknown	/C=??/ST=UnknownProvince/L=UnknownCity/O=UnknownOrg/OU=UnknownOrgUnit/CN=alice/emailAddress=gargoyle@example.com$" ossl.db ||
    fail "openssl's database should have alice revoked: $(cat ossl.db)"
cmp -s ossl.db clu.db || fail "index.txt differs from openssl's: $(diff ossl.db clu.db | tr '\n' ' ')"
assert_eq "$(cat "$s/serial")" "$(cat ossl/state/serial)" "the next serial should match openssl's"
assert_eq "$(cat "$s/index.txt.attr")" "$(cat ossl/state/index.txt.attr)" "index.txt.attr should match openssl's"

# Client certificates are usable, with the extensions openssl's have
for client in alice bob; do
    run_openssl verify -CAfile "$s/ca.crt" "$s/clients/$client.crt"
    assert_exit_zero "$LAST_EXIT" "$client's certificate should verify against the CA"
    easyrsa_cert_exts "ossl/state/clients/$client.crt" > "ossl.$client.exts"
    easyrsa_cert_exts "$s/clients/$client.crt" > "clu.$client.exts"
    grep -q 'TLS Web Client Authentication' "ossl.$client.exts" || fail "openssl's $client certificate should be for clients"
    cmp -s "ossl.$client.exts" "clu.$client.exts" ||
        fail "$client's extensions differ from openssl's: $(diff "ossl.$client.exts" "clu.$client.exts" | tr '\n' ' ')"
done

# Both CRLs (after the revoke, and regenerated) revoke alice and only alice
for crl in clu.revoked-crl.pem "$s/crl.pem"; do
    run_openssl crl -in "$crl" -CAfile "$s/ca.crt" -noout
    assert_exit_zero "$LAST_EXIT" "$crl should verify against the CA"
    assert_eq "$(openssl_out crl -in "$crl" -noout -text | sed -n 's/^ *Serial Number: *//p' | tr '\n' ' ')" "02 " \
        "$crl should revoke alice (serial 02) only"
done
# Laid out as openssl's: crl_ext's AKI, v2. Each tool has its own CA key, so
# key identifiers, serials, dates and signatures are masked
crl_shape() {
    openssl_out crl -in "$1" -noout -text | sed -n '/Signature Value/q;p' |
        sed -E 's/(keyid:|serial:|Date: |Update: ).*/\1<x>/'
}
assert_eq "$(crl_shape "$s/crl.pem")" "$(crl_shape ossl/state/crl.pem)" "the CRL should be laid out as openssl's"
cat "$s/ca.crt" "$s/crl.pem" > chain-crl.pem
run_openssl verify -crl_check -CAfile chain-crl.pem "$s/clients/alice.crt"
assert_exit_nonzero "$LAST_EXIT" "alice should fail a CRL check"
run_openssl verify -crl_check -CAfile chain-crl.pem "$s/clients/bob.crt"
assert_exit_zero "$LAST_EXIT" "bob should pass a CRL check"

# Gargoyle reads the CRL's next update with crl -nextupdate: openvpn.sh's
# openssl branch (GARGOYLE_FIXES.md fix 2) needs openssl's output
run_openssl crl -in "$s/crl.pem" -noout -nextupdate
cp "$LAST_STDOUT" ossl.nextupdate
run_clu crl -in "$s/crl.pem" -noout -nextupdate
assert_exit_zero "$LAST_EXIT" "crl -nextupdate should work"
assert_files_equal "$LAST_STDOUT" ossl.nextupdate "crl -nextupdate should print what openssl does"
