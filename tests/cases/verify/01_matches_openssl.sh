. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# verify prints what openssl's does, error for error and in its order:
# stdout, stderr (less openssl's error stack) and the exit code
newkey() { openssl_out req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -subj "/CN=$1" -out "$1.csr"; }
sign() { openssl_out x509 -req -in "$1.csr" -CA "$2" -CAkey "$3" -set_serial "$4" -extfile ext.cnf -extensions "$5" -out "$6" $7; }
# corrupt <in.der> <out.der>: flip a bit near the end (the signature)
corrupt() {
    cp "$1" "$2"
    off=$(( $(wc -c < "$1") - 3 ))
    byte=$(od -An -tu1 -j "$off" -N1 "$1" | tr -d ' ')
    printf "\\$(printf '%03o' $(( byte ^ 1 )))" | dd of="$2" bs=1 seek="$off" conv=notrunc 2>/dev/null
}
cat > ext.cnf <<'EOF'
[ca]
basicConstraints = critical,CA:true
keyUsage = keyCertSign,cRLSign
[srv]
extendedKeyUsage = serverAuth
subjectAltName = DNS:www.example.com
[cli]
extendedKeyUsage = clientAuth
EOF
for n in leaf old rev inter il ilc il2 ss; do newkey $n; done
run_openssl ca -batch -notext -config ca.cnf -in leaf.csr -out leaf.pem
run_openssl ca -batch -notext -config ca.cnf -startdate 200101000000Z -enddate 210101000000Z -in old.csr -out old.pem
run_openssl ca -batch -notext -config ca.cnf -startdate 200101000000Z -enddate 210101000000Z -in rev.csr -out rev.pem
run_openssl ca -config ca.cnf -revoke rev.pem
run_openssl ca -config ca.cnf -gencrl -out crl.pem
assert_exit_zero "$LAST_EXIT" "openssl should write a CRL"
run_openssl ca -config ca.cnf -gencrl -crlsec 1 -out oldcrl.pem
sign inter ca.cert.pem ca.key.pem 77 ca int.pem "-days 30"
sign inter ca.cert.pem ca.key.pem 78 ca intold.pem "-not_before 20200101000000Z -not_after 20210101000000Z"
sign il int.pem inter.key 79 srv il.pem "-days 30"
sign ilc int.pem inter.key 80 cli ilc.pem "-days 30"
sign il2 intold.pem inter.key 81 srv il2.pem "-days 30"
openssl_out req -x509 -key ss.key -subj /CN=ss -not_before 20200101000000Z -not_after 20210101000000Z -out ss.pem
openssl_out req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=other -out other.pem
openssl_out x509 -in leaf.pem -outform DER -out leaf.der
corrupt leaf.der badsig.der
openssl_out crl -in crl.pem -outform DER -out crl.der
corrupt crl.der badcrl.der
openssl_out crl -in badcrl.der -inform DER -out badcrl.pem
cat ca.cert.pem int.pem > both.pem
cat ca.cert.pem crl.pem > cacrl.pem
[ -s il2.pem ] && [ -s badcrl.pem ] || fail "the fixtures should have been made"

same() {
    run_openssl verify "$@"
    grep -v ':error:' "$LAST_STDERR" > want.err
    cp "$LAST_STDOUT" want.out
    want_exit=$LAST_EXIT
    run_clu verify "$@"
    grep -v '^Calling ' "$LAST_STDERR" > got.err
    assert_eq "$LAST_EXIT" "$want_exit" "verify $* should exit as openssl"
    cmp -s "$LAST_STDOUT" want.out || fail "verify $* stdout differs from openssl: $(diff want.out "$LAST_STDOUT" | tr '\n' ' ')"
    cmp -s got.err want.err || fail "verify $* stderr differs from openssl: $(diff want.err got.err | tr '\n' ' ')"
}
# Chains: trusted, untrusted, missing issuers, self-signed, partial chains
same -CAfile ca.cert.pem leaf.pem
same -CAfile ca.cert.pem -show_chain ca.cert.pem
same -CAfile ca.cert.pem -untrusted int.pem -show_chain il.pem
same -CAfile both.pem -show_chain il.pem
same -trusted ca.cert.pem -trusted int.pem -show_chain il.pem
same -CAfile ca.cert.pem il.pem
same -untrusted int.pem il.pem
same -untrusted both.pem il.pem
same -CAfile int.pem il.pem
same -CAfile ca.cert.pem -CAfile int.pem il.pem
same -CAfile int.pem -partial_chain -show_chain il.pem
same -CAfile other.pem leaf.pem
same leaf.pem
same ss.pem
same -CAfile ss.pem ss.pem
same -CAfile ca.cert.pem -nameopt multiline -untrusted int.pem -show_chain il.pem
same -CAfile ca.cert.pem -nameopt multiline il.pem
# Signatures and times, from the top down
same -CAfile ca.cert.pem badsig.der
same -CAfile ca.cert.pem old.pem
same -CAfile ca.cert.pem -no_check_time old.pem
same -CAfile ca.cert.pem -untrusted intold.pem il2.pem
same -CAfile ca.cert.pem -attime 1500000000 leaf.pem
same -CAfile ca.cert.pem -untrusted int.pem -attime 4102444800 il.pem
# Revocation, from -CRLfile or -CAfile
same -CAfile ca.cert.pem -crl_check -CRLfile crl.pem leaf.pem
same -CAfile ca.cert.pem -crl_check -CRLfile crl.pem rev.pem
same -CAfile ca.cert.pem -crl_check leaf.pem
same -CAfile cacrl.pem -crl_check rev.pem
same -CAfile ca.cert.pem -untrusted int.pem -crl_check_all -CRLfile crl.pem il.pem
soon=$(( $(date +%s) + 60 ))
same -CAfile ca.cert.pem -crl_check -CRLfile oldcrl.pem -attime "$soon" leaf.pem
same -CAfile ca.cert.pem -crl_check -CRLfile oldcrl.pem -CRLfile crl.pem -attime "$soon" leaf.pem
same -CAfile ca.cert.pem -crl_check -CRLfile oldcrl.pem -no_check_time -attime "$soon" leaf.pem
same -CAfile ca.cert.pem -no_check_time -attime 4102444800 leaf.pem
same -CAfile ca.cert.pem -crl_check -CRLfile badcrl.pem leaf.pem
same -CAfile ca.cert.pem -crl_check -CRLfile crl.pem rev.pem old.pem leaf.pem
# Purposes and hostnames
same -CAfile ca.cert.pem -untrusted int.pem -purpose sslserver il.pem
same -CAfile ca.cert.pem -untrusted int.pem -purpose sslclient il.pem
same -CAfile ca.cert.pem -untrusted int.pem -purpose sslserver ilc.pem
same -CAfile ca.cert.pem -untrusted int.pem -purpose crlsign il.pem
same -CAfile ca.cert.pem -untrusted int.pem -verify_hostname www.example.com il.pem
same -CAfile ca.cert.pem -untrusted int.pem -verify_hostname other.com il.pem
# Several files, unreadable ones and option errors
same -CAfile ca.cert.pem leaf.pem nosuch.pem il.pem leaf.der
same -CAfile ca.cert.pem leaf.key
same -CAfile ca.cert.pem newcerts
same -CAfile ca.cert.pem -untrusted nosuch.pem leaf.pem
same -CAfile ca.cert.pem -untrusted leaf.key leaf.pem
same -CAfile ca.cert.pem -CRLfile nosuch.pem leaf.pem
same -trusted ca.cert.pem -CAfile ca.cert.pem leaf.pem
same -CAfile ca.cert.pem -attime soon leaf.pem
same -bogus

# stdin without a file
"$MBEDTLS_CLU_BIN" verify -CAfile ca.cert.pem < leaf.pem > got.out 2>/dev/null
assert_eq "$(cat got.out)" "stdin: OK" "verify should read stdin without a file"

run_clu verify -help
assert_exit_zero "$LAST_EXIT" "verify -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: verify" "-help should print usage on stdout"
