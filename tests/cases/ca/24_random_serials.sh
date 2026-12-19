. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# Random serials (ca with no serial file, req -x509 with no -set_serial)
# are positive and at most 20 octets: 159 random bits, as openssl. They
# used to be 160 bits, so half of them encoded as 21 octets
grep -v '^serial' ca.cnf > noserial.cnf
# The encoded length of the second INTEGER (the first is the version)
octets() { openssl_out asn1parse -in "$1" | awk '/prim: INTEGER/ && ++n == 2 { sub(/.*l= */, ""); print $1 + 0; exit }'; }
i=0
while [ $i -lt 16 ]; do
    run_clu ca -config noserial.cnf -in "$FIXTURES/csr/rsa2048.csr.pem" -out ca$i.pem
    assert_exit_zero "$LAST_EXIT" "ca with no serial file should sign"
    run_clu req -new -x509 -key "$FIXTURES/keys/rsa2048.key.pem" -subj /CN=x -sha256 -config /dev/null -out req$i.pem
    assert_exit_zero "$LAST_EXIT" "req -x509 should sign"
    for c in ca$i.pem req$i.pem; do
        n=$(octets "$c")
        [ "$n" -le 20 ] || fail "$c has a $n octet serial"
        case "$(openssl_out x509 -in "$c" -noout -serial)" in serial=-*) fail "$c has a negative serial" ;; esac
    done
    i=$((i + 1))
done
