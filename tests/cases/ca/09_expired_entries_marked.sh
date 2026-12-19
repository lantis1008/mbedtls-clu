. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

# Any database rewrite re-checks every entry's expiry. Seed past and future
# dates in both UTCTime (YYMMDDHHMMSSZ) and GeneralizedTime (YYYYMMDDHHMMSSZ).
printf 'V\t200101000000Z\t\t01\tunknown\t/CN=expired-utctime\n' >> index.txt
printf 'V\t20200101000000Z\t\t02\tunknown\t/CN=expired-generalized\n' >> index.txt
printf 'V\t491231235959Z\t\t03\tunknown\t/CN=valid-utctime-2049\n' >> index.txt
printf 'V\t20991231235959Z\t\t04\tunknown\t/CN=valid-generalized\n' >> index.txt

run_clu ca -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem \
    -in "$FIXTURES/csr/rsa2048.csr.pem" -out signed.pem -days 365 -md sha256
assert_exit_zero "$LAST_EXIT" "ca signing should exit 0"

serial_status() {
    awk -F '\t' -v s="$1" '$4 == s { print $1 }' index.txt
}

assert_eq "$(serial_status 01)" "E" "past UTCTime entry should be marked expired"
assert_eq "$(serial_status 02)" "E" "past GeneralizedTime entry should be marked expired"
assert_eq "$(serial_status 03)" "V" "2049 UTCTime entry should stay valid"
assert_eq "$(serial_status 04)" "V" "future GeneralizedTime entry should stay valid"
assert_eq "$(serial_status 1000)" "V" "newly issued cert should be valid"
