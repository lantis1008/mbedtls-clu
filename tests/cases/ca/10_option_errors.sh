. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
ca_db_init

csr="$FIXTURES/csr/rsa2048.csr.pem"
sign="-config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -md sha256"

# Option errors: one-line reason on stderr, nothing on stdout, non-zero exit,
# and the CA database left untouched
check() {
    expect="$1"; shift
    run_clu ca "$@"
    assert_exit_nonzero "$LAST_EXIT" "ca $* should fail"
    assert_empty_file "$LAST_STDOUT" "ca $* should print nothing on stdout"
    assert_contains "$LAST_STDERR" "$expect" "ca $* should explain why"
    [ ! -e out.pem ] || fail "ca $* should not write output"
    [ "$(cat serial)" = "1000" ] || fail "ca $* should not advance the serial"
    [ ! -s index.txt ] || fail "ca $* should not touch the database"
}
check "Unknown option: -bogus"           $sign -bogus -in "$csr" -out out.pem -days 30
check "Invalid format"                   $sign -inform XML -in "$csr" -out out.pem -days 30
check "-policy is not supported"         $sign -policy p -in "$csr" -out out.pem -days 30
check "-name is not supported"           $sign -name n -in "$csr" -out out.pem -days 30
check "-crl_reason is not supported"     $sign -crl_reason keyCompromise -revoke x.pem
check "-in or as an argument, not both"  $sign -in "$csr" -out out.pem -days 30 "$csr"
check "Extra argument"                   $sign -out out.pem -days 30 "$csr" "$csr"
check "-gencrl and -revoke cannot"       $sign -gencrl -revoke x.pem -out out.pem
check "-days or -startdate/-enddate"     $sign -in "$csr" -out out.pem -days 30 -startdate 260101000000Z -enddate 270101000000Z
check "Invalid -startdate"               $sign -in "$csr" -out out.pem -startdate 2601 -enddate 270101000000Z
check "Invalid digest: sha999"           -config ca.cnf -keyfile ca.key.pem -cert ca.cert.pem -md sha999 -in "$csr" -out out.pem -days 30

# The certificate request may be given as a trailing argument
run_clu ca $sign -out out.pem -days 30 "$csr"
assert_exit_zero "$LAST_EXIT" "ca with a positional certreq should exit 0"
assert_verify_ok out.pem ca.cert.pem "the positional certreq should be signed"

run_clu ca -help
assert_exit_zero "$LAST_EXIT" "ca -help should exit 0"
assert_contains "$LAST_STDOUT" "usage: ca" "-help should print usage on stdout"
