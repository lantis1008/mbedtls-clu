. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# A subject from the config's distinguished_name section must be openssl
# -batch's: fields in the section's order, each from <field>_value or
# <field>_default, string types and size limits as openssl's, and prompt = no
key="$FIXTURES/keys/rsa2048.key.pem"
n=0

# same_dn ok|fail <description> <config lines...>: openssl gives the expected
# exit, and we agree with it on exit and DER
same_dn() {
    expect="$1"; what="$2"; shift 2
    n=$((n + 1))
    printf '%s\n' "$@" > "dn$n.cnf"
    "$OPENSSL_BIN" req -new -batch -utf8 -key "$key" -config "dn$n.cnf" -out "o$n.csr" > /dev/null 2>&1
    oe=$?
    case "$expect.$oe" in ok.0|fail.[1-9]*) ;; *) fail "$what: openssl should $expect (exit $oe)" ;; esac
    run_clu req -new -utf8 -key "$key" -config "dn$n.cnf" -out "c$n.csr"
    if [ "$oe" -ne 0 ]; then
        assert_exit_nonzero "$LAST_EXIT" "$what: openssl fails, so should we"
        return
    fi
    assert_exit_zero "$LAST_EXIT" "$what: openssl succeeds, so should we"
    o=$(openssl_out req -in "o$n.csr" -noout -subject -nameopt show_type,dump_all,sep_comma_plus)
    c=$(openssl_out req -in "c$n.csr" -noout -subject -nameopt show_type,dump_all,sep_comma_plus)
    assert_eq "$c" "$o" "$what: the subject should match openssl's"
}
same_dn ok "section order, repeated types, _value over _default, unknown and missing fields skipped" '[req]' 'distinguished_name = dn' '[dn]' \
    'countryName = C' 'countryName_default = GB' 'organizationalUnitName = OU' \
    '0.organizationName = O' '0.organizationName_default = Org0' '1.organizationName = O' '1.organizationName_default = Org1' \
    'commonName = CN' 'commonName_default = cn' 'commonName_value = val' 'bogusName = x' 'bogusName_default = b' \
    'emailAddress = E' 'emailAddress_default = a@b.c' 'L = L' 'L_default = short'
same_dn ok "string types" '[req]' 'distinguished_name = dn' '[dn]' 'C = x' 'C_default = GB' 'serialNumber = x' 'serialNumber_default = 5' \
    'DC = x' 'DC_default = org' 'emailAddress = x' 'emailAddress_default = a@b' 'CN = x' 'CN_default = c' \
    'title = x' 'title_default = Dr' 'givenName = x' 'givenName_default = Ann' 'dnQualifier = x' 'dnQualifier_default = q'
same_dn ok "_default from the default section" 'CN_default = fromdefault' '[req]' 'distinguished_name = dn' '[dn]' 'CN = x'
same_dn ok "_value '.' skips the field; a '.' default is kept" '[req]' 'distinguished_name = dn' '[dn]' 'commonName = x' 'commonName_default = .' 'O = x' 'O_value = .'
same_dn ok "names are case-sensitive" '[req]' 'distinguished_name = dn' '[dn]' 'commonname = x' 'commonname_default = lc' 'CN = y' 'CN_default = up'
same_dn ok "special characters and quoting" '[req]' 'distinguished_name = dn' '[dn]' 'O = x' 'O_default = "Acme, Inc. +=\\"<>;#"' 'OU = x' "OU_default = 'it\\'s' \"a\"\"b\" \\\\" 'CN = x' 'CN_default =  lead'
same_dn ok "UTF-8" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' 'CN_default = Ünïcode €'
same_dn ok "a field repeated in the section" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' 'CN_default = a' 'CN = y'
same_dn ok "64 characters fit CN" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' "CN_default = $(printf '%064d' 0)"
same_dn ok "64 UTF-8 characters fit CN" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' "CN_default = $(printf '%063d' 0)é"
same_dn fail "65 characters don't" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' "CN_default = $(printf '%065d' 0)"
same_dn fail "C is two characters" '[req]' 'distinguished_name = dn' '[dn]' 'C = x' 'C_default = GBR' 'CN = x' 'CN_default = c'
same_dn fail "C is two characters" '[req]' 'distinguished_name = dn' '[dn]' 'C = x' 'C_default = G' 'CN = x' 'CN_default = c'
same_dn fail "serialNumber is a PrintableString" '[req]' 'distinguished_name = dn' '[dn]' 'serialNumber = x' 'serialNumber_default = a_b' 'CN = x' 'CN_default = c'
same_dn ok "serialNumber is a PrintableString" '[req]' 'distinguished_name = dn' '[dn]' 'serialNumber = x' "serialNumber_default = A-1 (x)'+,./:=?" 'CN = x' 'CN_default = c'
same_dn fail "emailAddress is ASCII" '[req]' 'distinguished_name = dn' '[dn]' 'emailAddress = x' 'emailAddress_default = é@x' 'CN = x' 'CN_default = c'
same_dn fail "_max" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' 'CN_default = abc' 'CN_max = 2'
same_dn ok "_max" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' 'CN_default = ab' 'CN_max = 2'
same_dn fail "_min" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x' 'CN_default = ab' 'CN_min = 3'
same_dn fail "no fields" '[req]' 'distinguished_name = dn' '[dn]' 'CN = x'
same_dn ok "prompt = no" '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'C = GB' '0.O = One' '1.O = Two' 'CN = pn' 'street = High St' 'UID = u'
same_dn fail "prompt = no, empty value" '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'CN = pn' 'O ='
same_dn ok "prompt = no, empty value without a limit" '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'CN = pn' 'street ='
same_dn fail "prompt = no, unknown type" '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'CN = pn' 'bogus = x'
same_dn fail "prompt = no, too long" '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'CN = pn' 'C = GBR'

# Errors say which field
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' 'C = x' 'C_default = GBR' > long.cnf
run_clu req -new -key "$key" -config long.cnf -out long.csr
assert_contains "$LAST_STDERR" "C in \[dn\]: string too long" "the field and reason should be reported"

# -subj replaces the config's subject
run_clu req -new -key "$key" -config dn1.cnf -subj "/CN=subj" -out subj.csr
assert_eq "$(openssl_out req -in subj.csr -noout -subject)" "subject=CN=subj" "-subj should win over the config"

# A "+" field joins the previous RDN in openssl; we warn and write it alone
printf '%s\n' '[req]' 'distinguished_name = dn' 'prompt = no' '[dn]' 'CN = pn' '+serialNumber = 7' > plus.cnf
run_clu req -new -key "$key" -config plus.cnf -out plus.csr
assert_exit_zero "$LAST_EXIT" "a multi-valued RDN should still be written"
assert_contains "$LAST_STDERR" "Multi-valued RDN" "splitting it should be warned about"
assert_eq "$(openssl_out req -in plus.csr -noout -subject)" "subject=CN=pn, serialNumber=7" "both values should be kept"
