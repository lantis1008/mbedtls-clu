. "$TESTS_DIR/lib/framework.sh"
case_workdir_init
unset OPENSSL_CONF MBEDTLS_CONF

# req -subject must print exactly what openssl prints, for every -nameopt
key="$FIXTURES/keys/rsa2048.key.pem"
TAB=$(printf '\t')

# mk <name> <string_mask> <subj>: a CSR made by openssl, so the name is exact
mk() {
    printf '%s\n' 'oid_section = oids' '[req]' 'distinguished_name = dn' "string_mask = $2" \
        '[dn]' '[oids]' 'testAttr = 1.2.3.4' > "$1.cnf"
    run_openssl req -new -key "$key" -utf8 -config "$1.cnf" -subj "$3" -out "$1.csr"
    assert_exit_zero "$LAST_EXIT" "openssl should make $1.csr"
}
# RFC 2253 specials at the start, middle and end of values, and a control character
mk specials utf8only "/C=GB/OU=,lead/OU=trail,/OU=a,b/OU=\\+plus/OU=x\"y/OU=back\\\\slash/OU=<a>;b/OU=#hash/OU=mid#/OU= lead/OU=trail /OU=a  b/OU==eq/OU=#/OU=,/OU= /OU=!\$%&*()@[]^_{|}~'\`?:-./OU=tab${TAB}in/CN=x"
# UTF-8 of 2, 3 and 4 bytes
mk utf8 utf8only "/CN=$(printf 'caf\303\251 \342\202\254 \360\237\230\200')/O=$(printf '\303\251')"
# T61String, BMPString, PrintableString and IA5String
mk types default "/CN=$(printf 'caf\303\251')/O=$(printf '\342\202\254')/OU=plain/emailAddress=a@b.c"
# Attribute names, a multi-valued RDN and an attribute openssl doesn't know
mk attrs utf8only "/DC=org/DC=example/UID=u1/street=1 High St/title=Dr/SN=Smith/GN=Ann/serialNumber=42+CN=multi+OU=val/postalCode=AB1/description=d/businessCategory=b/x500UniqueIdentifier=q/dnQualifier=z/pseudonym=p/initials=I/generationQualifier=III/name=nm/organizationIdentifier=oi/jurisdictionC=GB/jurisdictionST=S/jurisdictionL=L/role=r/unstructuredName=un/testAttr=odd, value+O=x"

# Presets, the options EasyRSA uses, and every modifier
NAMEOPTS='|utf8|oneline|multiline|utf8,multiline|sep_multiline|RFC2253|compat|ca_default|oneline,dn_rev|sep_comma_plus|sep_semi_plus_space|esc_2253|esc_2254|esc_ctrl|esc_msb|use_quote|esc_2253,use_quote|lname|sname,space_eq|oid|nofname|align|lname,align,sep_multiline|oneline,-esc_msb|show_type|dump_all|dump_all,dump_der|ignore_type|dump_nostr|dump_nostr,dump_der|dump_unknown|RFC2253,-dump_unknown|multiline,utf8|-utf8|compat,utf8'

for csr in specials attrs utf8 types; do
    IFS='|'
    for opt in $NAMEOPTS; do
        unset IFS
        if [ -n "$opt" ]; then set -- -nameopt "$opt"; else set --; fi
        OPENSSL_CONF=/dev/null "$OPENSSL_BIN" req -in "$csr.csr" -noout -subject "$@" > ossl.txt 2>&1
        run_clu req -in "$csr.csr" -noout -subject "$@"
        assert_exit_zero "$LAST_EXIT" "req -subject -nameopt '$opt' on $csr should exit 0"
        cmp -s ossl.txt "$LAST_STDOUT" ||
            fail "$csr.csr with -nameopt '$opt' differs from openssl: $(diff ossl.txt "$LAST_STDOUT" | tr '\n' ' ')"
        IFS='|'
    done
    unset IFS
done

# Repeated -nameopt options build on each other
OPENSSL_CONF=/dev/null "$OPENSSL_BIN" req -in specials.csr -noout -subject -nameopt sname -nameopt space_eq > ossl.txt
run_clu req -in specials.csr -noout -subject -nameopt sname -nameopt space_eq
assert_files_equal ossl.txt "$LAST_STDOUT" "repeated -nameopt should accumulate as in openssl"

# The subject goes to the output, ahead of the request or certificate
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > plain.cnf
for mode in -new -x509; do
    run_openssl req $mode -key "$key" -subj "/C=GB/O=Org/CN=gen" -config plain.cnf -subject -nameopt oneline -out ossl.pem
    run_clu req $mode -key "$key" -subj "/C=GB/O=Org/CN=gen" -config plain.cnf -subject -nameopt oneline -out clu.pem
    assert_exit_zero "$LAST_EXIT" "req $mode -subject should exit 0"
    assert_eq "$(head -1 clu.pem)" "$(head -1 ossl.pem)" "req $mode -subject should lead the -out file"
done
run_clu req -in specials.csr -subject
assert_eq "$(sed -n 2p "$LAST_STDOUT")" "-----BEGIN CERTIFICATE REQUEST-----" "the request should follow the subject"

# An unknown option is an error
run_clu req -in specials.csr -noout -subject -nameopt bogus
assert_exit_nonzero "$LAST_EXIT" "an unknown -nameopt should fail"
assert_contains "$LAST_STDERR" "bogus" "the bad -nameopt should be named"
