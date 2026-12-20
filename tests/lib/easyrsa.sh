# easyrsa.sh - helpers for tests/cases/easyrsa/, sourced after framework.sh.
# EasyRSA comes from tests/setup-easyrsa.sh, or EASYRSA_DIR (an easyrsa3 directory).

: "${EASYRSA_DIR:=$TESTS_DIR/host-easyrsa/src/easyrsa3}"

[ -x "$EASYRSA_DIR/easyrsa" ] || skip "EasyRSA not set up: run sh tests/setup-easyrsa.sh"

# EasyRSA sets OPENSSL_CONF itself
unset OPENSSL_CONF MBEDTLS_CONF

# easyrsa_init <dir> <ssl binary>: a copy of EasyRSA in <dir>, with the vars
# Gargoyle's openvpn.sh writes (fixed values for its random ones)
easyrsa_init() {
    dir="$WORKDIR/$1"
    case "$2" in
        /*) ssl="$2" ;;
        *) ssl=$(command -v "$2") || fail "no $2 on PATH" ;;
    esac
    mkdir -p "$dir"
    cp -r "$EASYRSA_DIR"/* "$dir"/
    cat > "$dir/vars" <<EOV
set_var EASYRSA_BATCH "yes"
set_var EASYRSA_SILENT "yes"
set_var EASYRSA_RAND_SN "no"
set_var EASYRSA_DN "org"
set_var EASYRSA_KEY_SIZE 1024
set_var EASYRSA_REQ_COUNTRY "??"
set_var EASYRSA_REQ_PROVINCE "UnknownProvince"
set_var EASYRSA_REQ_CITY "UnknownCity"
set_var EASYRSA_REQ_ORG "UnknownOrg"
set_var EASYRSA_REQ_OU "UnknownOrgUnit"
set_var EASYRSA_CA_EXPIRE 3650
set_var EASYRSA_CERT_EXPIRE 3650
set_var EASYRSA_REQ_EMAIL 'gargoyle@example.com'
set_var EASYRSA '$dir'
set_var EASYRSA_PKI '$dir/keys'
set_var EASYRSA_OPENSSL "$ssl"
EOV
}

# run_easyrsa <dir> <easyrsa args...>: sets LAST_EXIT, LAST_STDOUT, LAST_STDERR
run_easyrsa() {
    dir="$WORKDIR/$1"; shift
    LAST_CMD_DESC="easyrsa $* (in $dir)"
    LAST_STDOUT="$WORKDIR/easyrsa.stdout"
    LAST_STDERR="$WORKDIR/easyrsa.stderr"
    echo "+ (cd $dir && ./easyrsa $*)" >> "$WORKDIR/commands.log"
    (cd "$dir" && ./easyrsa "$@") >"$LAST_STDOUT" 2>"$LAST_STDERR"
    LAST_EXIT=$?
    return "$LAST_EXIT"
}

# easyrsa_cert_exts <cert>: the extensions block of -text, in order, with key
# ids and serials (which differ between any two runs) masked
easyrsa_cert_exts() {
    openssl_out x509 -in "$1" -noout -text |
        sed -n '/X509v3 extensions:/,/Signature Algorithm/p' |
        sed -e 's/\([0-9A-Fa-f][0-9A-Fa-f]:\)\{2,\}[0-9A-Fa-f][0-9A-Fa-f]/HEX/g' -e 's/serial:[0-9A-Fa-f]*$/serial:HEX/'
}

# easyrsa_steps <dir> <step>...: runs each step (a quoted "command args")
# in <dir>, keeping <dir>.<command>.exit and .stderr in WORKDIR. Exits are
# collected, not asserted, so both tools' runs can be compared afterwards
easyrsa_steps() {
    tool="$1"; shift
    for step in "$@"; do
        tag=$(echo "$step" | tr ' ' '_')
        # shellcheck disable=SC2086
        run_easyrsa "$tool" $step
        cp "$LAST_STDERR" "$WORKDIR/$tool.$tag.stderr"
        echo "$LAST_EXIT" > "$WORKDIR/$tool.$tag.exit"
    done
}

# easyrsa_assert_steps <step>...: each step exited 0 under openssl (ossl)
# and under mbedtls-clu (clu), and EasyRSA passed us no option we lack: an
# unknown one fails silently inside EasyRSA's command substitutions
easyrsa_assert_steps() {
    for step in "$@"; do
        tag=$(echo "$step" | tr ' ' '_')
        [ -f "$WORKDIR/ossl.$tag.exit" ] || fail "easyrsa $step was not run"
        assert_eq "$(cat "$WORKDIR/ossl.$tag.exit")" "0" "easyrsa $step should work with openssl"
        LAST_STDERR="$WORKDIR/clu.$tag.stderr"
        LAST_CMD_DESC="easyrsa $step"
        assert_eq "$(cat "$WORKDIR/clu.$tag.exit")" "0" "easyrsa $step should work with mbedtls-clu"
        if grep -q 'Unknown option' "$LAST_STDERR"; then
            fail "easyrsa $step passed an option mbedtls-clu doesn't support"
        fi
    done
}

# gargoyle_server <dir>: Gargoyle's server PKI setup (openvpn.sh), then the
# files it keeps in its OpenVPN directory copied to <dir>/state
gargoyle_server() {
    easyrsa_steps "$1" init-pki gen-dh "build-ca nopass" "build-server-full server nopass" gen-crl
    gargoyle_keep "$1"
}

# gargoyle_keep <dir>: copy the PKI files Gargoyle keeps to <dir>/state
gargoyle_keep() {
    k="$WORKDIR/$1/keys"
    s="$WORKDIR/$1/state"
    mkdir -p "$s/clients"
    for f in ca.crt dh.pem index.txt index.txt.attr serial crl.pem issued/server.crt private/server.key private/ca.key; do
        [ -f "$k/$f" ] && cp "$k/$f" "$s/"
    done
    for c in "$k"/issued/*.crt; do
        case "$c" in */server.crt|*/'*.crt') ;; *) cp "$c" "$s/clients/" ;; esac
    done
}

# gargoyle_fresh <dir> [client cert]: as openvpn.sh before each client
# change, a new EasyRSA tree seeded with the kept state
gargoyle_fresh() {
    k="$WORKDIR/$1/keys"
    s="$WORKDIR/$1/state"
    rm -rf "$k"
    run_easyrsa "$1" init-pki || fail "easyrsa init-pki should work in a fresh tree"
    mkdir -p "$k/issued" "$k/certs_by_serial"
    cp "$s/ca.crt" "$s/dh.pem" "$s/index.txt" "$s/index.txt.attr" "$s/serial" "$k/"
    cp "$s/server.crt" "$k/issued/"
    cp "$s/server.key" "$s/ca.key" "$k/private/"
    [ -z "$2" ] || cp "$s/clients/$2.crt" "$k/issued/"
}
