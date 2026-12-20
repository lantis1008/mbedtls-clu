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

# easyrsa_cert_exts <cert>: the extensions EasyRSA chooses, without key ids.
# One at a time, as we write extensions in a fixed order (KNOWN_DIFFERENCES.md)
easyrsa_cert_exts() {
    for ext in basicConstraints keyUsage extendedKeyUsage subjectAltName; do
        openssl_out x509 -in "$1" -noout -ext "$ext"
    done
}
