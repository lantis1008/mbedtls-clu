. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# The values differ every run, so compare the output's shape with openssl's:
# -hex is one line of lower-case hex ending in LF, -base64 is wrapped at 64
# characters. shape keeps line lengths, base64 padding, and whether the
# text is all lower-case hex
shape() {
    awk '{ print length($0) }' "$1"
    tr -d '\n' < "$1" | tr -cd '=' | wc -c
    if tr -d '\n' < "$1" | grep -q '[^0-9a-f]'; then echo other; else echo hex; fi
}

for args in "-hex 1" "-hex 16" "-hex 1000" "-base64 1" "-base64 47" "-base64 48" "-base64 49" "-base64 1000"; do
    run_clu rand $args
    assert_exit_zero "$LAST_EXIT" "rand $args should exit 0"
    cp "$LAST_STDOUT" clu.out
    run_openssl rand $args
    cp "$LAST_STDOUT" ossl.out
    [ "$(tail -c 1 clu.out | od -An -c | tr -d ' ')" = '\n' ] || fail "rand $args should end with LF"
    tr -d '\n' < clu.out | grep -q "$(printf '\r')" && fail "rand $args should have no CR"
    assert_eq "$(shape clu.out)" "$(shape ossl.out)" "rand $args should be shaped like openssl's"
done

# -hex is lower case
run_clu rand -hex 64
grep -q '[A-F]' "$LAST_STDOUT" && fail "rand -hex should be lower case"
exit 0
