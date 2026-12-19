. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# Without -hex or -base64 the bytes are written raw, as openssl does. The
# count used to come up one short about 1 run in 256 (a leading zero byte
# was dropped), so check it many times
i=0
while [ $i -lt 64 ]; do
    run_clu rand 20
    assert_exit_zero "$LAST_EXIT" "rand 20 should exit 0"
    assert_eq "$(wc -c < "$LAST_STDOUT" | tr -d ' ')" "20" "rand 20 should write exactly 20 bytes"
    i=$((i + 1))
done

# Larger than one internal chunk
run_clu rand 100000
assert_eq "$(wc -c < "$LAST_STDOUT" | tr -d ' ')" "100000" "rand 100000 should write exactly 100000 bytes"

# -out writes the file instead of stdout
run_clu rand -hex -out r.hex 8
assert_exit_zero "$LAST_EXIT" "rand -out should exit 0"
assert_empty_file "$LAST_STDOUT" "stdout should be empty with -out"
assert_eq "$(wc -c < r.hex | tr -d ' ')" "17" "r.hex should hold 16 hex digits and LF"

run_clu rand -out /nonexistent/dir/r.bin 8
assert_exit_nonzero "$LAST_EXIT" "an unwritable -out should fail"
