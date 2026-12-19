. "$TESTS_DIR/lib/framework.sh"
case_workdir_init

# The config's DN defaults and extensions are applied. keyUsage with
# digitalSignature used to fail: req.c held it in a signed char.
run_clu req -x509 -new -key "$FIXTURES/keys/rsa2048.key.pem" -config "$FIXTURES/conf/req.cnf" -out conf.cert.pem
assert_exit_zero "$LAST_EXIT" "req -x509 -config should exit 0"

openssl_out x509 -in conf.cert.pem -noout -subject -nameopt oneline > subject.txt
case "$(cat subject.txt)" in
    *"CN = conf-test.example.com"*) ;;
    *) fail "subject should come from the config file's commonName_default: $(cat subject.txt)" ;;
esac

openssl_out x509 -in conf.cert.pem -noout -text > cert.text
assert_contains cert.text "X509v3 Subject Key Identifier" "subjectKeyIdentifier = hash should add the extension"
assert_contains cert.text "CA:TRUE" "basicConstraints = critical,CA:TRUE should be applied"
assert_contains cert.text "Digital Signature" "keyUsage should include digitalSignature"
assert_contains cert.text "Certificate Sign" "keyUsage should include keyCertSign"
