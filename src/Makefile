# Build with CC, CPPFLAGS, CFLAGS, LDFLAGS and LDLIBS as usual; see docs/building.md
CFLAGS ?= -Os
override CFLAGS += -Wall -Wextra
LIBS := -lmbedtls -lmbedx509 -lmbedcrypto
#DEFS := -DDEBUG -DOPENSSL_ENV_CONF_COMPAT
DEFS := -DOPENSSL_ENV_CONF_COMPAT

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
# OpenWrt installs it as mbedtls, to match openssl
BIN_NAME ?= mbedtls

OBJS := mbedtls-clu.o mbedtlsclu_common.o clu_conf.o clu_x509_ext.o clu_ec.o clu_name.o clu_text.o util.o x509_create.o x509write_crl.o \
	ca.o ca_db.o crl.o dhparam.o ecparam.o enc.o genpkey.o pkey.o rand.o req.o verify.o x509.o

# A build from this git checkout names its commit; release and OpenWrt builds
# (no ../.git, so never an enclosing tree's) don't
ifneq ($(wildcard ../.git),)
GIT_REV := $(shell git -C .. describe --tags --always --dirty 2>/dev/null)
endif

all: mbedtls-clu

ifneq ($(GIT_REV),)
mbedtls-clu.o: REV_DEFS := -DMBEDTLSCLU_GIT_REV='"$(GIT_REV)"'
# Rebuilt each time, so the commit is never stale
mbedtls-clu.o: FORCE
endif
FORCE:

mbedtls-clu: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -o $@ $(LDLIBS) $(LIBS)

# The wrong Mbed TLS version or config is reported once, before any object
clu_mbedtls_check.ok: clu_mbedtls_check.c clu_mbedtls_check.h
	@$(CC) $(CPPFLAGS) $(CFLAGS) $(DEFS) -E clu_mbedtls_check.c -o /dev/null
	@touch $@

# Every object depends on every header: simple, and the project is small
%.o: %.c $(wildcard *.h) | clu_mbedtls_check.ok
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEFS) $(REV_DEFS) -c $< -o $@

install: mbedtls-clu
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 mbedtls-clu "$(DESTDIR)$(BINDIR)/$(BIN_NAME)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(BIN_NAME)"

clean:
	rm -f *.o *~ .*sw* mbedtls-clu clu_mbedtls_check.ok

.PHONY: all install uninstall clean FORCE
