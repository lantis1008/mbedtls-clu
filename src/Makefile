override CFLAGS += -Wall -Wextra -Os
LIBS := -lmbedtls -lmbedx509 -lmbedcrypto
#DEFS := -DDEBUG -DOPENSSL_ENV_CONF_COMPAT
DEFS := -DOPENSSL_ENV_CONF_COMPAT

OBJS := mbedtls-clu.o mbedtlsclu_common.o clu_conf.o clu_x509_ext.o clu_ec.o clu_name.o clu_text.o util.o x509_create.o x509write_crl.o \
	ca.o ca_db.o crl.o dhparam.o ecparam.o enc.o genpkey.o pkey.o rand.o req.o verify.o x509.o

all: mbedtls-clu

mbedtls-clu: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -o $@ $(LIBS)

# Every object depends on every header: simple, and the project is small
%.o: %.c $(wildcard *.h)
	$(CC) $(CFLAGS) $(DEFS) -c $< -o $@

clean:
	rm -f *.o *~ .*sw* mbedtls-clu

.PHONY: all clean
