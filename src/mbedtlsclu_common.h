/* mbedtlsclu_common -	Common function header file
 *
 * Copyright © 2024 by Michael Gray <support@lantisproject.com>
 *
 * This file is free software: you may copy, redistribute and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation, either version 2 of the License, or (at your
 * option) any later version.
 *
 * This file is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef MBEDTLSCLU_COMMON
#define MBEDTLSCLU_COMMON

#define MBEDTLSCLU_VERSION	"1.2.0"

#include <mbedtls/build_info.h>

#include "mbedtls/platform.h"

#include "mbedtls/bignum.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"

#define MBEDTLSCLU_NONE		-1
#define MBEDTLSCLU_EMERG	0
#define MBEDTLSCLU_ALERT	1
#define MBEDTLSCLU_CRIT		2
#define MBEDTLSCLU_ERR		3
#define MBEDTLSCLU_WARNING	4
#define MBEDTLSCLU_NOTICE	5
#define MBEDTLSCLU_INFO		6
#define MBEDTLSCLU_DEBUG	7

#ifdef DEBUG
#define MBEDTLSCLU_DFL_MSG_LEVEL	MBEDTLSCLU_DEBUG
#else
#define MBEDTLSCLU_DFL_MSG_LEVEL	MBEDTLSCLU_WARNING
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <time.h>
#include <errno.h>

#include <unistd.h>

#include "util.h"

#ifdef OPENSSL_ENV_CONF_COMPAT
/*
 * If OPENSSL_ENV_CONF_COMPAT then we will allow the use of the OpenSSL version of the ENV variable
 * We will prefer the mbedTls variant where both are provided
 */
#define OPENSSL_ENV_CONF	"OPENSSL_CONF"
#endif
#define MBEDTLS_ENV_CONF	"MBEDTLS_CONF"

#define FORMAT_PEM              0
#define FORMAT_DER              1

#define REQ_TYPE_CSR			0
#define REQ_TYPE_CRT			1
#define REQ_TYPE_EXTFILE		2
#define REQ_TYPE_UNSPEC			-1

extern int log_level;
/* Diagnostics go to stderr so they never mix with real output */
#define mbedtlsclu_prio_printf(priority, format, ...) \
	do { if((priority) <= log_level) fprintf(stderr, format, ##__VA_ARGS__); } while(0)

/* Log "<what> failed: <mbedtls error text>" at ERR level */
void clu_err(int ret, const char* what);

/* Entropy source + CTR-DRBG, used by every utility that needs randomness */
typedef struct clu_rng {
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context ctr_drbg;
} clu_rng;

/* Initialise the contexts; always pair with clu_rng_free(), seeded or not */
void clu_rng_init(clu_rng* rng);
/* Seed the DRBG from the entropy pool. Logs and returns the error on failure */
int clu_rng_seed(clu_rng* rng, const char* pers);
void clu_rng_free(clu_rng* rng);

typedef struct conf_req_csr_parameters {
	char* default_bits;
	char* default_keyfile;
	char* default_md;
	char* distinguished_name_tag;
	char* x509_extensions_tag;
	
	char* default_country;
	char* default_state;
	char* default_locality;
	char* default_org;
	char* default_orgunit;
	char* default_commonname;
	char* default_email;
	char* default_serial;
	
	char* subject_key_identifier;
	char* authority_key_identifier;
	char* basic_contraints;
	char* key_usage;
	char* extended_key_usage;
	char* ns_cert_type;
}
conf_req_csr_parameters;

typedef struct conf_req_crt_parameters {
	char* default_ca_tag;
	char* x509_extensions_tag;
	char* crl_extensions_tag;
	char* policy_tag;
	
	char* pki_dir;
	char* certs_dir;
	char* crl_dir;
	char* database;
	char* new_certs_dir;
	
	char* certificate;
	char* serial;
	char* crl;
	char* private_key;
	
	char* default_days;
	char* default_crl_days;
	char* default_md;
	
	char* preserve;
	char* unique_subject;
	
	char* policy_country;
	char* policy_state;
	char* policy_locality;
	char* policy_org;
	char* policy_orgunit;
	char* policy_commonname;
	char* policy_email;
	
	char* subject_key_identifier;
	char* authority_key_identifier;
	char* basic_contraints;
	char* key_usage;
	char* extended_key_usage;
	char* ns_cert_type;
	
	char* crl_authority_key_identifier;
}
conf_req_crt_parameters;

typedef struct ca_db_entry {
	char* status;
	char* expiration_date;
	char* revocation_date;
	char* serial;
	char* filename;
	char* dn;
}
ca_db_entry;

typedef struct ca_db {
	ca_db_entry* ca_database_entries;
	char* unique_subject;
}
ca_db;

/* Prints an MPI in both Decimal and Hex formats */
int print_mpi_inthex_text(mbedtls_mpi* X, char* heading);

/* Prints a string of hex characters in 15 byte lines */
int print_hex_text(char* s, int skip);

/* Prints an MPI in Hex format */
int print_mpi_hex_text(mbedtls_mpi* X, char* heading);

/* Sets the default values of the structs */
void initialise_conf_req_csr_parameters(conf_req_csr_parameters* X);
void initialise_conf_req_crt_parameters(conf_req_crt_parameters* X);

/* Config parsing functions */
/* Config file to use: -config, else $MBEDTLS_CONF, else $OPENSSL_CONF (if compat). NULL if none */
const char* clu_resolve_config(const char* cli_conf);
int read_config_file(const char* conffile, char*** contents, unsigned long* lines);
int locate_tag(char** haystack, unsigned long haystack_size, char* needle, int* needleLoc, int* endNeedleLoc);
int locate_value(char** haystack, int startline, int endline, char* needle, char** value, int keepsearching);
int parse_config_file(const char* conffile, int reqtype, void* void_params);

int x509_name_cmp(const mbedtls_x509_name *a, const mbedtls_x509_name *b);

/*
 * Output writing. A clu_der_fn writes obj's DER encoding at the END of buf
 * (the mbedtls *_der convention) and returns its length, or a negative error.
 */
typedef int (*clu_der_fn)(void* obj, unsigned char* buf, size_t size, clu_rng* rng);

/* DER-encode obj into a new heap buffer, growing it as needed. *der points into *buf; free(*buf) */
int clu_encode_der(clu_der_fn fn, void* obj, clu_rng* rng, unsigned char** buf, unsigned char** der, size_t* len);

/* PEM-encode DER with "-----BEGIN <label>-----" armour into a new NUL-terminated string */
int clu_pem_encode(const char* label, const unsigned char* der, size_t len, char** pem);

/* Write DER as format (FORMAT_DER, or FORMAT_PEM with label) to path, or stdout if NULL. Logs errors */
int clu_write_der_blob(const char* path, int format, const char* label, const unsigned char* der, size_t len);

/* Encode obj with fn, then clu_write_der_blob(). Logs errors */
int clu_write_output(const char* path, int format, const char* label, clu_der_fn fn, void* obj, clu_rng* rng);

/* clu_der_fn for an mbedtls_x509write_cert; needs a seeded rng */
int clu_crt_der(void* crt, unsigned char* buf, size_t size, clu_rng* rng);

/*
 * Command-line options. Each utility describes its options in a clu_opt
 * table terminated by { NULL }. -help is handled by clu_parse_opts itself.
 */
#define CLU_OPT_FLAG	0	/* no value: *(int*)target = value */
#define CLU_OPT_STR		1	/* value: *(const char**)target = value; last one wins */
#define CLU_OPT_FORMAT	2	/* value PEM|DER: *(int*)target = FORMAT_PEM or FORMAT_DER */
#define CLU_OPT_FN		3	/* no value: fn(target, name, NULL) */
#define CLU_OPT_FN_ARG	4	/* value: fn(target, name, value) */

/* Option callback: return 0 to accept, non-zero to reject (after logging why) */
typedef int (*clu_opt_fn)(void* ctx, const char* name, const char* value);

typedef struct clu_opt {
	const char* name;
	int kind;
	void* target;
	int value;
	clu_opt_fn fn;
} clu_opt;

typedef struct clu_opts {
	const char* prog;		/* utility name, for messages */
	const clu_opt* opts;
	clu_opt_fn unknown;		/* optional: offered unrecognised "-x" options, ctx = unknown_ctx */
	void* unknown_ctx;
	const char** pos;		/* positional (non "-x") arguments are stored here */
	int max_pos;
	int npos;				/* out: number stored */
} clu_opts;

#define CLU_OPTS_OK		0
#define CLU_OPTS_HELP	1
#define CLU_OPTS_ERROR	-1

/* Parse argv[argi..]. Errors are logged OpenSSL-style before returning CLU_OPTS_ERROR */
int clu_parse_opts(int argc, char** argv, int argi, clu_opts* parser);

/* clu_opts.unknown handler taking digest flags such as -sha256; ctx is a const char** set to "sha256" */
int clu_opt_digest(void* ctx, const char* name, const char* value);

/*
 * Pass phrases, from an openssl-style source: pass:text, file:path (first
 * line) or env:var. Returns a new string, or NULL after logging why.
 * Release with clu_passphrase_free, which wipes it.
 */
char* clu_passphrase_read(const char* source);
char* clu_passphrase_read_file(const char* path);
void clu_passphrase_free(char* pass);

/* CLU_OPT_FN_ARG handler for -passin/-pass; target is a char*, replaced (and the old one freed) */
int clu_opt_passphrase(void* ctx, const char* name, const char* value);

/* Print usage text: stdout when asked for (-help), stderr after an error */
void clu_usage(const char* usage, int requested);
#endif
