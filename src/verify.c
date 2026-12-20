/* verify -	Verify certificate chains
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl verify -CAfile ca.pem cert.pem etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 * Copyright © 2026 by Michael Gray <support@lantisproject.com>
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

#include "verify.h"
#include "clu_name.h"
#include "clu_x509_ext.h"

#include "mbedtls/oid.h"

#include <errno.h>
#include <time.h>


#define USAGE \
    "\n usage: verify [options] [cert...]\n"														\
    "\n\n General options:\n"																		\
    "    -help					Display this summary\n"												\
	"    -verbose				Accepted, as openssl prints nothing more for it here\n"				\
	"    -nameopt val			How to print names, as openssl\n"									\
	"\n\n Certificate chain options:\n"																\
	"    -CAfile infile			A file of trusted certificates (the last one given)\n"				\
	"    -trusted infile		A file of trusted certificates, used in place of -CAfile (repeatable)\n" \
	"    -untrusted infile		A file of untrusted certificates (repeatable)\n"					\
	"    -CRLfile infile		A file of CRLs, for -crl_check (repeatable)\n"						\
	"    -show_chain			Print the chain of a verified certificate\n"						\
	"    -no-CAfile, -no-CApath, -no-CAstore	Accepted: there is no default trust store\n"	\
	"\n\n Validation options:\n"																	\
	"    -purpose val			sslclient, sslserver, nssslserver, crlsign or any\n"				\
	"    -attime intmax			Verify at this time (seconds since the epoch)\n"					\
	"    -no_check_time			Ignore certificate and CRL validity times\n"						\
	"    -verify_hostname val	Expected peer hostname\n"											\
	"    -crl_check				Check the leaf certificate's revocation\n"							\
	"    -crl_check_all			Check the whole chain's revocation\n"								\
	"    -partial_chain			Accept a chain anchored by any trusted certificate\n"				\
	"\n\n Parameters:\n"																			\
	"    cert					Certificates to verify (default: stdin)\n"

#if !defined(MBEDTLS_X509_CRT_PARSE_C) || !defined(MBEDTLS_X509_CRL_PARSE_C) || !defined(MBEDTLS_FS_IO)
int verify_main(int argc, char** argv, int argi)
{
	((void) argc);
	((void) argv);
	((void) argi);
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "MBEDTLS_X509_CRT_PARSE_C and/or MBEDTLS_X509_CRL_PARSE_C and/or MBEDTLS_FS_IO not defined.\n");
	mbedtls_exit(0);
}
#else

/* openssl's X509_V_ERR_* codes and strings, for those we report */
#define V_UNABLE_TO_GET_ISSUER_CERT			2
#define V_UNABLE_TO_GET_CRL					3
#define V_CERT_SIGNATURE_FAILURE			7
#define V_CRL_SIGNATURE_FAILURE				8
#define V_CERT_NOT_YET_VALID				9
#define V_CERT_HAS_EXPIRED					10
#define V_CRL_NOT_YET_VALID					11
#define V_CRL_HAS_EXPIRED					12
#define V_DEPTH_ZERO_SELF_SIGNED_CERT		18
#define V_SELF_SIGNED_CERT_IN_CHAIN			19
#define V_UNABLE_TO_GET_ISSUER_CERT_LOCALLY	20
#define V_CERT_REVOKED						23
#define V_INVALID_PURPOSE					26
#define V_KEYUSAGE_NO_CRL_SIGN				35
#define V_HOSTNAME_MISMATCH					62

static const char* v_error_string(int code)
{
	switch(code)
	{
		case V_UNABLE_TO_GET_ISSUER_CERT:			return "unable to get issuer certificate";
		case V_UNABLE_TO_GET_CRL:					return "unable to get certificate CRL";
		case V_CERT_SIGNATURE_FAILURE:				return "certificate signature failure";
		case V_CRL_SIGNATURE_FAILURE:				return "CRL signature failure";
		case V_CERT_NOT_YET_VALID:					return "certificate is not yet valid";
		case V_CERT_HAS_EXPIRED:					return "certificate has expired";
		case V_CRL_NOT_YET_VALID:					return "CRL is not yet valid";
		case V_CRL_HAS_EXPIRED:						return "CRL has expired";
		case V_DEPTH_ZERO_SELF_SIGNED_CERT:			return "self-signed certificate";
		case V_SELF_SIGNED_CERT_IN_CHAIN:			return "self-signed certificate in certificate chain";
		case V_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:	return "unable to get local issuer certificate";
		case V_CERT_REVOKED:						return "certificate revoked";
		case V_INVALID_PURPOSE:						return "unsuitable certificate purpose";
		case V_KEYUSAGE_NO_CRL_SIGN:				return "key usage does not include CRL signing";
		default:									return "hostname mismatch";
	}
}

/* Errors openssl's verify callback lets verification continue after */
static int v_error_continues(int code)
{
	return code == V_CERT_HAS_EXPIRED || code == V_DEPTH_ZERO_SELF_SIGNED_CERT ||
		code == V_CRL_HAS_EXPIRED || code == V_CRL_NOT_YET_VALID;
}

enum { P_NONE, P_SSL_CLIENT, P_SSL_SERVER, P_NS_SSL_SERVER, P_CRL_SIGN, P_ANY };

/* -trusted, -untrusted and -CRLfile, loaded in order once the options are parsed */
enum { L_TRUSTED, L_UNTRUSTED, L_CRLS };

typedef struct verify_load {
	int kind;
	const char* path;
} verify_load;

typedef struct verify_opts {
	verify_load* loads;
	int nloads;
	const char* purpose_name;
	mbedtls_x509_crt trusted;	/* -trusted, accumulated */
	mbedtls_x509_crt untrusted;
	mbedtls_x509_crl crls;
	int has_trusted;
	int has_untrusted;
	int has_crls;
	int purpose;
	int use_attime;
	time_t attime;
	clu_nameopt nameopt;
} verify_opts;

/* Read path (stdin if NULL) for load_certs/load_crls: the data, or NULL after logging, as openssl */
static char* load_data(const char* path, const char* what, size_t* len)
{
	char* data = clu_read_file(path, len);
	if(data == NULL && errno == 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find %s from %s\n", what, path);
	}
	else if(data == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not open file or uri for loading %s from %s: %s\n",
			what, (path == NULL ? "stdin" : path), strerror(errno));
	}
	return data;
}

/* Certificates from path appended to list. 0, or -1 after logging */
static int load_certs(mbedtls_x509_crt* list, const char* path, const char* what)
{
	size_t len;
	size_t before = 0;
	size_t after = 0;
	char* data;
	int ret;

	errno = 0;
	if((data = load_data(path, what, &len)) == NULL)
	{
		return -1;
	}
	for(const mbedtls_x509_crt* c = list; c != NULL && c->raw.len > 0; c = c->next, before++);
	ret = mbedtls_x509_crt_parse(list, (const unsigned char*)data, (strstr(data, "-----BEGIN") != NULL ? len + 1 : len));
	free(data);
	for(const mbedtls_x509_crt* c = list; c != NULL && c->raw.len > 0; c = c->next, after++);
	if(ret < 0 || after == before)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find %s from %s\n", what, (path == NULL ? "stdin" : path));
		return -1;
	}
	return 0;
}

static int opt_load(void* ctx, const char* name, const char* value)
{
	verify_opts* o = ctx;
	o->loads[o->nloads].kind = (strcmp(name, "-trusted") == 0 ? L_TRUSTED : strcmp(name, "-untrusted") == 0 ? L_UNTRUSTED : L_CRLS);
	o->loads[o->nloads++].path = value;
	return 0;
}

static int load_crls(mbedtls_x509_crl* crls, const char* path)
{
	size_t len;
	char* data;
	int ret;

	errno = 0;
	if((data = load_data(path, "other CRLs", &len)) == NULL)
	{
		return -1;
	}
	ret = mbedtls_x509_crl_parse(crls, (const unsigned char*)data, (strstr(data, "-----BEGIN") != NULL ? len + 1 : len));
	free(data);
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find other CRLs from %s\n", path);
		return -1;
	}
	return 0;
}

/* -purpose's value: 0, or -1 after logging, as openssl */
static int set_purpose(verify_opts* o)
{
	static const struct { const char* name; int purpose; } purposes[] = {
		{ "sslclient", P_SSL_CLIENT }, { "sslserver", P_SSL_SERVER }, { "nssslserver", P_NS_SSL_SERVER },
		{ "crlsign", P_CRL_SIGN }, { "any", P_ANY }, { "smimesign", -1 }, { "smimeencrypt", -1 },
		{ "ocsphelper", -1 }, { "timestampsign", -1 }, { "codesign", -1 }
	};

	for(size_t i = 0; o->purpose_name != NULL && i < sizeof(purposes) / sizeof(purposes[0]); i++)
	{
		if(strcmp(o->purpose_name, purposes[i].name) == 0)
		{
			if(purposes[i].purpose < 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "verify: Purpose %s is not supported\n", o->purpose_name);
				return -1;
			}
			o->purpose = purposes[i].purpose;
			return 0;
		}
	}
	if(o->purpose_name != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "verify: Invalid purpose %s\n", o->purpose_name);
		return -1;
	}
	return 0;
}

static int opt_attime(void* ctx, const char* name, const char* value)
{
	verify_opts* o = ctx;
	char* end;
	long long t;
	(void)name;

	errno = 0;
	t = strtoll(value, &end, 10);
	if(*value == '\0' || *end != '\0' || errno != 0 || (time_t)t != t)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "verify: Can't parse \"%s\" as a number\n", value);
		return -1;
	}
	o->attime = (time_t)t;
	o->use_attime = 1;
	return 0;
}

static int same_der(const mbedtls_x509_buf* a, const mbedtls_x509_buf* b)
{
	return a->len == b->len && memcmp(a->p, b->p, a->len) == 0;
}

static int self_signed(const mbedtls_x509_crt* c)
{
	return same_der(&c->subject_raw, &c->issuer_raw);
}

static int in_list(const mbedtls_x509_crt* list, const mbedtls_x509_crt* c)
{
	for(; list != NULL && list->raw.len > 0; list = list->next)
	{
		if(same_der(&list->raw, &c->raw))
		{
			return 1;
		}
	}
	return 0;
}

/* <0, 0 or >0 as t is before, at or after now */
static int time_cmp(const mbedtls_x509_time* t, const struct tm* now)
{
	const int a[] = { t->year, t->mon, t->day, t->hour, t->min, t->sec };
	const int b[] = { now->tm_year + 1900, now->tm_mon + 1, now->tm_mday, now->tm_hour, now->tm_min, now->tm_sec };

	for(int i = 0; i < 6; i++)
	{
		if(a[i] != b[i])
		{
			return (a[i] < b[i] ? -1 : 1);
		}
	}
	return 0;
}

/* openssl's purpose checks (v3_purp.c) */
static int ku_reject(const mbedtls_x509_crt* c, unsigned int bits)
{
	if(!mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_KEY_USAGE))
	{
		return 0;
	}
	for(unsigned int bit = 1; bit <= 0x80; bit <<= 1)
	{
		if((bits & bit) && mbedtls_x509_crt_check_key_usage(c, bit) == 0)
		{
			return 0;
		}
	}
	return 1;
}

static int ns_reject(const mbedtls_x509_crt* c, unsigned char bits)
{
	return mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_NS_CERT_TYPE) && (c->MBEDTLS_PRIVATE(ns_cert_type) & bits) == 0;
}

/* Rejected unless the extended key usage, if any, lists oid (or for a server, an SGC) */
static int xku_reject(const mbedtls_x509_crt* c, const char* oid, size_t oid_len, int sgc)
{
	if(!mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE))
	{
		return 0;
	}
	for(const mbedtls_x509_sequence* s = &c->ext_key_usage; s != NULL; s = s->next)
	{
		if((s->buf.len == oid_len && memcmp(s->buf.p, oid, oid_len) == 0) ||
			(sgc && (MBEDTLS_OID_CMP("\x60\x86\x48\x01\x86\xF8\x42\x04\x01", &s->buf) == 0 || MBEDTLS_OID_CMP("\x2B\x06\x01\x04\x01\x82\x37\x0A\x03\x03", &s->buf) == 0)))
		{
			return 0;
		}
	}
	return 1;
}

static int check_ca(const mbedtls_x509_crt* c)
{
	if(ku_reject(c, MBEDTLS_X509_KU_KEY_CERT_SIGN))
	{
		return 0;
	}
	if(mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_BASIC_CONSTRAINTS))
	{
		return (c->MBEDTLS_PRIVATE(ca_istrue) ? 1 : 0);
	}
	if(c->version == 1 && self_signed(c))
	{
		return 3;
	}
	if(mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_KEY_USAGE))
	{
		return 4;
	}
	if(mbedtls_x509_crt_has_ext_type(c, MBEDTLS_X509_EXT_NS_CERT_TYPE) &&
		(c->MBEDTLS_PRIVATE(ns_cert_type) & (MBEDTLS_X509_NS_CERT_TYPE_SSL_CA | MBEDTLS_X509_NS_CERT_TYPE_EMAIL_CA |
		MBEDTLS_X509_NS_CERT_TYPE_OBJECT_SIGNING_CA)))
	{
		return 5;
	}
	return 0;
}

static int check_ssl_ca(const mbedtls_x509_crt* c)
{
	int ret = check_ca(c);
	if(ret == 5 && ns_reject(c, MBEDTLS_X509_NS_CERT_TYPE_SSL_CA))
	{
		return 0;
	}
	return ret;
}

/* Non-zero if c suits purpose (as a CA if ca) */
static int purpose_ok(const mbedtls_x509_crt* c, int purpose, int ca)
{
	switch(purpose)
	{
		case P_SSL_CLIENT:
			if(xku_reject(c, MBEDTLS_OID_CLIENT_AUTH, MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH), 0))
			{
				return 0;
			}
			if(ca)
			{
				return check_ssl_ca(c);
			}
			return !ku_reject(c, MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_AGREEMENT) &&
				!ns_reject(c, MBEDTLS_X509_NS_CERT_TYPE_SSL_CLIENT);
		case P_SSL_SERVER:
		case P_NS_SSL_SERVER:
			if(xku_reject(c, MBEDTLS_OID_SERVER_AUTH, MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH), 1))
			{
				return 0;
			}
			if(ca)
			{
				return check_ssl_ca(c);
			}
			return !ns_reject(c, MBEDTLS_X509_NS_CERT_TYPE_SSL_SERVER) &&
				!ku_reject(c, MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_ENCIPHERMENT | MBEDTLS_X509_KU_KEY_AGREEMENT) &&
				(purpose == P_SSL_SERVER || !ku_reject(c, MBEDTLS_X509_KU_KEY_ENCIPHERMENT));
		case P_CRL_SIGN:
			if(ca)
			{
				int ret = check_ca(c);
				return (ret == 2 ? 0 : ret);
			}
			return !ku_reject(c, MBEDTLS_X509_KU_CRL_SIGN);
		default:
			return 1;
	}
}

/* The chain mbedtls built: depth 0 is the certificate */
typedef struct v_chain {
	const mbedtls_x509_crt* crt[MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE];
	uint32_t flags[MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE];
	int len;
	int failed;
} v_chain;

static int record_chain(void* ctx, mbedtls_x509_crt* crt, int depth, uint32_t* flags)
{
	v_chain* chain = ctx;

	if(depth >= 0 && depth < MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE)
	{
		chain->crt[depth] = crt;
		chain->flags[depth] = *flags;
		if(depth >= chain->len)
		{
			chain->len = depth + 1;
		}
	}
	*flags = 0;
	return 0;
}

/* Print an error as openssl's verify callback does, failing the chain. Non-zero if verification goes on */
static int report(v_chain* chain, int depth, int code, const clu_nameopt* nameopt)
{
	char* text = clu_name_text(&chain->crt[depth]->subject, 0, nameopt);

	chain->failed = 1;
	fprintf(stderr, "%s\n", text);
	free(text);
	fprintf(stderr, "error %d at %d depth lookup: %s\n", code, depth, v_error_string(code));
	return v_error_continues(code);
}

/* openssl's CRL checks for the certificate at depth. 0, or the error that stopped them */
static int check_revocation(v_chain* chain, int depth, const mbedtls_x509_crl* crls, const struct tm* now,
	int check_time, const clu_nameopt* nameopt)
{
	const mbedtls_x509_crt* c = chain->crt[depth];
	const mbedtls_x509_crt* issuer = chain->crt[depth + 1 < chain->len ? depth + 1 : depth];
	const mbedtls_x509_crl* crl = NULL;

	/* openssl prefers a current CRL from the issuer */
	for(const mbedtls_x509_crl* l = crls; l != NULL && l->raw.len > 0; l = l->next)
	{
		if(same_der(&l->issuer_raw, &c->issuer_raw))
		{
			int current = time_cmp(&l->this_update, now) <= 0 && (l->next_update.year == 0 || time_cmp(&l->next_update, now) >= 0);
			if(crl == NULL || current)
			{
				crl = l;
			}
			if(current)
			{
				break;
			}
		}
	}
	if(crl == NULL)
	{
		return report(chain, depth, V_UNABLE_TO_GET_CRL, nameopt) ? 0 : V_UNABLE_TO_GET_CRL;
	}
	if(ku_reject(issuer, MBEDTLS_X509_KU_CRL_SIGN) && !report(chain, depth, V_KEYUSAGE_NO_CRL_SIGN, nameopt))
	{
		return V_KEYUSAGE_NO_CRL_SIGN;
	}
	if(check_time)
	{
		if(time_cmp(&crl->this_update, now) > 0 && !report(chain, depth, V_CRL_NOT_YET_VALID, nameopt))
		{
			return V_CRL_NOT_YET_VALID;
		}
		if(crl->next_update.year != 0 && time_cmp(&crl->next_update, now) < 0 && !report(chain, depth, V_CRL_HAS_EXPIRED, nameopt))
		{
			return V_CRL_HAS_EXPIRED;
		}
	}
	if(clu_crl_verify(crl, &issuer->pk) != 0 && !report(chain, depth, V_CRL_SIGNATURE_FAILURE, nameopt))
	{
		return V_CRL_SIGNATURE_FAILURE;
	}
	if(mbedtls_x509_crt_is_revoked(c, crl) && !report(chain, depth, V_CERT_REVOKED, nameopt))
	{
		return V_CERT_REVOKED;
	}
	return 0;
}

typedef struct verify_params {
	const mbedtls_x509_crt* trusted;	/* as given */
	mbedtls_x509_crt* anchors;			/* those mbedtls may end a chain at */
	const char* hostname;
	int crl_check;						/* 1 the leaf, 2 the chain */
	int check_time;
	int partial_chain;
	int show_chain;
} verify_params;

/*
 * mbedtls looks for an untrusted issuer only after its subject in the list, where openssl looks
 * through them all: add each issuer in turn after the certificate, then the rest
 */
static int add_candidates(mbedtls_x509_crt* candidates, const verify_opts* o, const verify_params* p)
{
	const mbedtls_x509_crt* lists[2] = { (o->has_untrusted ? &o->untrusted : NULL), (p->partial_chain ? NULL : p->trusted) };
	const mbedtls_x509_crt** pool;
	const mbedtls_x509_crt* cur = candidates;
	size_t n = 0;
	int ret = 0;

	for(int l = 0; l < 2; l++)
	{
		for(const mbedtls_x509_crt* c = lists[l]; c != NULL && c->raw.len > 0; c = c->next, n++);
	}
	pool = xmalloc(sizeof(*pool) * (n > 0 ? n : 1));
	n = 0;
	for(int l = 0; l < 2; l++)
	{
		for(const mbedtls_x509_crt* c = lists[l]; c != NULL && c->raw.len > 0; c = c->next)
		{
			if(l == 0 || !self_signed(c))
			{
				pool[n++] = c;
			}
		}
	}
	while(ret == 0 && !self_signed(cur))
	{
		size_t i;
		for(i = 0; i < n && (pool[i] == NULL || !same_der(&pool[i]->subject_raw, &cur->issuer_raw)); i++);
		if(i == n)
		{
			break;
		}
		ret = mbedtls_x509_crt_parse_der(candidates, pool[i]->raw.p, pool[i]->raw.len);
		pool[i] = NULL;
		for(cur = candidates; cur->next != NULL; cur = cur->next);
	}
	for(size_t i = 0; ret == 0 && i < n; i++)
	{
		if(pool[i] != NULL)
		{
			ret = mbedtls_x509_crt_parse_der(candidates, pool[i]->raw.p, pool[i]->raw.len);
		}
	}
	free(pool);
	return ret;
}

/* Verify the first certificate in path (stdin if NULL) as openssl's verify. 0 if OK */
static int verify_one(const char* path, const verify_opts* o, const verify_params* p)
{
	static const mbedtls_x509_crt_profile any = { 0xFFFFFFF, 0xFFFFFFF, 0xFFFFFFF, 0 };
	const char* name = (path == NULL ? "stdin" : path);
	mbedtls_x509_crt loaded;
	mbedtls_x509_crt candidates;
	v_chain chain;
	uint32_t flags = 0;
	struct tm now;
	time_t t = (o->use_attime ? o->attime : time(NULL));
	int ok = 0;
	int loaded_ok = 0;
	int ret;

	mbedtls_x509_crt_init(&loaded);
	mbedtls_x509_crt_init(&candidates);
	memset(&chain, 0, sizeof(chain));
	gmtime_r(&t, &now);

	if(load_certs(&loaded, path, "certificate file") != 0)
	{
		goto exit;
	}
	loaded_ok = 1;
	/* The certificate, then the untrusted ones and (unless -partial_chain) trusted ones that can't anchor a chain */
	ret = mbedtls_x509_crt_parse_der(&candidates, loaded.raw.p, loaded.raw.len);
	if(ret == 0)
	{
		ret = add_candidates(&candidates, o, p);
	}
	if(ret == 0)
	{
		ret = mbedtls_x509_crt_verify_with_profile(&candidates, (p->anchors->raw.len > 0 ? p->anchors : NULL), NULL, &any,
			p->hostname, &flags, record_chain, &chain);
	}
	if(ret != 0 || chain.len == 0)
	{
		clu_err(ret, "Verifying the certificate chain");
		goto exit;
	}
	/* mbedtls puts a trusted certificate above itself */
	if(chain.len > 1 && same_der(&chain.crt[chain.len - 1]->raw, &chain.crt[chain.len - 2]->raw))
	{
		chain.flags[chain.len - 2] |= chain.flags[chain.len - 1];
		chain.len--;
	}

	/* mbedtls skips a trusted issuer whose signature fails; openssl keeps it and reports the signature */
	if((chain.flags[chain.len - 1] & MBEDTLS_X509_BADCERT_NOT_TRUSTED) && !self_signed(chain.crt[chain.len - 1]) &&
		chain.len < MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE)
	{
		for(const mbedtls_x509_crt* a = p->anchors; a != NULL && a->raw.len > 0; a = a->next)
		{
			if(same_der(&a->subject_raw, &chain.crt[chain.len - 1]->issuer_raw))
			{
				chain.crt[chain.len] = a;
				chain.flags[chain.len++] = 0;
				break;
			}
		}
	}

	/* openssl's order: the chain, extensions, hostname, revocation, then signatures and times from the top */
	int top = chain.len - 1;
	if(chain.flags[top] & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
	{
		int code = (self_signed(chain.crt[top]) ? (top == 0 ? V_DEPTH_ZERO_SELF_SIGNED_CERT : V_SELF_SIGNED_CERT_IN_CHAIN) :
			in_list(p->trusted, chain.crt[top]) ? V_UNABLE_TO_GET_ISSUER_CERT : V_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
		if(!report(&chain, top, code, &o->nameopt))
		{
			goto exit;
		}
	}
	for(int i = 0; o->purpose != P_NONE && i <= top; i++)
	{
		if(!purpose_ok(chain.crt[i], o->purpose, i > 0))
		{
			report(&chain, i, V_INVALID_PURPOSE, &o->nameopt);
			goto exit;
		}
	}
	if(chain.flags[0] & MBEDTLS_X509_BADCERT_CN_MISMATCH)
	{
		report(&chain, 0, V_HOSTNAME_MISMATCH, &o->nameopt);
		goto exit;
	}
	for(int i = 0; p->crl_check && i <= (p->crl_check == 2 ? top : 0); i++)
	{
		int code = check_revocation(&chain, i, (o->has_crls ? &o->crls : NULL), &now, p->check_time, &o->nameopt);
		if(code != 0)
		{
			goto exit;
		}
	}
	for(int i = top; i >= 0; i--)
	{
		if(i < top && (chain.flags[i] & MBEDTLS_X509_BADCERT_NOT_TRUSTED))
		{
			report(&chain, i, V_CERT_SIGNATURE_FAILURE, &o->nameopt);
			goto exit;
		}
		if(p->check_time && time_cmp(&chain.crt[i]->valid_from, &now) > 0)
		{
			report(&chain, i, V_CERT_NOT_YET_VALID, &o->nameopt);
			goto exit;
		}
		if(p->check_time && time_cmp(&chain.crt[i]->valid_to, &now) < 0)
		{
			report(&chain, i, V_CERT_HAS_EXPIRED, &o->nameopt);
		}
	}
	ok = !chain.failed;

exit:
	if(ok)
	{
		printf("%s: OK\n", name);
		if(p->show_chain)
		{
			printf("Chain:\n");
			for(int i = 0; i < chain.len; i++)
			{
				char* text = clu_name_text(&chain.crt[i]->subject, 0, &o->nameopt);
				printf("depth=%d: %s%s\n", i, text, (in_list(p->trusted, chain.crt[i]) ? "" : " (untrusted)"));
				free(text);
			}
		}
	}
	else if(loaded_ok)
	{
		fflush(stdout);
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "error %s: verification failed\n", name);
	}
	mbedtls_x509_crt_free(&candidates);
	mbedtls_x509_crt_free(&loaded);
	return (ok ? 0 : -1);
}

int verify_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	verify_opts o;
	verify_params p;
	mbedtls_x509_crt cafile_certs;
	mbedtls_x509_crt anchors;
	const char* cafile = NULL;
	const char** certs = xmalloc(sizeof(char*) * (argc > 0 ? argc : 1));
	int crl_check = 0;
	int crl_check_all = 0;
	int no_check_time = 0;
	int ignored = 0;
	int failures = 0;

	memset(&o, 0, sizeof(o));
	memset(&p, 0, sizeof(p));
	o.loads = xmalloc(sizeof(verify_load) * (argc > 0 ? argc : 1));
	mbedtls_x509_crt_init(&o.trusted);
	mbedtls_x509_crt_init(&o.untrusted);
	mbedtls_x509_crl_init(&o.crls);
	mbedtls_x509_crt_init(&cafile_certs);
	mbedtls_x509_crt_init(&anchors);

	const clu_opt opts[] = {
		{ "-CAfile",          CLU_OPT_STR,    &cafile,          0, NULL },
		{ "-trusted",         CLU_OPT_FN_ARG, &o,               0, opt_load },
		{ "-untrusted",       CLU_OPT_FN_ARG, &o,               0, opt_load },
		{ "-CRLfile",         CLU_OPT_FN_ARG, &o,               0, opt_load },
		{ "-purpose",         CLU_OPT_STR,    &o.purpose_name,  0, NULL },
		{ "-attime",          CLU_OPT_FN_ARG, &o,               0, opt_attime },
		{ "-nameopt",         CLU_OPT_FN_ARG, &o.nameopt,       0, clu_opt_nameopt },
		{ "-verify_hostname", CLU_OPT_STR,    &p.hostname,      0, NULL },
		{ "-crl_check",       CLU_OPT_FLAG,   &crl_check,       1, NULL },
		{ "-crl_check_all",   CLU_OPT_FLAG,   &crl_check_all,   1, NULL },
		{ "-partial_chain",   CLU_OPT_FLAG,   &p.partial_chain, 1, NULL },
		{ "-no_check_time",   CLU_OPT_FLAG,   &no_check_time,   1, NULL },
		{ "-show_chain",      CLU_OPT_FLAG,   &p.show_chain,    1, NULL },
		{ "-verbose",         CLU_OPT_FLAG,   &ignored,         1, NULL },
		{ "-trusted_first",   CLU_OPT_FLAG,   &ignored,         1, NULL },
		{ "-no-CAfile",       CLU_OPT_FLAG,   &ignored,         1, NULL },
		{ "-no-CApath",       CLU_OPT_FLAG,   &ignored,         1, NULL },
		{ "-no-CAstore",      CLU_OPT_FLAG,   &ignored,         1, NULL },
		{ NULL }
	};
	clu_opts parser = { "verify", opts, NULL, NULL, certs, argc, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}

	for(int i = 0; i < o.nloads; i++)
	{
		const char* path = o.loads[i].path;
		int kind = o.loads[i].kind;
		if((kind == L_CRLS ? load_crls(&o.crls, path) :
			load_certs((kind == L_TRUSTED ? &o.trusted : &o.untrusted), path,
				(kind == L_TRUSTED ? "trusted certificates" : "untrusted certificates"))) != 0)
		{
			goto exit;
		}
		o.has_trusted |= (kind == L_TRUSTED);
		o.has_untrusted |= (kind == L_UNTRUSTED);
		o.has_crls |= (kind == L_CRLS);
	}
	if(set_purpose(&o) != 0)
	{
		goto exit;
	}
	if(o.has_trusted && cafile != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "verify: Cannot use -trusted with -CAfile, -CApath or -CAstore\n");
		goto exit;
	}

	/* There is no default store */
	if(!o.has_trusted && cafile != NULL && mbedtls_x509_crt_parse_file(&cafile_certs, cafile) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error loading file %s\n", cafile);
		goto exit;
	}
	if(!o.has_trusted && cafile != NULL)
	{
		/* As openssl, CRLs in -CAfile count too */
		size_t len;
		char* data = clu_read_file(cafile, &len);
		if(data != NULL && strstr(data, "-----BEGIN X509 CRL-----") != NULL &&
			mbedtls_x509_crl_parse(&o.crls, (const unsigned char*)data, len + 1) == 0)
		{
			o.has_crls = 1;
		}
		free(data);
	}
	p.trusted = (o.has_trusted ? &o.trusted : &cafile_certs);
	for(const mbedtls_x509_crt* c = p.trusted; c != NULL && c->raw.len > 0; c = c->next)
	{
		if((p.partial_chain || self_signed(c)) && mbedtls_x509_crt_parse_der(&anchors, c->raw.p, c->raw.len) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error loading file %s\n", cafile);
			goto exit;
		}
	}
	p.anchors = &anchors;
	p.crl_check = (crl_check_all ? 2 : crl_check);
	p.check_time = (!no_check_time || o.use_attime);	/* as openssl, -attime wins */

	if(parser.npos == 0)
	{
		failures += (verify_one(NULL, &o, &p) != 0);
	}
	for(int i = 0; i < parser.npos; i++)
	{
		failures += (verify_one(certs[i], &o, &p) != 0);
	}
	exit_code = (failures > 0 ? 2 : MBEDTLS_EXIT_SUCCESS);

exit:
	free(o.loads);
	free(certs);
	mbedtls_x509_crt_free(&anchors);
	mbedtls_x509_crt_free(&cafile_certs);
	mbedtls_x509_crl_free(&o.crls);
	mbedtls_x509_crt_free(&o.untrusted);
	mbedtls_x509_crt_free(&o.trusted);
	return exit_code;
}
#endif /* MBEDTLS_X509_CRT_PARSE_C && MBEDTLS_X509_CRL_PARSE_C && MBEDTLS_FS_IO */
