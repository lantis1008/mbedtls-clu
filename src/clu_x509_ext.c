/* clu_x509_ext -	X.509v3 certificate extensions from config sections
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

#include "clu_x509_ext.h"
#include "mbedtlsclu_common.h"

#include "mbedtls/asn1write.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "x509_create.h"

#include <arpa/inet.h>

#define EXT_BAD_INPUT	MBEDTLS_ERR_X509_BAD_INPUT_DATA

/* The extensions we write; they are added in the config section's order */
static const char* const ext_keys[] = {
	"basicConstraints", "subjectKeyIdentifier", "authorityKeyIdentifier",
	"keyUsage", "extendedKeyUsage", "nsCertType", "subjectAltName",
};

typedef struct named_bit {
	const char* name;
	unsigned int bit;
} named_bit;

static const named_bit key_usages[] = {
	{ "digitalSignature", MBEDTLS_X509_KU_DIGITAL_SIGNATURE },
	{ "nonRepudiation",   MBEDTLS_X509_KU_NON_REPUDIATION },
	{ "keyEncipherment",  MBEDTLS_X509_KU_KEY_ENCIPHERMENT },
	{ "dataEncipherment", MBEDTLS_X509_KU_DATA_ENCIPHERMENT },
	{ "keyAgreement",     MBEDTLS_X509_KU_KEY_AGREEMENT },
	{ "keyCertSign",      MBEDTLS_X509_KU_KEY_CERT_SIGN },
	{ "cRLSign",          MBEDTLS_X509_KU_CRL_SIGN },
	{ "encipherOnly",     MBEDTLS_X509_KU_ENCIPHER_ONLY },
	{ "decipherOnly",     MBEDTLS_X509_KU_DECIPHER_ONLY },
	{ NULL, 0 }
};

static const named_bit ns_cert_types[] = {
	{ "client",   MBEDTLS_X509_NS_CERT_TYPE_SSL_CLIENT },
	{ "server",   MBEDTLS_X509_NS_CERT_TYPE_SSL_SERVER },
	{ "email",    MBEDTLS_X509_NS_CERT_TYPE_EMAIL },
	{ "objsign",  MBEDTLS_X509_NS_CERT_TYPE_OBJECT_SIGNING },
	{ "reserved", MBEDTLS_X509_NS_CERT_TYPE_RESERVED },
	{ "sslCA",    MBEDTLS_X509_NS_CERT_TYPE_SSL_CA },
	{ "emailCA",  MBEDTLS_X509_NS_CERT_TYPE_EMAIL_CA },
	{ "objCA",    MBEDTLS_X509_NS_CERT_TYPE_OBJECT_SIGNING_CA },
	{ NULL, 0 }
};

typedef struct named_oid {
	const char* name;
	const char* oid;
	size_t len;
} named_oid;

#define NAMED_OID(name, oid)	{ name, oid, MBEDTLS_OID_SIZE(oid) }
static const named_oid ext_key_usages[] = {
	NAMED_OID("serverAuth",          MBEDTLS_OID_SERVER_AUTH),
	NAMED_OID("clientAuth",          MBEDTLS_OID_CLIENT_AUTH),
	NAMED_OID("codeSigning",         MBEDTLS_OID_CODE_SIGNING),
	NAMED_OID("emailProtection",     MBEDTLS_OID_EMAIL_PROTECTION),
	NAMED_OID("timeStamping",        MBEDTLS_OID_TIME_STAMPING),
	NAMED_OID("OCSPSigning",         MBEDTLS_OID_OCSP_SIGNING),
	NAMED_OID("anyExtendedKeyUsage", MBEDTLS_OID_ANY_EXTENDED_KEY_USAGE),
	{ NULL, NULL, 0 }
};

/* What the key identifiers need: the certificate being built and its issuer */
typedef struct ext_ctx {
	mbedtls_x509write_cert* crt;
	const mbedtls_x509_crt* issuer_crt;	/* NULL when self-signed by req */
	int self_signed;					/* the subject key is the issuer key */
} ext_ctx;

/* An extension value split on commas, with a leading "critical" removed */
typedef struct ext_value {
	const clu_conf* conf;
	const char* key;
	const char* raw;
	char** tokens;
	unsigned long count;
	unsigned long first;
	int critical;
} ext_value;

/* As openssl, an override (-extfile) replaces the config's section. from, if given, is set to the file used */
static const clu_conf* ext_file(const clu_ext_source* src, const char** section)
{
	*section = (src->override != NULL ? src->override_section : src->section);
	return (src->override != NULL ? src->override : (src->section != NULL ? src->conf : NULL));
}

static const char* ext_lookup(const clu_ext_source* src, const char* key, const clu_conf** from)
{
	const char* section;
	const clu_conf* file = ext_file(src, &section);

	if(from != NULL)
	{
		*from = file;
	}
	return (file == NULL ? NULL : clu_conf_get_in(file, section, key));
}

static int ext_error(const ext_value* v, const char* what, const char* token)
{
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error in extension %s = %s: %s%s%s\n", v->key, v->raw,
		what, (token != NULL ? " " : ""), (token != NULL ? token : ""));
	return EXT_BAD_INPUT;
}

static int ext_split(ext_value* v, const char* key, const char* raw)
{
	v->key = key;
	v->raw = raw;
	v->tokens = clu_split(raw, ",", -1, &v->count);
	v->first = 0;
	v->critical = 0;
	for(unsigned long i = 0; i < v->count; i++)
	{
		clu_trim(v->tokens[i]);
	}
	if(v->count > 0 && strcmp(v->tokens[0], "critical") == 0)
	{
		v->critical = 1;
		v->first = 1;
	}
	if(v->first == v->count)
	{
		clu_strv_free(v->tokens);
		v->tokens = NULL;
		return ext_error(v, "no value", NULL);
	}
	return 0;
}

static int ext_set(mbedtls_x509write_cert* crt, const char* oid, size_t oid_len, int critical,
	const unsigned char* val, size_t len)
{
	int ret = mbedtls_x509write_crt_set_extension(crt, oid, oid_len, critical, val, len);
	if(ret != 0)
	{
		clu_err(ret, "Adding an extension");
	}
	return ret;
}

/* Matches names case-insensitively, as the old parser did */
static int ext_bits(const ext_value* v, const named_bit* table, unsigned int* bits)
{
	*bits = 0;
	for(unsigned long i = v->first; i < v->count; i++)
	{
		const named_bit* nb = table;
		while(nb->name != NULL && strcasecmp(nb->name, v->tokens[i]) != 0)
		{
			nb++;
		}
		if(nb->name == NULL)
		{
			return ext_error(v, "unknown value", v->tokens[i]);
		}
		*bits |= nb->bit;
	}
	return 0;
}

static int parse_bool(const char* s, int* out)
{
	static const char* const yes[] = { "true", "yes", "y", NULL };
	static const char* const no[] = { "false", "no", "n", NULL };

	for(int i = 0; yes[i] != NULL; i++)
	{
		if(strcasecmp(s, yes[i]) == 0)
		{
			*out = 1;
			return 0;
		}
		if(strcasecmp(s, no[i]) == 0)
		{
			*out = 0;
			return 0;
		}
	}
	return -1;
}

static int add_basic_constraints(const ext_ctx* x, const ext_value* v)
{
	mbedtls_x509write_cert* crt = x->crt;
	unsigned char buf[16];
	unsigned char* c = buf + sizeof(buf);
	size_t len = 0;
	int ret;
	int is_ca = 0;
	long pathlen = -1;

	for(unsigned long i = v->first; i < v->count; i++)
	{
		const char* tok = v->tokens[i];
		const char* colon = strchr(tok, ':');
		if(colon != NULL && colon - tok == 2 && strncasecmp(tok, "CA", 2) == 0)
		{
			if(parse_bool(colon + 1, &is_ca) != 0)
			{
				return ext_error(v, "bad CA value", tok);
			}
		}
		else if(colon != NULL && colon - tok == 7 && strncasecmp(tok, "pathlen", 7) == 0)
		{
			char* end;
			pathlen = strtol(colon + 1, &end, 10);
			if(colon[1] == '\0' || *end != '\0' || pathlen < 0 || pathlen > INT_MAX)
			{
				return ext_error(v, "bad pathlen", tok);
			}
		}
		else
		{
			return ext_error(v, "unknown value", tok);
		}
	}

	/* DER: cA defaults to FALSE, and pathlen only means anything for a CA */
	if(is_ca)
	{
		if(pathlen >= 0)
		{
			MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_int(&c, buf, (int)pathlen));
		}
		MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_bool(&c, buf, 1));
	}
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	return ext_set(crt, MBEDTLS_OID_BASIC_CONSTRAINTS, MBEDTLS_OID_SIZE(MBEDTLS_OID_BASIC_CONSTRAINTS),
		v->critical, c, len);
}

#if defined(MBEDTLS_MD_CAN_SHA1)
/* openssl's ossl_x509_pubkey_hash: SHA-1 of the public key's BIT STRING contents */
static int key_hash(mbedtls_pk_context* key, unsigned char hash[20])
{
	unsigned char buf[MBEDTLS_MPI_MAX_SIZE * 2 + 32];
	unsigned char* c = buf + sizeof(buf);
	int len = mbedtls_pk_write_pubkey(&c, buf, key);

	if(len < 0)
	{
		return len;
	}
	return mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), c, (size_t)len, hash);
}
#endif

static int keyid_set(mbedtls_x509write_cert* crt, const char* oid, size_t oid_len, int critical,
	unsigned char* buf, unsigned char* c, size_t len)
{
	int ret;
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	return ext_set(crt, oid, oid_len, critical, c, len);
}

static int add_subject_key_identifier(const ext_ctx* x, const ext_value* v)
{
	if(v->count - v->first != 1 || (strcasecmp(v->tokens[v->first], "hash") != 0 &&
		strcasecmp(v->tokens[v->first], "none") != 0))
	{
		return ext_error(v, "expected hash or none", NULL);
	}
	if(strcasecmp(v->tokens[v->first], "none") == 0)
	{
		return 0;
	}
#if defined(MBEDTLS_MD_CAN_SHA1)
	{
		unsigned char hash[20];
		unsigned char buf[32];
		unsigned char* c = buf + sizeof(buf);
		size_t len = 0;
		int ret;

		if((ret = key_hash(x->crt->MBEDTLS_PRIVATE(subject_key), hash)) != 0)
		{
			clu_err(ret, "Hashing the subject key");
			return ret;
		}
		MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_octet_string(&c, buf, hash, sizeof(hash)));
		return ext_set(x->crt, MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER,
			MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER), v->critical, c, len);
	}
#else
	(void)x;
	return ext_error(v, "needs SHA-1, which this build lacks", NULL);
#endif
}

/*
 * As openssl's v2i_AUTHORITY_KEYID: keyid is the issuer's own SKI (a hash of the key when
 * self-signed); issuer adds the issuing certificate's issuer name and serial, when there is
 * no keyid. Both are left out of a self-signed certificate unless "always". An AKI that
 * comes out empty isn't written, as openssl drops it
 */
static int add_authority_key_identifier(const ext_ctx* x, const ext_value* v)
{
	int keyid = 0;
	int issuer = 0;
	const unsigned char* kid = NULL;
	size_t kid_len = 0;
	unsigned char* buf = NULL;
	unsigned char* c;
	size_t size;
	size_t len = 0;
	int ret = 0;
#if defined(MBEDTLS_MD_CAN_SHA1)
	unsigned char hash[20];
#endif

	if(v->count - v->first == 1 && strcmp(v->tokens[v->first], "none") == 0)
	{
		return 0;
	}
	for(unsigned long i = v->first; i < v->count; i++)
	{
		const char* t = v->tokens[i];
		if(strcmp(t, "keyid") == 0 || strcmp(t, "keyid:always") == 0)
		{
			keyid = (t[5] == ':' ? 2 : 1);
		}
		else if(strcmp(t, "issuer") == 0 || strcmp(t, "issuer:always") == 0)
		{
			issuer = (t[6] == ':' ? 2 : 1);
		}
		else
		{
			return ext_error(v, "unknown value", t);
		}
	}

	if(keyid == 2 || (keyid == 1 && !x->self_signed))
	{
		if(x->issuer_crt != NULL && x->issuer_crt->subject_key_id.len > 0)
		{
			kid = x->issuer_crt->subject_key_id.p;
			kid_len = x->issuer_crt->subject_key_id.len;
		}
		else if(x->issuer_crt == NULL)
		{
#if defined(MBEDTLS_MD_CAN_SHA1)
			if((ret = key_hash(x->crt->MBEDTLS_PRIVATE(issuer_key), hash)) != 0)
			{
				clu_err(ret, "Hashing the issuer key");
				return ret;
			}
			kid = hash;
			kid_len = sizeof(hash);
#else
			return ext_error(v, "needs SHA-1, which this build lacks", NULL);
#endif
		}
		if(keyid == 2 && kid == NULL)
		{
			return ext_error(v, "unable to get the issuer's key id: its certificate has no subjectKeyIdentifier", NULL);
		}
	}

	size = 64 + kid_len + (x->issuer_crt != NULL ? x->issuer_crt->issuer_raw.len : 1024) + MBEDTLS_X509_RFC5280_MAX_SERIAL_LEN;
	buf = xmalloc(size);
	c = buf + size;
	if(issuer == 2 || (issuer == 1 && kid == NULL && !x->self_signed))
	{
		size_t part = 0;

		/* [2] the issuing certificate's serial, then [1] GeneralNames { [4] its issuer name } */
		if(x->issuer_crt != NULL)
		{
			MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_raw_buffer(&c, buf, x->issuer_crt->serial.p, x->issuer_crt->serial.len));
		}
		else
		{
			MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_raw_buffer(&c, buf, x->crt->MBEDTLS_PRIVATE(serial), x->crt->MBEDTLS_PRIVATE(serial_len)));
			if(part == 0 || (*c & 0x80))
			{
				MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_raw_buffer(&c, buf, (const unsigned char*)"", 1));
			}
		}
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_len(&c, buf, part));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2));
		len += part;

		part = 0;
		if(x->issuer_crt != NULL)
		{
			MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_raw_buffer(&c, buf, x->issuer_crt->issuer_raw.p, x->issuer_crt->issuer_raw.len));
		}
		else
		{
			MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, clu_x509_write_names(&c, buf, x->crt->MBEDTLS_PRIVATE(issuer)));
		}
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_len(&c, buf, part));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 4));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_len(&c, buf, part));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 1));
		len += part;
	}
	if(kid != NULL)
	{
		size_t part = 0;
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_raw_buffer(&c, buf, kid, kid_len));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_len(&c, buf, part));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(part, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0));
		len += part;
	}
	if(len > 0)
	{
		ret = keyid_set(x->crt, MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER,
			MBEDTLS_OID_SIZE(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER), v->critical, buf, c, len);
	}
	goto exit;

cleanup:
	clu_err(ret, "Writing authorityKeyIdentifier");
exit:
	free(buf);
	return ret;
}

static int add_key_usage(const ext_ctx* x, const ext_value* v)
{
	mbedtls_x509write_cert* crt = x->crt;
	unsigned char buf[5];
	unsigned char ku[2];
	unsigned char* c = buf + sizeof(buf);
	unsigned int bits;
	int ret;

	if((ret = ext_bits(v, key_usages, &bits)) != 0)
	{
		return ret;
	}
	/* As mbedtls_x509write_crt_set_key_usage: decipherOnly is bit 8 */
	ku[0] = (unsigned char)(bits & 0xFF);
	ku[1] = (unsigned char)((bits >> 8) & 0xFF);
	if((ret = mbedtls_asn1_write_named_bitstring(&c, buf, ku, 9)) < 0)
	{
		return ret;
	}
	return ext_set(crt, MBEDTLS_OID_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_KEY_USAGE), v->critical, c, (size_t)ret);
}

static int add_ns_cert_type(const ext_ctx* x, const ext_value* v)
{
	mbedtls_x509write_cert* crt = x->crt;
	unsigned char buf[4];
	unsigned char* c = buf + sizeof(buf);
	unsigned char byte;
	unsigned int bits;
	int ret;

	if((ret = ext_bits(v, ns_cert_types, &bits)) != 0)
	{
		return ret;
	}
	byte = (unsigned char)bits;
	if((ret = mbedtls_asn1_write_named_bitstring(&c, buf, &byte, 8)) < 0)
	{
		return ret;
	}
	return ext_set(crt, MBEDTLS_OID_NS_CERT_TYPE, MBEDTLS_OID_SIZE(MBEDTLS_OID_NS_CERT_TYPE), v->critical, c, (size_t)ret);
}

/* Names from the table, or dotted OIDs as openssl allows */
static int add_ext_key_usage(const ext_ctx* x, const ext_value* v)
{
	mbedtls_x509write_cert* crt = x->crt;
	unsigned char buf[512];
	unsigned char* c = buf + sizeof(buf);
	size_t len = 0;
	int ret = 0;

	/* Written backwards, so walk the list from the end to keep its order */
	for(unsigned long i = v->count; i > v->first && ret >= 0; i--)
	{
		const char* tok = v->tokens[i - 1];
		const named_oid* no = ext_key_usages;
		mbedtls_asn1_buf oid = { 0 };
		const unsigned char* p;
		size_t oid_len;

		while(no->name != NULL && strcasecmp(no->name, tok) != 0)
		{
			no++;
		}
		if(no->name != NULL)
		{
			p = (const unsigned char*)no->oid;
			oid_len = no->len;
		}
		else if(tok[0] >= '0' && tok[0] <= '9' && mbedtls_oid_from_numeric_string(&oid, tok, strlen(tok)) == 0)
		{
			p = oid.p;
			oid_len = oid.len;
		}
		else
		{
			return ext_error(v, "unknown value", tok);
		}
		ret = mbedtls_asn1_write_oid(&c, buf, (const char*)p, oid_len);
		mbedtls_free(oid.p);
		if(ret >= 0)
		{
			len += (size_t)ret;
		}
	}
	if(ret < 0)
	{
		clu_err(ret, "Writing extendedKeyUsage");
		return ret;
	}
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	return ext_set(crt, MBEDTLS_OID_EXTENDED_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE),
		v->critical, c, len);
}

/* One GeneralName: an implicitly tagged primitive value */
typedef struct gen_name {
	unsigned char tag;
	const unsigned char* data;
	size_t len;
	unsigned char* owned;
} gen_name;

typedef struct gen_names {
	gen_name* v;
	size_t count;
	size_t cap;
} gen_names;

static void gen_names_free(gen_names* names)
{
	for(size_t i = 0; i < names->count; i++)
	{
		mbedtls_free(names->v[i].owned);
	}
	free(names->v);
}

static gen_name* gen_names_push(gen_names* names)
{
	if(names->count == names->cap)
	{
		size_t cap = (names->cap == 0 ? 4 : names->cap * 2);
		gen_name* bigger = xmalloc(cap * sizeof(*bigger));
		if(names->v != NULL)
		{
			memcpy(bigger, names->v, names->count * sizeof(*bigger));
			free(names->v);
		}
		names->v = bigger;
		names->cap = cap;
	}
	memset(&names->v[names->count], 0, sizeof(gen_name));
	return &names->v[names->count++];
}

/* type is DNS, IP, email, URI or RID; a ".suffix" (DNS.1 in a section) is ignored */
static int san_add(gen_names* names, const ext_value* v, const char* type, size_t type_len, const char* value)
{
	static const struct { const char* name; unsigned char tag; } types[] = {
		{ "email", 1 }, { "DNS", 2 }, { "URI", 6 }, { "IP", 7 }, { "RID", 8 },
		{ "otherName", 0 }, { "dirName", 4 }, { NULL, 0 }
	};
	unsigned char ip[16];
	gen_name* gn;
	int t = 0;

	while(types[t].name != NULL && (strlen(types[t].name) != type_len ||
		strncasecmp(types[t].name, type, type_len) != 0))
	{
		t++;
	}
	if(types[t].name == NULL)
	{
		return ext_error(v, "unknown name type in", type);
	}
	if(types[t].tag == 0 || types[t].tag == 4)
	{
		return ext_error(v, "unsupported name type", types[t].name);
	}
	if(value[0] == '\0')
	{
		return ext_error(v, "missing value for", types[t].name);
	}
	if(types[t].tag == 1 && (strcmp(value, "copy") == 0 || strcmp(value, "move") == 0))
	{
		return ext_error(v, "email:copy and email:move are unsupported", NULL);
	}

	gn = gen_names_push(names);
	gn->tag = MBEDTLS_ASN1_CONTEXT_SPECIFIC | types[t].tag;
	gn->data = (const unsigned char*)value;
	gn->len = strlen(value);
	if(types[t].tag == 7)
	{
		if(inet_pton(AF_INET, value, ip) == 1)
		{
			gn->len = 4;
		}
		else if(inet_pton(AF_INET6, value, ip) == 1)
		{
			gn->len = 16;
		}
		else
		{
			names->count--;
			return ext_error(v, "bad IP address", value);
		}
		gn->owned = mbedtls_calloc(1, gn->len);
		if(gn->owned == NULL)
		{
			names->count--;
			return MBEDTLS_ERR_X509_ALLOC_FAILED;
		}
		memcpy(gn->owned, ip, gn->len);
		gn->data = gn->owned;
	}
	else if(types[t].tag == 8)
	{
		mbedtls_asn1_buf oid = { 0 };
		if(value[0] < '0' || value[0] > '9' || mbedtls_oid_from_numeric_string(&oid, value, strlen(value)) != 0)
		{
			names->count--;
			return ext_error(v, "bad OID", value);
		}
		gn->owned = oid.p;
		gn->data = oid.p;
		gn->len = oid.len;
	}
	return 0;
}

/* Inline "type:value, ..." or "@section" whose keys are types (DNS.1 = ...), as openssl */
static int san_collect(gen_names* names, const ext_value* v)
{
	const char* first = v->tokens[v->first];
	int ret = 0;

	if(first[0] == '@')
	{
		const char* section = first + 1;
		const char* key;
		const char* value;
		size_t pos = 0;

		if(v->count - v->first != 1)
		{
			return ext_error(v, "@section must be the only value", NULL);
		}
		if(!clu_conf_has_section(v->conf, section))
		{
			return ext_error(v, "missing section", section);
		}
		while(ret == 0 && clu_conf_next(v->conf, section, &pos, &key, &value))
		{
			const char* dot = strchr(key, '.');
			ret = san_add(names, v, key, (dot != NULL ? (size_t)(dot - key) : strlen(key)), value);
		}
		return ret;
	}
	for(unsigned long i = v->first; i < v->count && ret == 0; i++)
	{
		const char* tok = v->tokens[i];
		const char* colon = strchr(tok, ':');
		if(colon == NULL)
		{
			return ext_error(v, "expected type:value, got", tok);
		}
		ret = san_add(names, v, tok, (size_t)(colon - tok), colon + 1);
	}
	return ret;
}

static int add_subject_alt_name(const ext_ctx* x, const ext_value* v)
{
	mbedtls_x509write_cert* crt = x->crt;
	gen_names names = { 0 };
	unsigned char* buf = NULL;
	unsigned char* c;
	size_t size = 8;
	size_t len = 0;
	int ret;

	if((ret = san_collect(&names, v)) != 0)
	{
		goto exit;
	}
	if(names.count == 0)
	{
		ret = ext_error(v, "no names", NULL);
		goto exit;
	}
	for(size_t i = 0; i < names.count; i++)
	{
		size += names.v[i].len + 8;
	}
	buf = xmalloc(size);
	c = buf + size;
	/* Written backwards, so walk the list from the end to keep its order */
	for(size_t i = names.count; i > 0; i--)
	{
		const gen_name* gn = &names.v[i - 1];
		size_t gn_len = 0;
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(gn_len, mbedtls_asn1_write_raw_buffer(&c, buf, gn->data, gn->len));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(gn_len, mbedtls_asn1_write_len(&c, buf, gn_len));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(gn_len, mbedtls_asn1_write_tag(&c, buf, gn->tag));
		len += gn_len;
	}
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	ret = ext_set(crt, MBEDTLS_OID_SUBJECT_ALT_NAME, MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), v->critical, c, len);
	goto exit;

cleanup:
	clu_err(ret, "Writing subjectAltName");
exit:
	free(buf);
	gen_names_free(&names);
	return ret;
}

typedef int (*ext_adder)(const ext_ctx* x, const ext_value* v);

/* Same order as ext_keys */
static const ext_adder adders[] = {
	add_basic_constraints, add_subject_key_identifier, add_authority_key_identifier,
	add_key_usage, add_ext_key_usage, add_ns_cert_type, add_subject_alt_name,
};
#define EXT_COUNT	(sizeof(ext_keys) / sizeof(ext_keys[0]))

int clu_x509_has_extensions(const clu_ext_source* src)
{
	for(size_t i = 0; i < EXT_COUNT; i++)
	{
		if(ext_lookup(src, ext_keys[i], NULL) != NULL)
		{
			return 1;
		}
	}
	return 0;
}

static int ext_index(const char* key)
{
	for(size_t i = 0; i < EXT_COUNT; i++)
	{
		if(strcmp(ext_keys[i], key) == 0)
		{
			return (int)i;
		}
	}
	return -1;
}

static int ext_add(const ext_ctx* x, int i, const char* raw, const clu_conf* from)
{
	ext_value v;
	int ret;

	if((ret = ext_split(&v, ext_keys[i], raw)) != 0)
	{
		return ret;
	}
	v.conf = from;
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG, "Adding %s = %s\n", ext_keys[i], raw);
	ret = adders[i](x, &v);
	clu_strv_free(v.tokens);
	return ret;
}

/* Whether two keys have the same public part */
static int same_public_key(mbedtls_pk_context* a, mbedtls_pk_context* b)
{
	unsigned char ba[MBEDTLS_MPI_MAX_SIZE * 2 + 32];
	unsigned char bb[MBEDTLS_MPI_MAX_SIZE * 2 + 32];
	unsigned char* ca = ba + sizeof(ba);
	unsigned char* cb = bb + sizeof(bb);
	int la;
	int lb;

	if(a == b)
	{
		return 1;
	}
	la = mbedtls_pk_write_pubkey(&ca, ba, a);
	lb = mbedtls_pk_write_pubkey(&cb, bb, b);
	return la > 0 && la == lb && memcmp(ca, cb, (size_t)la) == 0;
}

int clu_x509_add_extensions(mbedtls_x509write_cert* crt, const clu_ext_source* src)
{
	ext_ctx x;
	int seen[EXT_COUNT] = { 0 };
	int order[EXT_COUNT];
	const clu_conf* from[EXT_COUNT];
	const char* value[EXT_COUNT];
	int n = 0;
	int ski = ext_index("subjectKeyIdentifier");
	int aki = ext_index("authorityKeyIdentifier");
	int ski_at = -1;
	int aki_at = -1;
	const clu_conf* file;
	const char* section;
	const char* key;
	const char* raw;
	size_t pos;
	int ret = 0;

	x.crt = crt;
	x.issuer_crt = src->issuer_crt;
	x.self_signed = same_public_key(crt->MBEDTLS_PRIVATE(subject_key), crt->MBEDTLS_PRIVATE(issuer_key));

	/* In the section's order */
	file = ext_file(src, &section);
	pos = 0;
	while(file != NULL && clu_conf_next(file, section, &pos, &key, &raw))
	{
		int i = ext_index(key);
		if(i >= 0 && !seen[i])
		{
			seen[i] = 1;
			order[n] = i;
			value[n] = raw;
			from[n] = file;
			n++;
		}
	}
	/* When the config lists the AKI first, openssl swaps it with the SKI */
	for(int k = 0; k < n; k++)
	{
		ski_at = (order[k] == ski ? k : ski_at);
		aki_at = (order[k] == aki ? k : aki_at);
	}
	if(aki_at >= 0 && ski_at > aki_at)
	{
		const char* v = value[aki_at];
		const clu_conf* f = from[aki_at];
		order[aki_at] = ski;
		value[aki_at] = value[ski_at];
		from[aki_at] = from[ski_at];
		order[ski_at] = aki;
		value[ski_at] = v;
		from[ski_at] = f;
	}

	/* openssl's defaults for a v3 certificate: SKI, then AKI unless self-signed */
	if(!seen[ski])
	{
		order[n] = ski;
		value[n] = "hash";
		from[n++] = NULL;
	}
	if(!seen[aki] && !x.self_signed)
	{
		order[n] = aki;
		value[n] = "keyid, issuer";
		from[n++] = NULL;
	}

	for(int k = 0; k < n && ret == 0; k++)
	{
		ret = ext_add(&x, order[k], value[k], from[k]);
	}
	return ret;
}
