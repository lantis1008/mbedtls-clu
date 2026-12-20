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
#include "mbedtls/pem.h"
#include "x509_create.h"

#include <arpa/inet.h>

#define EXT_BAD_INPUT	MBEDTLS_ERR_X509_BAD_INPUT_DATA

/* The extensions we write; they are added in the config section's order */
static const char* const ext_keys[] = {
	"basicConstraints", "subjectKeyIdentifier", "authorityKeyIdentifier",
	"keyUsage", "extendedKeyUsage", "nsCertType", "subjectAltName",
};
#define EXT_OID(o)	{ o, MBEDTLS_OID_SIZE(o) }
/* Same order as ext_keys */
static const struct { const char* oid; size_t len; } ext_oids[] = {
	EXT_OID(MBEDTLS_OID_BASIC_CONSTRAINTS), EXT_OID(MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER),
	EXT_OID(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER), EXT_OID(MBEDTLS_OID_KEY_USAGE),
	EXT_OID(MBEDTLS_OID_EXTENDED_KEY_USAGE), EXT_OID(MBEDTLS_OID_NS_CERT_TYPE),
	EXT_OID(MBEDTLS_OID_SUBJECT_ALT_NAME),
};
enum { EXT_SKI = 1, EXT_AKI = 2 };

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
/* The writer is a certificate's (crt), a request's (csr) or a CRL's (crl) */
typedef struct ext_ctx {
	mbedtls_x509write_cert* crt;
	mbedtls_x509write_csr* csr;
	clu_x509write_crl* crl;
	mbedtls_pk_context* subject_key;	/* NULL for a CRL */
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

static int ext_set(const ext_ctx* x, const char* oid, size_t oid_len, int critical,
	const unsigned char* val, size_t len)
{
	int ret = (x->csr != NULL ? mbedtls_x509write_csr_set_extension(x->csr, oid, oid_len, critical, val, len) :
		x->crl != NULL ? clu_x509write_crl_set_extension(x->crl, oid, oid_len, critical, val, len) :
		mbedtls_x509write_crt_set_extension(x->crt, oid, oid_len, critical, val, len));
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
	return ext_set(x, MBEDTLS_OID_BASIC_CONSTRAINTS, MBEDTLS_OID_SIZE(MBEDTLS_OID_BASIC_CONSTRAINTS),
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

static int keyid_set(const ext_ctx* x, const char* oid, size_t oid_len, int critical,
	unsigned char* buf, unsigned char* c, size_t len)
{
	int ret;
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	return ext_set(x, oid, oid_len, critical, c, len);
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
		/* openssl writes it, empty, into a request */
		return (x->csr == NULL ? 0 : ext_set(x, MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER,
			MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER), v->critical, (const unsigned char*)"\x04", 2));
	}
	if(x->subject_key == NULL)
	{
		return ext_error(v, "no subject details", NULL);
	}
#if defined(MBEDTLS_MD_CAN_SHA1)
	{
		unsigned char hash[20];
		unsigned char buf[32];
		unsigned char* c = buf + sizeof(buf);
		size_t len = 0;
		int ret;

		if((ret = key_hash(x->subject_key, hash)) != 0)
		{
			clu_err(ret, "Hashing the subject key");
			return ret;
		}
		MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_octet_string(&c, buf, hash, sizeof(hash)));
		return ext_set(x, MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER,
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
		/* openssl writes it, empty, into a request */
		return (x->csr == NULL ? 0 : ext_set(x, MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER,
			MBEDTLS_OID_SIZE(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER), v->critical, (const unsigned char*)"\x30", 2));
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
	if(x->csr != NULL)
	{
		return ext_error(v, "no issuer certificate", NULL);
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
		ret = keyid_set(x, MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER,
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
	return ext_set(x, MBEDTLS_OID_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_KEY_USAGE), v->critical, c, (size_t)ret);
}

static int add_ns_cert_type(const ext_ctx* x, const ext_value* v)
{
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
	return ext_set(x, MBEDTLS_OID_NS_CERT_TYPE, MBEDTLS_OID_SIZE(MBEDTLS_OID_NS_CERT_TYPE), v->critical, c, (size_t)ret);
}

/* Names from the table, or dotted OIDs as openssl allows */
static int add_ext_key_usage(const ext_ctx* x, const ext_value* v)
{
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
	return ext_set(x, MBEDTLS_OID_EXTENDED_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE),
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
	ret = ext_set(x, MBEDTLS_OID_SUBJECT_ALT_NAME, MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), v->critical, c, len);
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

int clu_ext_copy_parse(const char* value, int* copy)
{
	if(value == NULL || strcasecmp(value, "none") == 0)
	{
		*copy = CLU_EXT_COPY_NONE;
	}
	else if(strcasecmp(value, "copy") == 0)
	{
		*copy = CLU_EXT_COPY_ADD;
	}
	else if(strcasecmp(value, "copyall") == 0)
	{
		*copy = CLU_EXT_COPY_ALL;
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Invalid extension copy option: \"%s\"\n", value);
		return -1;
	}
	return 0;
}

int clu_x509_has_extensions(const clu_ext_source* src)
{
	size_t pos = 0;
	const char* key;
	const char* raw;

	for(size_t i = 0; i < EXT_COUNT; i++)
	{
		if(ext_lookup(src, ext_keys[i], NULL) != NULL)
		{
			return 1;
		}
	}
	return clu_conf_next(src->addext, NULL, &pos, &key, &raw);
}

/* One extension to write: from a config value (kind is its ext_keys index), or DER copied from a request (kind -1) */
typedef struct ext_entry {
	int kind;
	const char* value;
	const clu_conf* from;
	const unsigned char* oid;
	size_t oid_len;
	int critical;
	const unsigned char* der;
	size_t der_len;
} ext_entry;

typedef struct ext_list {
	ext_entry* v;
	size_t count;
	size_t cap;
} ext_list;

static ext_entry* list_push(ext_list* l)
{
	if(l->count == l->cap)
	{
		size_t cap = (l->cap == 0 ? 8 : l->cap * 2);
		ext_entry* bigger = xmalloc(cap * sizeof(*bigger));
		if(l->v != NULL)
		{
			memcpy(bigger, l->v, l->count * sizeof(*bigger));
			free(l->v);
		}
		l->v = bigger;
		l->cap = cap;
	}
	memset(&l->v[l->count], 0, sizeof(ext_entry));
	return &l->v[l->count++];
}

static void list_push_conf(ext_list* l, int kind, const char* value, const clu_conf* from)
{
	ext_entry* e = list_push(l);
	e->kind = kind;
	e->value = value;
	e->from = from;
	e->oid = (const unsigned char*)ext_oids[kind].oid;
	e->oid_len = ext_oids[kind].len;
}

static long list_find(const ext_list* l, const unsigned char* oid, size_t oid_len)
{
	for(size_t i = 0; i < l->count; i++)
	{
		if(l->v[i].oid_len == oid_len && memcmp(l->v[i].oid, oid, oid_len) == 0)
		{
			return (long)i;
		}
	}
	return -1;
}

static long list_find_kind(const ext_list* l, int kind)
{
	return list_find(l, (const unsigned char*)ext_oids[kind].oid, ext_oids[kind].len);
}

static void list_remove(ext_list* l, long i)
{
	memmove(&l->v[i], &l->v[i + 1], (l->count - (size_t)i - 1) * sizeof(ext_entry));
	l->count--;
}

/* An extension of a request: critical points at its BOOLEAN's value byte, or is NULL */
typedef int (*req_ext_fn)(void* ctx, const unsigned char* oid, size_t oid_len, unsigned char* critical,
	const unsigned char* val, size_t val_len);

/* Call fn for each extension in the extensionRequest attribute of a CertificationRequestInfo */
static int req_ext_walk(unsigned char* p, size_t cri_len, req_ext_fn fn, void* ctx)
{
	const unsigned char* end = p + cri_len;
	const unsigned char* attrs_end;
	size_t len;
	int ret;

	/* version, subject, subjectPKInfo, [0] attributes */
	if((ret = mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) != 0)
	{
		return ret;
	}
	end = p + len;
	if((ret = mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_INTEGER)) != 0)
	{
		return ret;
	}
	p += len;
	for(int i = 0; i < 2; i++)
	{
		if((ret = mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) != 0)
		{
			return ret;
		}
		p += len;
	}
	if(p == end)
	{
		return 0;
	}
	if((ret = mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED)) != 0)
	{
		return ret;
	}
	attrs_end = p + len;
	while(p < attrs_end)
	{
		const unsigned char* attr_end;
		const unsigned char* exts_end;

		if((ret = mbedtls_asn1_get_tag(&p, attrs_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) != 0)
		{
			return ret;
		}
		attr_end = p + len;
		if((ret = mbedtls_asn1_get_tag(&p, attr_end, &len, MBEDTLS_ASN1_OID)) != 0)
		{
			return ret;
		}
		if(MBEDTLS_OID_CMP_RAW(MBEDTLS_OID_PKCS9_CSR_EXT_REQ, p, len) != 0)
		{
			p = (unsigned char*)attr_end;
			continue;
		}
		p += len;
		/* SET { Extensions } */
		if((ret = mbedtls_asn1_get_tag(&p, attr_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET)) != 0 ||
			(ret = mbedtls_asn1_get_tag(&p, attr_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) != 0)
		{
			return ret;
		}
		exts_end = p + len;
		while(p < exts_end)
		{
			const unsigned char* ext_end;
			const unsigned char* oid;
			size_t oid_len;
			unsigned char* critical = NULL;

			if((ret = mbedtls_asn1_get_tag(&p, exts_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) != 0)
			{
				return ret;
			}
			ext_end = p + len;
			if((ret = mbedtls_asn1_get_tag(&p, ext_end, &len, MBEDTLS_ASN1_OID)) != 0)
			{
				return ret;
			}
			oid = p;
			oid_len = len;
			p += len;
			if(ext_end - p >= 3 && p[0] == MBEDTLS_ASN1_BOOLEAN && p[1] == 1)
			{
				critical = p + 2;
				p += 3;
			}
			if((ret = mbedtls_asn1_get_tag(&p, ext_end, &len, MBEDTLS_ASN1_OCTET_STRING)) != 0)
			{
				return ret;
			}
			if((ret = fn(ctx, oid, oid_len, critical, p, len)) != 0)
			{
				return ret;
			}
			p = (unsigned char*)ext_end;
		}
		p = (unsigned char*)attr_end;
	}
	return 0;
}

static int clear_critical(void* ctx, const unsigned char* oid, size_t oid_len, unsigned char* critical,
	const unsigned char* val, size_t val_len)
{
	(void)ctx; (void)oid; (void)oid_len; (void)val; (void)val_len;
	if(critical != NULL)
	{
		*critical = 0;
	}
	return 0;
}

static int accept_ext(void* ctx, const mbedtls_x509_csr* csr, const mbedtls_x509_buf* oid, int critical,
	const unsigned char* p, const unsigned char* end)
{
	(void)ctx; (void)csr; (void)oid; (void)critical; (void)p; (void)end;
	return 0;
}

/* Parse a copy with no critical flags, then put the request's own bytes back (they are the same length) */
int clu_csr_parse_der(mbedtls_x509_csr* csr, const unsigned char* der, size_t len)
{
	unsigned char* copy;
	unsigned char* p;
	size_t seq_len;
	int ret = mbedtls_x509_csr_parse_der_with_ext_cb(csr, der, len, accept_ext, NULL);

	if(ret != MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE)
	{
		return ret;
	}
	mbedtls_x509_csr_free(csr);
	mbedtls_x509_csr_init(csr);
	copy = xmalloc(len);
	memcpy(copy, der, len);
	p = copy;
	if((ret = mbedtls_asn1_get_tag(&p, copy + len, &seq_len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) == 0 &&
		(ret = req_ext_walk(p, (size_t)(copy + len - p), clear_critical, NULL)) == 0 &&
		(ret = mbedtls_x509_csr_parse_der_with_ext_cb(csr, copy, len, accept_ext, NULL)) == 0 &&
		csr->raw.len <= len)
	{
		memcpy(csr->raw.p, der, csr->raw.len);
	}
	free(copy);
	return ret;
}

int clu_csr_verify(const mbedtls_x509_csr* csr)
{
	unsigned char hash[MBEDTLS_MD_MAX_SIZE];
	const mbedtls_md_info_t* md = mbedtls_md_info_from_type(csr->MBEDTLS_PRIVATE(sig_md));
	int ret;

	if(md == NULL)
	{
		return MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG;
	}
	if((ret = mbedtls_md(md, csr->cri.p, csr->cri.len, hash)) != 0)
	{
		return ret;
	}
	return mbedtls_pk_verify_ext(csr->MBEDTLS_PRIVATE(sig_pk), csr->MBEDTLS_PRIVATE(sig_opts),
		(mbedtls_pk_context*)&csr->pk, csr->MBEDTLS_PRIVATE(sig_md), hash, mbedtls_md_get_size(md),
		csr->MBEDTLS_PRIVATE(sig).p, csr->MBEDTLS_PRIVATE(sig).len);
}

int clu_crl_verify(const mbedtls_x509_crl* crl, const mbedtls_pk_context* key)
{
	unsigned char hash[MBEDTLS_MD_MAX_SIZE];
	const mbedtls_md_info_t* md = mbedtls_md_info_from_type(crl->MBEDTLS_PRIVATE(sig_md));
	int ret;

	if(md == NULL)
	{
		return MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG;
	}
	if((ret = mbedtls_md(md, crl->tbs.p, crl->tbs.len, hash)) != 0)
	{
		return ret;
	}
	return mbedtls_pk_verify_ext(crl->MBEDTLS_PRIVATE(sig_pk), crl->MBEDTLS_PRIVATE(sig_opts),
		(mbedtls_pk_context*)key, crl->MBEDTLS_PRIVATE(sig_md), hash, mbedtls_md_get_size(md),
		crl->MBEDTLS_PRIVATE(sig).p, crl->MBEDTLS_PRIVATE(sig).len);
}

int clu_csr_parse_file(mbedtls_x509_csr* csr, const char* path)
{
	size_t len;
	char* data = clu_read_file(path, &len);
	int ret;

	if(data == NULL)
	{
		return MBEDTLS_ERR_X509_FILE_IO_ERROR;
	}
	if(strstr(data, "-----BEGIN ") != NULL)
	{
		mbedtls_pem_context pem;
		size_t used;

		mbedtls_pem_init(&pem);
		ret = mbedtls_pem_read_buffer(&pem, "-----BEGIN CERTIFICATE REQUEST-----", "-----END CERTIFICATE REQUEST-----",
			(const unsigned char*)data, NULL, 0, &used);
		if(ret == MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT)
		{
			ret = mbedtls_pem_read_buffer(&pem, "-----BEGIN NEW CERTIFICATE REQUEST-----",
				"-----END NEW CERTIFICATE REQUEST-----", (const unsigned char*)data, NULL, 0, &used);
		}
		if(ret == 0)
		{
			const unsigned char* der = mbedtls_pem_get_buffer(&pem, &len);
			ret = clu_csr_parse_der(csr, der, len);
		}
		mbedtls_pem_free(&pem);
	}
	else
	{
		ret = clu_csr_parse_der(csr, (const unsigned char*)data, len);
	}
	free(data);
	return ret;
}

typedef struct copy_ctx {
	ext_list* l;
	int copy;
} copy_ctx;

/* As openssl's copy_extensions: copy adds those the list lacks; copyall replaces them, appending the request's */
static int copy_one(void* ctx, const unsigned char* oid, size_t oid_len, unsigned char* critical,
	const unsigned char* val, size_t val_len)
{
	copy_ctx* c = ctx;
	long at = list_find(c->l, oid, oid_len);
	ext_entry* e;

	if(at >= 0 && c->copy != CLU_EXT_COPY_ALL)
	{
		return 0;
	}
	for(; at >= 0; at = list_find(c->l, oid, oid_len))
	{
		list_remove(c->l, at);
	}
	e = list_push(c->l);
	e->kind = -1;
	e->oid = oid;
	e->oid_len = oid_len;
	e->critical = (critical != NULL && *critical != 0);
	e->der = val;
	e->der_len = val_len;
	return 0;
}

static int copy_request_extensions(ext_list* l, const mbedtls_x509_csr* csr, int copy)
{
	copy_ctx c = { l, copy };
	int ret = req_ext_walk(csr->cri.p, csr->cri.len, copy_one, &c);

	if(ret != 0)
	{
		clu_err(ret, "Reading the request's extensions");
	}
	return ret;
}

/* The extensions in openssl's order: the section's, then -addext's, the request's, and the defaults */
static int ext_build(const ext_ctx* x, const clu_ext_source* src)
{
	ext_list l = { 0 };
	const clu_conf* file;
	const char* section;
	const char* key;
	const char* raw;
	size_t pos = 0;
	long ski_at;
	long aki_at;
	int ret = 0;

	file = ext_file(src, &section);
	while(file != NULL && clu_conf_next(file, section, &pos, &key, &raw))
	{
		int i = ext_index(key);
		if(i >= 0 && list_find_kind(&l, i) < 0)
		{
			list_push_conf(&l, i, raw, file);
		}
	}
	/* Each -addext replaces the section's value, moving it to the end */
	pos = 0;
	while(clu_conf_next(src->addext, NULL, &pos, &key, &raw))
	{
		int i = ext_index(key);
		long at;
		if(i < 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error in extension %s = %s: unknown extension name\n", key, raw);
			ret = EXT_BAD_INPUT;
			goto exit;
		}
		if((at = list_find_kind(&l, i)) >= 0)
		{
			list_remove(&l, at);
		}
		list_push_conf(&l, i, raw, src->addext);
	}
	/* When the config lists the AKI first, openssl swaps it with the SKI */
	ski_at = list_find_kind(&l, EXT_SKI);
	aki_at = list_find_kind(&l, EXT_AKI);
	if(aki_at >= 0 && ski_at > aki_at)
	{
		ext_entry t = l.v[aki_at];
		l.v[aki_at] = l.v[ski_at];
		l.v[ski_at] = t;
	}
	if(x->crt != NULL && src->request != NULL && src->copy != CLU_EXT_COPY_NONE &&
		(ret = copy_request_extensions(&l, src->request, src->copy)) != 0)
	{
		goto exit;
	}
	/* openssl's defaults for a v3 certificate: SKI, then AKI unless self-signed */
	if(x->crt != NULL && !src->no_default_key_ids)
	{
		if(list_find_kind(&l, EXT_SKI) < 0)
		{
			list_push_conf(&l, EXT_SKI, "hash", NULL);
		}
		if(list_find_kind(&l, EXT_AKI) < 0 && !x->self_signed)
		{
			list_push_conf(&l, EXT_AKI, "keyid, issuer", NULL);
		}
	}

	for(size_t k = 0; k < l.count && ret == 0; k++)
	{
		const ext_entry* e = &l.v[k];
		if(e->kind >= 0)
		{
			ret = ext_add(x, e->kind, e->value, e->from);
		}
		/* A copied empty AKI is dropped from a certificate, as openssl does */
		else if(!(MBEDTLS_OID_CMP_RAW(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER, e->oid, e->oid_len) == 0 &&
			e->der_len == 2 && e->der[0] == 0x30 && e->der[1] == 0))
		{
			ret = ext_set(x, (const char*)e->oid, e->oid_len, e->critical, e->der, e->der_len);
		}
	}

exit:
	free(l.v);
	return ret;
}

int clu_x509_add_extensions(mbedtls_x509write_cert* crt, const clu_ext_source* src)
{
	ext_ctx x = { 0 };

	x.crt = crt;
	x.subject_key = crt->MBEDTLS_PRIVATE(subject_key);
	x.issuer_crt = src->issuer_crt;
	x.self_signed = same_public_key(crt->MBEDTLS_PRIVATE(subject_key), crt->MBEDTLS_PRIVATE(issuer_key));
	return ext_build(&x, src);
}

int clu_x509_add_csr_extensions(mbedtls_x509write_csr* csr, const clu_ext_source* src)
{
	ext_ctx x = { 0 };

	x.csr = csr;
	x.subject_key = csr->MBEDTLS_PRIVATE(key);
	return ext_build(&x, src);
}

int clu_x509_add_crl_extensions(clu_x509write_crl* crl, const clu_ext_source* src)
{
	ext_ctx x = { 0 };

	x.crl = crl;
	x.issuer_crt = src->issuer_crt;
	return ext_build(&x, src);
}
