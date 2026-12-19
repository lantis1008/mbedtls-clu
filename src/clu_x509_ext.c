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
#include "mbedtls/oid.h"

#define EXT_BAD_INPUT	MBEDTLS_ERR_X509_BAD_INPUT_DATA

/* The extensions we write, in the order we add them */
static const char* const ext_keys[] = {
	"basicConstraints", "subjectKeyIdentifier", "authorityKeyIdentifier",
	"keyUsage", "extendedKeyUsage", "nsCertType",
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

/* An extension value split on commas, with a leading "critical" removed */
typedef struct ext_value {
	const char* key;
	const char* raw;
	char** tokens;
	unsigned long count;
	unsigned long first;
	int critical;
} ext_value;

static const char* ext_lookup(const clu_ext_source* src, const char* key)
{
	const char* value = NULL;

	if(src->override != NULL)
	{
		value = clu_conf_get_in(src->override, src->override_section, key);
	}
	if(value == NULL && src->section != NULL)
	{
		value = clu_conf_get_in(src->conf, src->section, key);
	}
	return value;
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

static int add_basic_constraints(mbedtls_x509write_cert* crt, const ext_value* v)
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
	return ext_set(crt, MBEDTLS_OID_BASIC_CONSTRAINTS, MBEDTLS_OID_SIZE(MBEDTLS_OID_BASIC_CONSTRAINTS),
		v->critical, c, len);
}

/* mbedtls always writes key identifiers non-critical, as RFC 5280 requires */
static int add_subject_key_identifier(mbedtls_x509write_cert* crt, const ext_value* v)
{
	int ret = 0;

	if(v->count - v->first != 1 || (strcasecmp(v->tokens[v->first], "hash") != 0 &&
		strcasecmp(v->tokens[v->first], "none") != 0))
	{
		return ext_error(v, "expected hash or none", NULL);
	}
	if(strcasecmp(v->tokens[v->first], "hash") == 0)
	{
#if defined(MBEDTLS_MD_CAN_SHA1)
		if((ret = mbedtls_x509write_crt_set_subject_key_identifier(crt)) != 0)
		{
			clu_err(ret, "Adding the subject key identifier");
		}
#else
		return ext_error(v, "needs SHA-1, which this build lacks", NULL);
#endif
	}
	return ret;
}

/* issuer is accepted, but only the key id is written */
static int add_authority_key_identifier(mbedtls_x509write_cert* crt, const ext_value* v)
{
	static const char* const known[] = { "keyid", "keyid:always", "issuer", "issuer:always", NULL };
	int ret = 0;
	int set = 0;

	for(unsigned long i = v->first; i < v->count; i++)
	{
		int k = 0;
		if(strcasecmp(v->tokens[i], "none") == 0)
		{
			continue;
		}
		while(known[k] != NULL && strcasecmp(known[k], v->tokens[i]) != 0)
		{
			k++;
		}
		if(known[k] == NULL)
		{
			return ext_error(v, "unknown value", v->tokens[i]);
		}
		set = 1;
	}
	if(set)
	{
#if defined(MBEDTLS_MD_CAN_SHA1)
		if((ret = mbedtls_x509write_crt_set_authority_key_identifier(crt)) != 0)
		{
			clu_err(ret, "Adding the authority key identifier");
		}
#else
		return ext_error(v, "needs SHA-1, which this build lacks", NULL);
#endif
	}
	return ret;
}

static int add_key_usage(mbedtls_x509write_cert* crt, const ext_value* v)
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
	return ext_set(crt, MBEDTLS_OID_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_KEY_USAGE), v->critical, c, (size_t)ret);
}

static int add_ns_cert_type(mbedtls_x509write_cert* crt, const ext_value* v)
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
	return ext_set(crt, MBEDTLS_OID_NS_CERT_TYPE, MBEDTLS_OID_SIZE(MBEDTLS_OID_NS_CERT_TYPE), v->critical, c, (size_t)ret);
}

/* Names from the table, or dotted OIDs as openssl allows */
static int add_ext_key_usage(mbedtls_x509write_cert* crt, const ext_value* v)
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
	return ext_set(crt, MBEDTLS_OID_EXTENDED_KEY_USAGE, MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE),
		v->critical, c, len);
}

typedef int (*ext_adder)(mbedtls_x509write_cert* crt, const ext_value* v);

int clu_x509_has_extensions(const clu_ext_source* src)
{
	for(size_t i = 0; i < sizeof(ext_keys) / sizeof(ext_keys[0]); i++)
	{
		if(ext_lookup(src, ext_keys[i]) != NULL)
		{
			return 1;
		}
	}
	return 0;
}

int clu_x509_add_extensions(mbedtls_x509write_cert* crt, const clu_ext_source* src)
{
	/* Same order as ext_keys */
	static const ext_adder adders[] = {
		add_basic_constraints, add_subject_key_identifier, add_authority_key_identifier,
		add_key_usage, add_ext_key_usage, add_ns_cert_type,
	};
	int ret = 0;

	for(size_t i = 0; i < sizeof(ext_keys) / sizeof(ext_keys[0]) && ret == 0; i++)
	{
		const char* raw = ext_lookup(src, ext_keys[i]);
		ext_value v;

		if(raw == NULL)
		{
			continue;
		}
		if((ret = ext_split(&v, ext_keys[i], raw)) != 0)
		{
			break;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG, "Adding %s = %s\n", ext_keys[i], raw);
		ret = adders[i](crt, &v);
		clu_strv_free(v.tokens);
	}
	return ret;
}
