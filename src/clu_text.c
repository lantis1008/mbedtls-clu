/* clu_text -	certificates printed in openssl's -text layout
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

#include "clu_text.h"
#include "mbedtlsclu_common.h"
#include "clu_ec.h"

#include <stdarg.h>

#include "mbedtls/asn1.h"
#include "mbedtls/ecp.h"
#include "mbedtls/oid.h"
#include "mbedtls/platform_util.h"

/* A growable string */
typedef struct tbuf {
	char* s;
	size_t len;
	size_t cap;
} tbuf;

static void tb_put(tbuf* b, const char* p, size_t n)
{
	if(b->len + n + 1 > b->cap)
	{
		size_t cap = (b->cap == 0 ? 1024 : b->cap);
		char* bigger;
		while(b->len + n + 1 > cap)
		{
			cap *= 2;
		}
		bigger = xmalloc(cap);
		if(b->s != NULL)
		{
			memcpy(bigger, b->s, b->len);
			free(b->s);
		}
		b->s = bigger;
		b->cap = cap;
	}
	memcpy(b->s + b->len, p, n);
	b->len += n;
	b->s[b->len] = '\0';
}

static void tb_printf(tbuf* b, const char* fmt, ...)
{
	char small[256];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(small, sizeof(small), fmt, ap);
	va_end(ap);
	if(n < 0)
	{
		return;
	}
	if((size_t)n < sizeof(small))
	{
		tb_put(b, small, (size_t)n);
		return;
	}
	{
		char* big = xmalloc((size_t)n + 1);
		va_start(ap, fmt);
		vsnprintf(big, (size_t)n + 1, fmt, ap);
		va_end(ap);
		tb_put(b, big, (size_t)n);
		free(big);
	}
}

static void tb_indent(tbuf* b, int n)
{
	tb_printf(b, "%*s", n, "");
}

/* Upper-case hex pairs joined by ':', as openssl's i2s_ASN1_OCTET_STRING */
static void tb_hex_colon(tbuf* b, const unsigned char* p, size_t n)
{
	for(size_t i = 0; i < n; i++)
	{
		tb_printf(b, "%02X%s", p[i], (i + 1 < n ? ":" : ""));
	}
}

typedef struct named_oid {
	const char* oid;
	size_t len;
	const char* name;
} named_oid;

#define NOID(oid, name)		{ oid, sizeof(oid) - 1, name }
#define OID_CE(n)			"\x55\x1D" n
#define OID_PE(n)			"\x2B\x06\x01\x05\x05\x07\x01" n
#define OID_KP(n)			"\x2B\x06\x01\x05\x05\x07\x03" n
#define OID_NS(n)			"\x60\x86\x48\x01\x86\xF8\x42\x01" n
#define OID_MS(n)			"\x2B\x06\x01\x04\x01\x82\x37" n

/* openssl's long names */
static const named_oid sig_algs[] = {
	NOID(MBEDTLS_OID_PKCS1_MD5, "md5WithRSAEncryption"),
	NOID(MBEDTLS_OID_PKCS1_SHA1, "sha1WithRSAEncryption"),
	NOID(MBEDTLS_OID_PKCS1_SHA224, "sha224WithRSAEncryption"),
	NOID(MBEDTLS_OID_PKCS1_SHA256, "sha256WithRSAEncryption"),
	NOID(MBEDTLS_OID_PKCS1_SHA384, "sha384WithRSAEncryption"),
	NOID(MBEDTLS_OID_PKCS1_SHA512, "sha512WithRSAEncryption"),
	NOID(MBEDTLS_OID_RSASSA_PSS, "rsassaPss"),
	NOID(MBEDTLS_OID_ECDSA_SHA1, "ecdsa-with-SHA1"),
	NOID(MBEDTLS_OID_ECDSA_SHA224, "ecdsa-with-SHA224"),
	NOID(MBEDTLS_OID_ECDSA_SHA256, "ecdsa-with-SHA256"),
	NOID(MBEDTLS_OID_ECDSA_SHA384, "ecdsa-with-SHA384"),
	NOID(MBEDTLS_OID_ECDSA_SHA512, "ecdsa-with-SHA512"),
	NOID(MBEDTLS_OID_PKCS1_RSA, "rsaEncryption"),
	NOID(MBEDTLS_OID_EC_ALG_UNRESTRICTED, "id-ecPublicKey"),
	{ NULL, 0, NULL }
};

static const named_oid ext_names[] = {
	NOID(OID_CE("\x13"), "X509v3 Basic Constraints"),
	NOID(OID_CE("\x0E"), "X509v3 Subject Key Identifier"),
	NOID(OID_CE("\x23"), "X509v3 Authority Key Identifier"),
	NOID(OID_CE("\x0F"), "X509v3 Key Usage"),
	NOID(OID_CE("\x25"), "X509v3 Extended Key Usage"),
	NOID(OID_CE("\x11"), "X509v3 Subject Alternative Name"),
	NOID(OID_CE("\x12"), "X509v3 Issuer Alternative Name"),
	NOID(OID_CE("\x1F"), "X509v3 CRL Distribution Points"),
	NOID(OID_CE("\x20"), "X509v3 Certificate Policies"),
	NOID(OID_CE("\x1E"), "X509v3 Name Constraints"),
	NOID(OID_CE("\x24"), "X509v3 Policy Constraints"),
	NOID(OID_CE("\x36"), "X509v3 Inhibit Any Policy"),
	NOID(OID_CE("\x09"), "X509v3 Subject Directory Attributes"),
	NOID(OID_CE("\x2E"), "X509v3 Freshest CRL"),
	NOID(OID_CE("\x10"), "X509v3 Private Key Usage Period"),
	NOID(OID_CE("\x14"), "X509v3 CRL Number"),
	NOID(OID_CE("\x15"), "X509v3 CRL Reason Code"),
	NOID(OID_CE("\x1B"), "X509v3 Delta CRL Indicator"),
	NOID(OID_PE("\x01"), "Authority Information Access"),
	NOID(OID_PE("\x0B"), "Subject Information Access"),
	NOID(OID_PE("\x18"), "TLS Feature"),
	NOID(OID_NS("\x01"), "Netscape Cert Type"),
	NOID(OID_NS("\x0D"), "Netscape Comment"),
	NOID("\x2B\x06\x01\x04\x01\xD6\x79\x02\x04\x02", "CT Precertificate SCTs"),
	{ NULL, 0, NULL }
};

static const named_oid eku_names[] = {
	NOID(OID_KP("\x01"), "TLS Web Server Authentication"),
	NOID(OID_KP("\x02"), "TLS Web Client Authentication"),
	NOID(OID_KP("\x03"), "Code Signing"),
	NOID(OID_KP("\x04"), "E-mail Protection"),
	NOID(OID_KP("\x05"), "IPSec End System"),
	NOID(OID_KP("\x06"), "IPSec Tunnel"),
	NOID(OID_KP("\x07"), "IPSec User"),
	NOID(OID_KP("\x08"), "Time Stamping"),
	NOID(OID_KP("\x09"), "OCSP Signing"),
	NOID(OID_KP("\x11"), "ipsec Internet Key Exchange"),
	NOID(OID_CE("\x25\x00"), "Any Extended Key Usage"),
	NOID(OID_MS("\x14\x02\x02"), "Microsoft Smartcard Login"),
	NOID(OID_MS("\x0A\x03\x04"), "Microsoft Encrypted File System"),
	NOID(OID_MS("\x0A\x03\x03"), "Microsoft Server Gated Crypto"),
	NOID(OID_MS("\x02\x01\x15"), "Microsoft Individual Code Signing"),
	NOID(OID_MS("\x02\x01\x16"), "Microsoft Commercial Code Signing"),
	NOID("\x2B\x06\x01\x05\x02\x03\x04", "PKINIT Client Auth"),
	NOID("\x2B\x06\x01\x05\x02\x03\x05", "Signing KDC Response"),
	NOID("\x60\x86\x48\x01\x86\xF8\x42\x04\x01", "Netscape Server Gated Crypto"),
	{ NULL, 0, NULL }
};

static const char* oid_name(const named_oid* table, const unsigned char* p, size_t len)
{
	for(const named_oid* o = table; o->oid != NULL; o++)
	{
		if(o->len == len && memcmp(o->oid, p, len) == 0)
		{
			return o->name;
		}
	}
	return NULL;
}

/* The name from table, else the dotted OID, as openssl's i2t_ASN1_OBJECT */
static void tb_oid(tbuf* b, const named_oid* table, const unsigned char* p, size_t len)
{
	const char* name = oid_name(table, p, len);
	char dotted[128];
	mbedtls_asn1_buf oid = { MBEDTLS_ASN1_OID, len, (unsigned char*)p };

	if(name == NULL)
	{
		name = (mbedtls_oid_get_numeric_string(dotted, sizeof(dotted), &oid) < 0 ? "UNKNOWN" : dotted);
	}
	tb_printf(b, "%s", name);
}

/* openssl's X509_signature_dump: 18 bytes a line */
static void sig_dump(tbuf* b, const unsigned char* p, size_t n, int indent)
{
	for(size_t i = 0; i < n; i++)
	{
		if(i % 18 == 0)
		{
			tb_put(b, "\n", 1);
			tb_indent(b, indent);
		}
		tb_printf(b, "%02x%s", p[i], (i + 1 == n ? "" : ":"));
	}
	tb_put(b, "\n", 1);
}

/* The integer's magnitude without padding, as openssl's ASN1_INTEGER keeps it */
static unsigned char* int_magnitude(const unsigned char* p, size_t n, size_t* out_len, int* neg)
{
	unsigned char* m = xmalloc(n + 1);
	size_t start = 0;

	*neg = (n > 0 && (p[0] & 0x80));
	memcpy(m, p, n);
	if(*neg)
	{
		/* Two's complement */
		int carry = 1;
		for(size_t i = n; i > 0; i--)
		{
			unsigned int v = (unsigned char)~m[i - 1] + (unsigned int)carry;
			m[i - 1] = (unsigned char)v;
			carry = (v > 0xFF);
		}
	}
	while(start + 1 < n && m[start] == 0)
	{
		start++;
	}
	if(n == 0)
	{
		m[0] = 0;
		n = 1;
	}
	memmove(m, m + start, n - start);
	*out_len = n - start;
	return m;
}

/* openssl's i2s_ASN1_INTEGER: decimal below 128 bits, else 0x and hex */
static void print_int_string(tbuf* b, const unsigned char* p, size_t len)
{
	size_t n;
	int neg;
	unsigned char* m = int_magnitude(p, len, &n, &neg);
	size_t bits = (n > 0 ? (n - 1) * 8 : 0);

	for(unsigned char top = (n > 0 ? m[0] : 0); top != 0; top >>= 1)
	{
		bits++;
	}
	if(bits < 128)
	{
		mbedtls_mpi v;
		char dec[64];
		size_t olen;
		mbedtls_mpi_init(&v);
		if(mbedtls_mpi_read_binary(&v, m, n) == 0 && mbedtls_mpi_write_string(&v, 10, dec, sizeof(dec), &olen) == 0)
		{
			tb_printf(b, "%s%s", (neg ? "-" : ""), dec);
		}
		mbedtls_mpi_free(&v);
	}
	else
	{
		tb_printf(b, "%s0x", (neg ? "-" : ""));
		for(size_t i = 0; i < n; i++)
		{
			tb_printf(b, "%02X", m[i]);
		}
	}
	free(m);
}

static void print_serial(tbuf* b, const mbedtls_x509_buf* serial)
{
	size_t n;
	int neg;
	unsigned char* m = int_magnitude(serial->p, serial->len, &n, &neg);
	unsigned long long v = 0;
	/* Decimal when the value fits a 64-bit signed integer */
	int small = (n <= 8);

	for(size_t i = 0; i < n && small; i++)
	{
		v = (v << 8) | m[i];
	}
	if(small && (neg ? v > 0x8000000000000000ULL : v > 0x7FFFFFFFFFFFFFFFULL))
	{
		small = 0;
	}
	tb_printf(b, "        Serial Number:");
	if(small)
	{
		const char* sign = (neg ? "-" : "");
		tb_printf(b, " %s%llu (%s0x%llx)\n", sign, v, sign, v);
	}
	else
	{
		tb_printf(b, "\n%12s%s", "", (neg ? " (Negative)" : ""));
		for(size_t i = 0; i < n; i++)
		{
			tb_printf(b, "%02x%c", m[i], (i + 1 == n ? '\n' : ':'));
		}
	}
	free(m);
}

void clu_time_text(char* buf, size_t size, const mbedtls_x509_time* t, int iso)
{
	static const char* const months[] = {
		"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
	};
	const char* mon = (t->mon >= 1 && t->mon <= 12 ? months[t->mon - 1] : "???");

	if(iso)
	{
		snprintf(buf, size, "%04d-%02d-%02d %02d:%02d:%02dZ", t->year, t->mon, t->day, t->hour, t->min, t->sec);
	}
	else
	{
		snprintf(buf, size, "%s %2d %02d:%02d:%02d %d GMT", mon, t->day, t->hour, t->min, t->sec, t->year);
	}
}

int clu_opt_dateopt(void* ctx, const char* name, const char* value)
{
	(void)name;
	if(strcasecmp(value, "rfc_822") == 0 || strcasecmp(value, "iso_8601") == 0)
	{
		*(int*)ctx = (strcasecmp(value, "iso_8601") == 0);
		return 0;
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Invalid date format: %s\n", value);
	return -1;
}

int clu_print_fingerprint(FILE* out, const char* prog, const unsigned char* der, size_t len, const char* digest, int canonical)
{
	char* upper = xstrdup(digest == NULL ? "SHA1" : digest);
	const mbedtls_md_info_t* md;
	unsigned char hash[MBEDTLS_MD_MAX_SIZE];
	unsigned char n;

	clu_str_upper(upper);
	md = mbedtls_md_info_from_string(upper);
	free(upper);
	if(md == NULL || mbedtls_md(md, der, len, hash) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s: Unknown digest\n", prog);
		return -1;
	}
	n = mbedtls_md_get_size(md);
	if(canonical)
	{
		/* openssl's EVP_MD_get0_name: SHA2-256 rather than sha256 */
		const char* mdname = mbedtls_md_get_name(md);
		int sha2 = (strncmp(mdname, "SHA", 3) == 0 && strlen(mdname) == 6);
		fprintf(out, "%s%s Fingerprint=", (sha2 ? "SHA2-" : ""), (sha2 ? mdname + 3 : strcmp(mdname, "RIPEMD160") == 0 ? "RIPEMD-160" : mdname));
	}
	else
	{
		fprintf(out, "%s Fingerprint=", (digest == NULL ? "SHA1" : digest));
	}
	for(unsigned char i = 0; i < n; i++)
	{
		fprintf(out, "%02X%c", hash[i], (i + 1 == n ? '\n' : ':'));
	}
	return 0;
}

static void print_time(tbuf* b, const mbedtls_x509_time* t)
{
	char s[64];
	clu_time_text(s, sizeof(s), t, 0);
	tb_printf(b, "%s", s);
}

char* clu_serial_hex(const mbedtls_x509_buf* serial)
{
	size_t n;
	int neg;
	unsigned char* m = int_magnitude(serial->p, serial->len, &n, &neg);
	char* s = xmalloc(2 * n + 2);
	size_t k = 0;

	if(neg)
	{
		s[k++] = '-';
	}
	for(size_t i = 0; i < n; i++)
	{
		k += (size_t)sprintf(s + k, "%02X", m[i]);
	}
	free(m);
	return s;
}

static void print_name_line(tbuf* b, const char* label, const mbedtls_x509_name* name, const clu_nameopt* opt)
{
	int ml = clu_nameopt_multiline(opt);
	char* s = clu_name_text(name, (clu_nameopt_compat(opt) ? 16 : (ml ? 12 : 0)), opt);
	tb_printf(b, "        %s:%c%s\n", label, (ml ? '\n' : ' '), s);
	free(s);
}

/* openssl's print_labeled_bignum, every line after prefix */
static void print_bignum(tbuf* b, int prefix, const char* label, const unsigned char* p, size_t n)
{
	int neg;
	size_t len;
	unsigned char* m = int_magnitude(p, n, &len, &neg);
	size_t bytes = 0;
	int sep = 0;

	tb_indent(b, prefix);
	if(len == 1 && m[0] == 0)
	{
		tb_printf(b, "%s 0\n", label);
	}
	else if(len <= 8)
	{
		unsigned long long v = 0;
		for(size_t i = 0; i < len; i++)
		{
			v = (v << 8) | m[i];
		}
		tb_printf(b, "%s %s%llu (%s0x%llx)\n", label, (neg ? "-" : ""), v, (neg ? "-" : ""), v);
	}
	else
	{
		tb_printf(b, "%s%s\n", label, (neg ? " (Negative)" : ""));
		tb_indent(b, prefix + 4);
		if(m[0] >= 0x80)
		{
			tb_printf(b, "00");
			bytes++;
			sep = 1;
		}
		for(size_t i = 0; i < len; i++)
		{
			if(bytes % 15 == 0 && bytes > 0)
			{
				tb_printf(b, ":\n");
				tb_indent(b, prefix + 4);
				sep = 0;
			}
			tb_printf(b, "%s%02x", (sep ? ":" : ""), m[i]);
			bytes++;
			sep = 1;
		}
		tb_put(b, "\n", 1);
	}
	free(m);
}

/* openssl's print_labeled_buf */
static void print_labeled_buf(tbuf* b, int prefix, const char* label, const unsigned char* p, size_t n)
{
	tb_indent(b, prefix);
	tb_printf(b, "%s\n", label);
	for(size_t i = 0; i < n; i++)
	{
		if(i % 15 == 0)
		{
			if(i > 0)
			{
				tb_put(b, "\n", 1);
			}
			tb_indent(b, prefix + 4);
		}
		tb_printf(b, "%02x%s", p[i], (i == n - 1 ? "" : ":"));
	}
	tb_put(b, "\n", 1);
}

static size_t bit_length(const unsigned char* p, size_t n)
{
	while(n > 0 && *p == 0)
	{
		p++;
		n--;
	}
	if(n == 0)
	{
		return 0;
	}
	size_t bits = (n - 1) * 8;
	for(unsigned char c = *p; c != 0; c >>= 1)
	{
		bits++;
	}
	return bits;
}

static int print_rsa_key(tbuf* b, int indent, unsigned char* p, const unsigned char* end)
{
	size_t len;
	size_t n_len;
	size_t e_len;
	unsigned char* n_p;

	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
		mbedtls_asn1_get_tag(&p, end, &n_len, MBEDTLS_ASN1_INTEGER) != 0)
	{
		return -1;
	}
	n_p = p;
	p += n_len;
	if(mbedtls_asn1_get_tag(&p, end, &e_len, MBEDTLS_ASN1_INTEGER) != 0)
	{
		return -1;
	}
	tb_printf(b, "%*sPublic-Key: (%zu bit)\n", indent, "", bit_length(n_p, n_len));
	print_bignum(b, indent, "Modulus:", n_p, n_len);
	print_bignum(b, indent, "Exponent:", p, e_len);
	return 0;
}

/* openssl's key size: the bits of the group order, which can exceed the field's (secp224k1) */
static unsigned int order_bits(mbedtls_ecp_group_id id)
{
	mbedtls_ecp_group grp;
	unsigned int bits = 0;

	mbedtls_ecp_group_init(&grp);
	if(mbedtls_ecp_group_load(&grp, id) == 0)
	{
		bits = (unsigned int)mbedtls_mpi_bitlen(&grp.N);
	}
	mbedtls_ecp_group_free(&grp);
	return bits;
}

static void print_curve(tbuf* b, int indent, const clu_curve* curve)
{
	tb_printf(b, "%*sASN1 OID: %s\n", indent, "", curve->sn);
	if(curve->nist != NULL)
	{
		tb_printf(b, "%*sNIST CURVE: %s\n", indent, "", curve->nist);
	}
}

/* An EC key's text; priv (fixed width) is NULL for a public key */
static int print_ec_key(tbuf* b, int indent, const mbedtls_asn1_buf* params, const unsigned char* priv, size_t priv_len,
	const unsigned char* pub, size_t pub_len)
{
	mbedtls_ecp_group_id id;
	const mbedtls_ecp_curve_info* info;
	const clu_curve* curve;

	if(params->tag != MBEDTLS_ASN1_OID || mbedtls_oid_get_ec_grp(params, &id) != 0 ||
		(info = mbedtls_ecp_curve_info_from_grp_id(id)) == NULL || (curve = clu_curve_by_id(id)) == NULL)
	{
		return -1;
	}
	tb_printf(b, "%*s%s: (%u bit)\n", indent, "", (priv != NULL ? "Private-Key" : "Public-Key"), order_bits(id));
	if(priv != NULL)
	{
		print_labeled_buf(b, indent, "priv:", priv, priv_len);
	}
	print_labeled_buf(b, indent, "pub:", pub, pub_len);
	print_curve(b, indent, curve);
	return 0;
}

static void print_public_key(tbuf* b, const mbedtls_x509_buf* spki)
{
	unsigned char* p = spki->p;
	const unsigned char* end = spki->p + spki->len;
	mbedtls_asn1_buf alg;
	mbedtls_asn1_buf params;
	size_t len;
	int ret = -1;

	tb_printf(b, "        Subject Public Key Info:\n");
	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
		mbedtls_asn1_get_alg(&p, end, &alg, &params) != 0 ||
		mbedtls_asn1_get_bitstring_null(&p, end, &len) != 0)
	{
		tb_printf(b, "            Unable to load Public Key\n");
		return;
	}
	tb_printf(b, "            Public Key Algorithm: ");
	tb_oid(b, sig_algs, alg.p, alg.len);
	tb_put(b, "\n", 1);
	if(MBEDTLS_OID_CMP(MBEDTLS_OID_PKCS1_RSA, &alg) == 0)
	{
		ret = print_rsa_key(b, 16, p, p + len);
	}
	else if(MBEDTLS_OID_CMP(MBEDTLS_OID_EC_ALG_UNRESTRICTED, &alg) == 0)
	{
		ret = print_ec_key(b, 16, &params, NULL, 0, p, len);
	}
	if(ret != 0)
	{
		tb_printf(b, "            Unable to load Public Key\n");
	}
}

/* openssl's X509V3_EXT_val_prn over values already formatted as name:value */
static void val_prn(tbuf* b, char** vals, size_t n, int indent, int ml)
{
	if(!ml || n == 0)
	{
		tb_indent(b, indent);
		if(n == 0)
		{
			tb_printf(b, "<EMPTY>\n");
		}
	}
	for(size_t i = 0; i < n; i++)
	{
		if(ml)
		{
			if(i > 0)
			{
				tb_put(b, "\n", 1);
			}
			tb_indent(b, indent);
		}
		else if(i > 0)
		{
			tb_printf(b, ", ");
		}
		tb_printf(b, "%s", vals[i]);
	}
}

/* A list of formatted values */
typedef struct vals {
	char** v;
	size_t n;
} vals;

static void vals_add(vals* l, tbuf* item)
{
	char** bigger = xmalloc((l->n + 1) * sizeof(char*));
	if(l->v != NULL)
	{
		memcpy(bigger, l->v, l->n * sizeof(char*));
		free(l->v);
	}
	bigger[l->n++] = (item->s != NULL ? item->s : xstrdup(""));
	l->v = bigger;
	item->s = NULL;
	item->len = item->cap = 0;
}

static void vals_free(vals* l)
{
	for(size_t i = 0; i < l->n; i++)
	{
		free(l->v[i]);
	}
	free(l->v);
}

/* A string value up to any NUL, as openssl prints IA5Strings */
static void tb_cstr(tbuf* b, const unsigned char* p, size_t n)
{
	size_t len = 0;
	while(len < n && p[len] != 0)
	{
		len++;
	}
	tb_put(b, (const char*)p, len);
}

/* A DER Name as an mbedtls name list (mbedtls's own parser is internal); free with free_name */
static int parse_name(unsigned char* p, const unsigned char* end, mbedtls_x509_name** out)
{
	mbedtls_x509_name* head = NULL;
	mbedtls_x509_name** tail = &head;
	size_t len;

	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 || p + len != end)
	{
		return -1;
	}
	while(p < end)
	{
		unsigned char* set_end;
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) != 0)
		{
			goto fail;
		}
		set_end = p + len;
		while(p < set_end)
		{
			unsigned char* atv_end;
			mbedtls_x509_name* n;
			if(mbedtls_asn1_get_tag(&p, set_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
			{
				goto fail;
			}
			atv_end = p + len;
			n = xmalloc(sizeof(*n));
			memset(n, 0, sizeof(*n));
			*tail = n;
			tail = &n->next;
			n->oid.tag = MBEDTLS_ASN1_OID;
			if(mbedtls_asn1_get_tag(&p, atv_end, &n->oid.len, MBEDTLS_ASN1_OID) != 0)
			{
				goto fail;
			}
			n->oid.p = p;
			p += n->oid.len;
			if(atv_end - p < 1)
			{
				goto fail;
			}
			n->val.tag = *p++;
			if(mbedtls_asn1_get_len(&p, atv_end, &n->val.len) != 0 || p + n->val.len != atv_end)
			{
				goto fail;
			}
			n->val.p = p;
			p = atv_end;
			n->MBEDTLS_PRIVATE(next_merged) = (p < set_end);
		}
	}
	*out = head;
	return 0;

fail:
	while(head != NULL)
	{
		mbedtls_x509_name* next = head->next;
		free(head);
		head = next;
	}
	return -1;
}

static void free_name(mbedtls_x509_name* n)
{
	while(n != NULL)
	{
		mbedtls_x509_name* next = n->next;
		free(n);
		n = next;
	}
}

/* One GeneralName as openssl's i2v_GENERAL_NAME */
static int general_name(vals* out, unsigned char** p, const unsigned char* end)
{
	tbuf item = { 0 };
	unsigned char tag;
	size_t len;
	unsigned char* v;

	if(end - *p < 1)
	{
		return -1;
	}
	tag = **p;
	(*p)++;
	if(mbedtls_asn1_get_len(p, end, &len) != 0)
	{
		return -1;
	}
	v = *p;
	*p += len;
	switch(tag)
	{
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0:
		tb_printf(&item, "othername:<unsupported>");
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1:
		tb_printf(&item, "email:");
		tb_cstr(&item, v, len);
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2:
		tb_printf(&item, "DNS:");
		tb_cstr(&item, v, len);
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 3:
		tb_printf(&item, "X400Name:<unsupported>");
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 4:
	{
		mbedtls_x509_name* name = NULL;
		char* one;
		if(parse_name(v, v + len, &name) != 0)
		{
			free(item.s);
			return -1;
		}
		one = clu_name_oneline(name);
		tb_printf(&item, "DirName:%s", one);
		free(one);
		free_name(name);
		break;
	}
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 5:
		tb_printf(&item, "EdiPartyName:<unsupported>");
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6:
		tb_printf(&item, "URI:");
		tb_cstr(&item, v, len);
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | 7:
		tb_printf(&item, "IP Address:");
		if(len == 4)
		{
			tb_printf(&item, "%d.%d.%d.%d", v[0], v[1], v[2], v[3]);
		}
		else if(len == 16)
		{
			for(int i = 0; i < 16; i += 2)
			{
				tb_printf(&item, "%X%s", (v[i] << 8) | v[i + 1], (i < 14 ? ":" : ""));
			}
		}
		else
		{
			tb_printf(&item, "<invalid length=%zu>", len);
		}
		break;
	case MBEDTLS_ASN1_CONTEXT_SPECIFIC | 8:
		tb_printf(&item, "Registered ID:");
		tb_oid(&item, eku_names, v, len);
		break;
	default:
		free(item.s);
		return -1;
	}
	vals_add(out, &item);
	return 0;
}

static int general_names(vals* out, unsigned char* p, const unsigned char* end)
{
	while(p < end)
	{
		if(general_name(out, &p, end) != 0)
		{
			return -1;
		}
	}
	return (p == end ? 0 : -1);
}

static void add_value(vals* out, const char* s)
{
	tbuf item = { 0 };
	tb_printf(&item, "%s", s);
	vals_add(out, &item);
}

/* Named bits as openssl's i2v_ASN1_BIT_STRING; none set prints nothing decoded */
static int bit_names(vals* out, unsigned char* p, const unsigned char* end, const char* const* names, int count)
{
	mbedtls_asn1_bitstring bs;

	if(mbedtls_asn1_get_bitstring(&p, end, &bs) != 0 || p != end)
	{
		return -1;
	}
	for(int i = 0; i < count; i++)
	{
		size_t byte = (size_t)i / 8;
		if(byte < bs.len && (bs.p[byte] & (0x80 >> (i % 8))))
		{
			add_value(out, names[i]);
		}
	}
	return (out->n == 0 ? -1 : 0);
}

/* Decodes the extensions openssl decodes: 0 if printed, 2 if known but empty (openssl prints its bytes), else unsupported */
static int decode_ext(tbuf* b, const mbedtls_asn1_buf* oid, unsigned char* p, const unsigned char* end, int indent)
{
	static const char* const key_usages[] = {
		"Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
		"Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"
	};
	static const char* const ns_types[] = {
		"SSL Client", "SSL Server", "S/MIME", "Object Signing", "Unused", "SSL CA",
		"S/MIME CA", "Object Signing CA"
	};
	vals out = { NULL, 0 };
	int ml = 0;
	int ret = -1;
	size_t len;

	if(MBEDTLS_OID_CMP(OID_CE("\x13"), oid) == 0)
	{
		int ca = 0;
		int pathlen = -1;
		unsigned char* seq_end;
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0)
		{
			seq_end = p + len;
			ret = 0;
			if(p < seq_end && *p == MBEDTLS_ASN1_BOOLEAN && mbedtls_asn1_get_bool(&p, seq_end, &ca) != 0)
			{
				ret = -1;
			}
			if(ret == 0 && p < seq_end && mbedtls_asn1_get_int(&p, seq_end, &pathlen) != 0)
			{
				ret = -1;
			}
			if(ret == 0 && (p != seq_end || seq_end != end))
			{
				ret = -1;
			}
		}
		if(ret == 0)
		{
			char pl[32];
			add_value(&out, (ca ? "CA:TRUE" : "CA:FALSE"));
			if(pathlen >= 0)
			{
				snprintf(pl, sizeof(pl), "pathlen:%d", pathlen);
				add_value(&out, pl);
			}
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x0E"), oid) == 0)
	{
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OCTET_STRING) == 0 && p + len == end)
		{
			tb_indent(b, indent);
			tb_hex_colon(b, p, len);
			return 0;
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x23"), oid) == 0)
	{
		ml = 1;
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0 && p + len == end)
		{
			unsigned char* keyid = NULL;
			size_t keyid_len = 0;
			unsigned char* issuer = NULL;
			size_t issuer_len = 0;
			unsigned char* serial = NULL;
			size_t serial_len = 0;
			ret = 0;
			if(p < end && *p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0))
			{
				ret = mbedtls_asn1_get_tag(&p, end, &keyid_len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0);
				keyid = p;
				p += keyid_len;
			}
			if(ret == 0 && p < end && *p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 1))
			{
				ret = mbedtls_asn1_get_tag(&p, end, &issuer_len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 1);
				issuer = p;
				p += issuer_len;
			}
			if(ret == 0 && p < end && *p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2))
			{
				ret = mbedtls_asn1_get_tag(&p, end, &serial_len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2);
				serial = p;
				p += serial_len;
			}
			if(ret == 0 && p != end)
			{
				ret = -1;
			}
			if(ret == 0 && keyid != NULL)
			{
				tbuf item = { 0 };
				if(issuer != NULL || serial != NULL)
				{
					tb_printf(&item, "keyid:");
				}
				tb_hex_colon(&item, keyid, keyid_len);
				vals_add(&out, &item);
			}
			if(ret == 0 && issuer != NULL)
			{
				ret = general_names(&out, issuer, issuer + issuer_len);
			}
			if(ret == 0 && serial != NULL)
			{
				tbuf item = { 0 };
				int neg;
				size_t mlen;
				unsigned char* m = int_magnitude(serial, serial_len, &mlen, &neg);
				tb_printf(&item, "serial:");
				tb_hex_colon(&item, m, mlen);
				free(m);
				vals_add(&out, &item);
			}
			/* openssl's decoder gives no list for an empty AKI, so its bytes are printed instead */
			if(ret == 0 && out.n == 0)
			{
				ret = 2;
			}
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x0F"), oid) == 0)
	{
		ret = bit_names(&out, p, end, key_usages, 9);
	}
	else if(MBEDTLS_OID_CMP(OID_NS("\x01"), oid) == 0)
	{
		ret = bit_names(&out, p, end, ns_types, 8);
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x25"), oid) == 0)
	{
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0 && p + len == end)
		{
			ret = 0;
			while(ret == 0 && p < end)
			{
				tbuf item = { 0 };
				if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OID) != 0)
				{
					ret = -1;
					break;
				}
				tb_oid(&item, eku_names, p, len);
				vals_add(&out, &item);
				p += len;
			}
			if(out.n == 0)
			{
				ret = -1;
			}
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x11"), oid) == 0 || MBEDTLS_OID_CMP(OID_CE("\x12"), oid) == 0)
	{
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0 && p + len == end)
		{
			ret = general_names(&out, p, end);
			if(out.n == 0)
			{
				ret = -1;
			}
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x14"), oid) == 0 || MBEDTLS_OID_CMP(OID_CE("\x1B"), oid) == 0)
	{
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_INTEGER) == 0 && p + len == end && len > 0)
		{
			tb_indent(b, indent);
			print_int_string(b, p, len);
			return 0;
		}
	}
	else if(MBEDTLS_OID_CMP(OID_CE("\x15"), oid) == 0)
	{
		static const char* const reasons[] = {
			"Unspecified", "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded",
			"Cessation Of Operation", "Certificate Hold", NULL, "Remove From CRL", "Privilege Withdrawn",
			"AA Compromise"
		};
		int code;
		if(mbedtls_asn1_get_enum(&p, end, &code) == 0 && p == end)
		{
			tb_indent(b, indent);
			if(code >= 0 && code <= 10 && reasons[code] != NULL)
			{
				tb_printf(b, "%s", reasons[code]);
			}
			else
			{
				tb_printf(b, "%d", code);
			}
			return 0;
		}
	}
	else if(MBEDTLS_OID_CMP(OID_NS("\x0D"), oid) == 0)
	{
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_IA5_STRING) == 0 && p + len == end)
		{
			tb_indent(b, indent);
			tb_cstr(b, p, len);
			return 0;
		}
	}
	else
	{
		return 1;
	}

	if(ret == 0)
	{
		val_prn(b, out.v, out.n, indent, ml);
	}
	vals_free(&out);
	return ret;
}

/* openssl's BIO_dump_indent */
static void dump_indent(tbuf* b, const unsigned char* p, size_t n, int indent)
{
	int width = 16 - ((indent - (indent > 6 ? 6 : indent) + 3) / 4);

	for(size_t row = 0; row * (size_t)width < n; row++)
	{
		size_t base = row * (size_t)width;
		tb_printf(b, "%*s%04x - ", indent, "", (unsigned int)base);
		for(int j = 0; j < width; j++)
		{
			if(base + (size_t)j < n)
			{
				tb_printf(b, "%02x%c", p[base + (size_t)j], (j == 7 ? '-' : ' '));
			}
			else
			{
				tb_printf(b, "   ");
			}
		}
		tb_printf(b, "  ");
		for(int j = 0; j < width && base + (size_t)j < n; j++)
		{
			unsigned char c = p[base + (size_t)j];
			tb_printf(b, "%c", (c >= ' ' && c <= '~') ? c : '.');
		}
		tb_put(b, "\n", 1);
	}
}

/* openssl's ASN1_STRING_print: printable bytes, '.' for the rest */
static void raw_print(tbuf* b, const unsigned char* p, size_t n)
{
	for(size_t i = 0; i < n; i++)
	{
		char c = (char)p[i];
		if((unsigned char)c > '~' || (c < ' ' && c != '\n' && c != '\r'))
		{
			c = '.';
		}
		tb_put(b, &c, 1);
	}
}

/* openssl's X509V3_extensions_print */
/* The Extensions SEQUENCE's contents p..end: names at indent, values 4 further */
static void print_ext_list(tbuf* b, unsigned char* p, const unsigned char* end, unsigned long certopt, int indent)
{
	size_t len;

	while(p < end)
	{
		unsigned char* ext_end;
		mbedtls_asn1_buf oid;
		int critical = 0;
		tbuf decoded = { 0 };

		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
		{
			return;
		}
		ext_end = p + len;
		oid.tag = MBEDTLS_ASN1_OID;
		if(mbedtls_asn1_get_tag(&p, ext_end, &oid.len, MBEDTLS_ASN1_OID) != 0)
		{
			return;
		}
		oid.p = p;
		p += oid.len;
		if(p < ext_end && *p == MBEDTLS_ASN1_BOOLEAN && mbedtls_asn1_get_bool(&p, ext_end, &critical) != 0)
		{
			return;
		}
		if(mbedtls_asn1_get_tag(&p, ext_end, &len, MBEDTLS_ASN1_OCTET_STRING) != 0)
		{
			return;
		}

		tb_indent(b, indent);
		tb_oid(b, ext_names, oid.p, oid.len);
		tb_printf(b, ": %s\n", (critical ? "critical" : ""));
		int how = decode_ext(&decoded, &oid, p, p + len, indent + 4);
		switch(how == 0 ? -1 : (how == 2 ? 0 : (int)(certopt & CLU_CERTOPT_EXT_MASK)))
		{
			case -1:
				tb_put(b, decoded.s, decoded.len);
				break;
			case CLU_CERTOPT_EXT_ERROR:
				tb_printf(b, "%*s%s", indent + 4, "", (oid_name(ext_names, oid.p, oid.len) != NULL ? "<Parse Error>" : "<Not Supported>"));
				break;
			case CLU_CERTOPT_EXT_DUMP:
				dump_indent(b, p, len, indent + 4);
				break;
			default:
				tb_indent(b, indent + 4);
				raw_print(b, p, len);
				break;
		}
		free(decoded.s);
		tb_put(b, "\n", 1);
		p = ext_end;
	}
}

static void print_extensions(tbuf* b, const mbedtls_x509_buf* v3_ext, unsigned long certopt)
{
	unsigned char* p = v3_ext->p;
	size_t len;

	if(p == NULL || v3_ext->len == 0 ||
		mbedtls_asn1_get_tag(&p, v3_ext->p + v3_ext->len, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
		len == 0)
	{
		return;
	}
	tb_printf(b, "        X509v3 extensions:\n");
	print_ext_list(b, p, p + len, certopt, 12);
}

static void print_sig_alg(tbuf* b, const mbedtls_x509_buf* sig_oid)
{
	tb_printf(b, "    Signature Algorithm: ");
	tb_oid(b, sig_algs, sig_oid->p, sig_oid->len);
}

/* Unique IDs are BIT STRINGs: skip the unused-bits byte */
static void print_uid(tbuf* b, const char* label, const mbedtls_x509_buf* uid)
{
	if(uid->p == NULL || uid->len == 0)
	{
		return;
	}
	tb_printf(b, "        %s Unique ID: ", label);
	sig_dump(b, uid->p + 1, uid->len - 1, 12);
}

int clu_opt_certopt(void* ctx, const char* name, const char* value)
{
	static const struct { const char* name; unsigned long flag; unsigned long mask; } tbl[] = {
		{ "compatible", 0, ~0UL },
		{ "ca_default", CLU_CERTOPT_NO_ISSUER | CLU_CERTOPT_NO_PUBKEY | CLU_CERTOPT_NO_HEADER | CLU_CERTOPT_NO_VERSION, ~0UL },
		{ "no_header", CLU_CERTOPT_NO_HEADER, 0 },
		{ "no_version", CLU_CERTOPT_NO_VERSION, 0 },
		{ "no_serial", CLU_CERTOPT_NO_SERIAL, 0 },
		{ "no_signame", CLU_CERTOPT_NO_SIGNAME, 0 },
		{ "no_validity", CLU_CERTOPT_NO_VALIDITY, 0 },
		{ "no_subject", CLU_CERTOPT_NO_SUBJECT, 0 },
		{ "no_issuer", CLU_CERTOPT_NO_ISSUER, 0 },
		{ "no_pubkey", CLU_CERTOPT_NO_PUBKEY, 0 },
		{ "no_extensions", CLU_CERTOPT_NO_EXTENSIONS, 0 },
		{ "no_sigdump", CLU_CERTOPT_NO_SIGDUMP, 0 },
		{ "no_aux", CLU_CERTOPT_NO_AUX, 0 },
		{ "no_attributes", CLU_CERTOPT_NO_ATTRIBUTES, 0 },
		{ "ext_default", 0, CLU_CERTOPT_EXT_MASK },
		{ "ext_error", CLU_CERTOPT_EXT_ERROR, CLU_CERTOPT_EXT_MASK },
		{ "ext_parse", CLU_CERTOPT_EXT_PARSE, CLU_CERTOPT_EXT_MASK },
		{ "ext_dump", CLU_CERTOPT_EXT_DUMP, CLU_CERTOPT_EXT_MASK },
		{ NULL, 0, 0 }
	};
	unsigned long* flags = ctx;
	unsigned long count;
	char** parts = clu_split(value, ",", -1, &count);
	int ret = 0;

	for(unsigned long i = 0; i < count && ret == 0; i++)
	{
		const char* part = parts[i];
		int on = 1;
		size_t k = 0;

		if(*part == '-' || *part == '+')
		{
			on = (*part++ == '+');
		}
		while(tbl[k].name != NULL && strcasecmp(tbl[k].name, part) != 0)
		{
			k++;
		}
		if(tbl[k].name == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Unknown %s option: %s\n", name, parts[i]);
			ret = -1;
		}
		else if(tbl[k].flag == CLU_CERTOPT_EXT_PARSE)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s %s is not supported\n", name, part);
			ret = -1;
		}
		else
		{
			*flags &= ~tbl[k].mask;
			*flags = (on ? *flags | tbl[k].flag : *flags & ~tbl[k].flag);
		}
	}
	clu_strv_free(parts);
	return ret;
}

int clu_crt_print_text(FILE* out, const mbedtls_x509_crt* crt, const clu_nameopt* opt, unsigned long certopt)
{
	tbuf b = { 0 };
	int ret = 0;

	if(!(certopt & CLU_CERTOPT_NO_HEADER))
	{
		tb_printf(&b, "Certificate:\n    Data:\n");
	}
	if(!(certopt & CLU_CERTOPT_NO_VERSION))
	{
		if(crt->version >= 1 && crt->version <= 3)
		{
			tb_printf(&b, "        Version: %d (0x%x)\n", crt->version, (unsigned int)(crt->version - 1));
		}
		else
		{
			tb_printf(&b, "        Version: Unknown (%d)\n", crt->version - 1);
		}
	}
	if(!(certopt & CLU_CERTOPT_NO_SERIAL))
	{
		print_serial(&b, &crt->serial);
	}
	if(!(certopt & CLU_CERTOPT_NO_SIGNAME))
	{
		tb_printf(&b, "    ");
		print_sig_alg(&b, &crt->sig_oid);
		tb_put(&b, "\n", 1);
	}
	if(!(certopt & CLU_CERTOPT_NO_ISSUER))
	{
		print_name_line(&b, "Issuer", &crt->issuer, opt);
	}
	if(!(certopt & CLU_CERTOPT_NO_VALIDITY))
	{
		tb_printf(&b, "        Validity\n            Not Before: ");
		print_time(&b, &crt->valid_from);
		tb_printf(&b, "\n            Not After : ");
		print_time(&b, &crt->valid_to);
		tb_put(&b, "\n", 1);
	}
	if(!(certopt & CLU_CERTOPT_NO_SUBJECT))
	{
		print_name_line(&b, "Subject", &crt->subject, opt);
	}
	if(!(certopt & CLU_CERTOPT_NO_PUBKEY))
	{
		print_public_key(&b, &crt->pk_raw);
	}
	print_uid(&b, "Issuer", &crt->issuer_id);
	print_uid(&b, "Subject", &crt->subject_id);
	if(!(certopt & CLU_CERTOPT_NO_EXTENSIONS))
	{
		print_extensions(&b, &crt->v3_ext, certopt);
	}
	if(!(certopt & CLU_CERTOPT_NO_SIGDUMP))
	{
		print_sig_alg(&b, &crt->sig_oid);
		tb_printf(&b, "\n    Signature Value:");
		sig_dump(&b, crt->MBEDTLS_PRIVATE(sig).p, crt->MBEDTLS_PRIVATE(sig).len, 8);
	}

	if(fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}
	free(b.s);
	return ret;
}

static const named_oid attr_names[] = {
	NOID(MBEDTLS_OID_PKCS9 "\x01", "emailAddress"),
	NOID(MBEDTLS_OID_PKCS9 "\x02", "unstructuredName"),
	NOID(MBEDTLS_OID_PKCS9 "\x07", "challengePassword"),
	NOID(MBEDTLS_OID_PKCS9 "\x08", "unstructuredAddress"),
	{ NULL, 0, NULL }
};
#define OID_MS_EXT_REQ	"\x2B\x06\x01\x04\x01\x82\x37\x02\x01\x0E"

/* An attribute other than the extensions: each value of its SET, as openssl's X509_REQ_print_ex */
static void print_attribute(tbuf* b, const mbedtls_asn1_buf* oid, unsigned char* p, const unsigned char* end)
{
	size_t len;
	size_t start = b->len;
	int pad;
	int first = 1;

	tb_indent(b, 12);
	tb_oid(b, attr_names, oid->p, oid->len);
	pad = 25 - (int)(b->len - start - 12);
	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) != 0)
	{
		tb_put(b, "\n", 1);
		return;
	}
	end = p + len;
	while(p < end)
	{
		int tag = *p++;

		if(mbedtls_asn1_get_len(&p, end, &len) != 0)
		{
			break;
		}
		/* Later values get 25 spaces from the start of the line, as openssl */
		tb_indent(b, (first ? (pad > 0 ? pad : 0) : 25));
		tb_put(b, ":", 1);
		if(tag == MBEDTLS_ASN1_PRINTABLE_STRING || tag == MBEDTLS_ASN1_T61_STRING || tag == 0x12 /* NumericString */ ||
			tag == MBEDTLS_ASN1_UTF8_STRING || tag == MBEDTLS_ASN1_IA5_STRING)
		{
			tb_put(b, (const char*)p, len);
			tb_put(b, "\n", 1);
		}
		else
		{
			tb_printf(b, "unable to print attribute\n");
		}
		p += len;
		first = 0;
	}
}

int clu_csr_print_text(FILE* out, const mbedtls_x509_csr* csr, const clu_nameopt* opt, unsigned long reqopt)
{
	tbuf b = { 0 };
	unsigned char* p = csr->cri.p;
	const unsigned char* end = csr->cri.p + csr->cri.len;
	unsigned char* attrs = NULL;
	const unsigned char* attrs_end = NULL;
	unsigned char* exts = NULL;
	const unsigned char* exts_end = NULL;
	mbedtls_x509_buf spki = { 0, 0, NULL };
	size_t len;
	int ret = 0;

	/* CertificationRequestInfo: version, subject, subjectPKInfo, [0] attributes */
	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0)
	{
		end = p + len;
		if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_INTEGER) == 0 && (p += len, 1) &&
			mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0 && (p += len, 1))
		{
			spki.p = p;
			if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0)
			{
				p += len;
				spki.len = (size_t)(p - spki.p);
				if(p < end && mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED) == 0)
				{
					attrs = p;
					attrs_end = p + len;
				}
			}
		}
	}

	if(!(reqopt & CLU_CERTOPT_NO_HEADER))
	{
		tb_printf(&b, "Certificate Request:\n    Data:\n");
	}
	if(!(reqopt & CLU_CERTOPT_NO_VERSION))
	{
		if(csr->version == 1)
		{
			tb_printf(&b, "        Version: 1 (0x0)\n");
		}
		else
		{
			tb_printf(&b, "        Version: Unknown (%d)\n", csr->version - 1);
		}
	}
	if(!(reqopt & CLU_CERTOPT_NO_SUBJECT))
	{
		print_name_line(&b, "Subject", &csr->subject, opt);
	}
	if(!(reqopt & CLU_CERTOPT_NO_PUBKEY))
	{
		print_public_key(&b, &spki);
	}

	/* Attributes, finding the extensions among them */
	if(!(reqopt & CLU_CERTOPT_NO_ATTRIBUTES))
	{
		tb_printf(&b, "        Attributes:\n");
		if(attrs == NULL || attrs == attrs_end)
		{
			tb_printf(&b, "            (none)\n");
		}
	}
	p = attrs;
	while(p != NULL && p < attrs_end)
	{
		const unsigned char* attr_end;
		mbedtls_asn1_buf oid;

		if(mbedtls_asn1_get_tag(&p, attrs_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
		{
			break;
		}
		attr_end = p + len;
		if(mbedtls_asn1_get_tag(&p, attr_end, &oid.len, MBEDTLS_ASN1_OID) != 0)
		{
			break;
		}
		oid.p = p;
		p += oid.len;
		if(MBEDTLS_OID_CMP_RAW(MBEDTLS_OID_PKCS9_CSR_EXT_REQ, oid.p, oid.len) == 0)
		{
			/* SET { Extensions } */
			if(mbedtls_asn1_get_tag(&p, attr_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) == 0 &&
				mbedtls_asn1_get_tag(&p, attr_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0)
			{
				exts = p;
				exts_end = p + len;
			}
		}
		else if(MBEDTLS_OID_CMP_RAW(OID_MS_EXT_REQ, oid.p, oid.len) != 0 && !(reqopt & CLU_CERTOPT_NO_ATTRIBUTES))
		{
			print_attribute(&b, &oid, p, attr_end);
		}
		p = (unsigned char*)attr_end;
	}
	if(!(reqopt & CLU_CERTOPT_NO_EXTENSIONS))
	{
		tb_printf(&b, "            Requested Extensions:\n");
		if(exts != NULL)
		{
			print_ext_list(&b, exts, exts_end, reqopt, 16);
		}
	}

	if(!(reqopt & CLU_CERTOPT_NO_SIGDUMP))
	{
		print_sig_alg(&b, &csr->sig_oid);
		tb_printf(&b, "\n    Signature Value:");
		sig_dump(&b, csr->MBEDTLS_PRIVATE(sig).p, csr->MBEDTLS_PRIVATE(sig).len, 8);
	}

	if(b.len > 0 && fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}
	free(b.s);
	return ret;
}

/* An Extensions SEQUENCE at p (the whole TLV, within end), titled, as X509V3_extensions_print */
static void print_titled_exts(tbuf* b, const char* title, unsigned char* p, const unsigned char* end, int indent)
{
	size_t len;

	if(p == NULL || p >= end ||
		mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 || len == 0)
	{
		return;
	}
	tb_printf(b, "%*s%s:\n", indent, "", title);
	print_ext_list(b, p, p + len, 0, indent + 4);
}

int clu_crl_print_text(FILE* out, const mbedtls_x509_crl* crl, const clu_nameopt* opt)
{
	tbuf b = { 0 };
	char* name = clu_name_text(&crl->issuer, 0, opt);
	int ret = 0;

	tb_printf(&b, "Certificate Revocation List (CRL):\n");
	if(crl->version >= 1 && crl->version <= 2)
	{
		tb_printf(&b, "%8sVersion %d (0x%x)\n", "", crl->version, (unsigned int)(crl->version - 1));
	}
	else
	{
		tb_printf(&b, "%8sVersion unknown (%d)\n", "", crl->version - 1);
	}
	tb_printf(&b, "    ");
	print_sig_alg(&b, &crl->sig_oid);
	tb_printf(&b, "\n%8sIssuer: %s\n%8sLast Update: ", "", name, "");
	free(name);
	print_time(&b, &crl->this_update);
	tb_printf(&b, "\n%8sNext Update: ", "");
	if(crl->next_update.year != 0)
	{
		print_time(&b, &crl->next_update);
	}
	else
	{
		tb_printf(&b, "NONE");
	}
	tb_put(&b, "\n", 1);
	print_titled_exts(&b, "CRL extensions", crl->crl_ext.p, crl->crl_ext.p + crl->crl_ext.len, 8);

	tb_printf(&b, (crl->entry.raw.len > 0 ? "Revoked Certificates:\n" : "No Revoked Certificates.\n"));
	for(const mbedtls_x509_crl_entry* e = &crl->entry; e != NULL && e->raw.len > 0; e = e->next)
	{
		char* serial = clu_serial_hex(&e->serial);
		tb_printf(&b, "    Serial Number: %s\n        Revocation Date: ", serial);
		free(serial);
		print_time(&b, &e->revocation_date);
		tb_put(&b, "\n", 1);
		print_titled_exts(&b, "CRL entry extensions", e->entry_ext.p, e->raw.p + e->raw.len, 8);
	}
	print_sig_alg(&b, &crl->sig_oid);
	tb_printf(&b, "\n    Signature Value:");
	sig_dump(&b, crl->MBEDTLS_PRIVATE(sig).p, crl->MBEDTLS_PRIVATE(sig).len, 8);

	if(fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}
	free(b.s);
	return ret;
}

static int pk_pub_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_pubkey_der((const mbedtls_pk_context*)key, buf, size);
}

static int pk_key_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((const mbedtls_pk_context*)key, buf, size);
}

/* The private parts of an RSAPrivateKey, as openssl prints them */
static int print_rsa_private(tbuf* b, unsigned char* p, const unsigned char* end)
{
	static const char* const labels[] = {
		"modulus:", "publicExponent:", "privateExponent:", "prime1:", "prime2:", "exponent1:", "exponent2:", "coefficient:"
	};
	unsigned char* vals[8];
	size_t lens[8];
	size_t len;
	int version;

	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
		mbedtls_asn1_get_int(&p, end, &version) != 0)
	{
		return -1;
	}
	for(int i = 0; i < 8; i++)
	{
		if(mbedtls_asn1_get_tag(&p, end, &lens[i], MBEDTLS_ASN1_INTEGER) != 0)
		{
			return -1;
		}
		vals[i] = p;
		p += lens[i];
	}
	tb_printf(b, "Private-Key: (%zu bit, 2 primes)\n", bit_length(vals[0], lens[0]));
	for(int i = 0; i < 8; i++)
	{
		print_bignum(b, 0, labels[i], vals[i], lens[i]);
	}
	return 0;
}

int clu_pk_print_text(FILE* out, const mbedtls_pk_context* key, int priv)
{
	tbuf b = { 0 };
	unsigned char* spki_buf = NULL;
	unsigned char* key_buf = NULL;
	unsigned char* key_der = NULL;
	size_t key_len = 0;
	unsigned char* p;
	const unsigned char* end;
	mbedtls_asn1_buf alg;
	mbedtls_asn1_buf params;
	size_t len;
	size_t pub_len;
	int ret = -1;

	if(clu_encode_der(pk_pub_der, (void*)key, NULL, &spki_buf, &p, &len) != 0)
	{
		return -1;
	}
	end = p + len;
	if(mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
		mbedtls_asn1_get_alg(&p, end, &alg, &params) != 0 || mbedtls_asn1_get_bitstring_null(&p, end, &pub_len) != 0)
	{
		goto exit;
	}
	if(priv && clu_encode_der(pk_key_der, (void*)key, NULL, &key_buf, &key_der, &key_len) != 0)
	{
		goto exit;
	}
	if(MBEDTLS_OID_CMP(MBEDTLS_OID_PKCS1_RSA, &alg) == 0)
	{
		ret = (priv ? print_rsa_private(&b, key_der, key_der + key_len) : print_rsa_key(&b, 0, p, p + pub_len));
	}
	else if(MBEDTLS_OID_CMP(MBEDTLS_OID_EC_ALG_UNRESTRICTED, &alg) == 0)
	{
		/* ECPrivateKey: version, then the fixed-width private value */
		unsigned char* k = key_der;
		const unsigned char* k_end = key_der + key_len;
		size_t d_len = 0;
		int version;
		if(priv && (mbedtls_asn1_get_tag(&k, k_end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
			mbedtls_asn1_get_int(&k, k_end, &version) != 0 ||
			mbedtls_asn1_get_tag(&k, k_end, &d_len, MBEDTLS_ASN1_OCTET_STRING) != 0))
		{
			goto exit;
		}
		ret = print_ec_key(&b, 0, &params, (priv ? k : NULL), d_len, p, pub_len);
	}
	if(ret == 0 && fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}

exit:
	if(key_buf != NULL)
	{
		mbedtls_platform_zeroize(key_der, key_len);
	}
	if(b.s != NULL)
	{
		mbedtls_platform_zeroize(b.s, b.len);
	}
	free(key_buf);
	free(spki_buf);
	free(b.s);
	return ret;
}

int clu_ec_params_print_text(FILE* out, mbedtls_ecp_group_id id)
{
	const mbedtls_ecp_curve_info* info = mbedtls_ecp_curve_info_from_grp_id(id);
	const clu_curve* curve = clu_curve_by_id(id);
	tbuf b = { 0 };
	int ret = 0;

	if(info == NULL || curve == NULL)
	{
		return -1;
	}
	tb_printf(&b, "EC-Parameters: (%u bit)\n", order_bits(id));
	print_curve(&b, 0, curve);
	if(b.s == NULL || fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}
	free(b.s);
	return ret;
}
