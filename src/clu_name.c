/* clu_name -	X.509 names printed as openssl does (-nameopt, X509_NAME_oneline)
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

#include "clu_name.h"
#include "mbedtlsclu_common.h"

#include "mbedtls/oid.h"

/* openssl's ASN1_STRFLGS_* and XN_FLAG_* values, so the rules below read as in a_strex.c */
#define ESC_2253		0x1UL
#define ESC_CTRL		0x2UL
#define ESC_MSB			0x4UL
#define ESC_QUOTE		0x8UL
#define UTF8_CONVERT	0x10UL
#define IGNORE_TYPE		0x20UL
#define SHOW_TYPE		0x40UL
#define DUMP_ALL		0x80UL
#define DUMP_UNKNOWN	0x100UL
#define DUMP_DER		0x200UL
#define ESC_2254		0x400UL
#define ESC_FLAGS		(ESC_2253 | ESC_2254 | ESC_QUOTE | ESC_CTRL | ESC_MSB)
#define STR_RFC2253		(ESC_2253 | ESC_CTRL | ESC_MSB | UTF8_CONVERT | DUMP_UNKNOWN | DUMP_DER)

/* Character classes, combined only with the ESC_ flags */
#define FIRST_ESC_2253	0x20UL
#define LAST_ESC_2253	0x40UL
#define BS_ESC			(ESC_2253 | FIRST_ESC_2253 | LAST_ESC_2253)

#define SEP_MASK		(0xfUL << 16)
#define SEP_COMMA_PLUS	(1UL << 16)
#define SEP_CPLUS_SPC	(2UL << 16)
#define SEP_SPLUS_SPC	(3UL << 16)
#define SEP_MULTILINE	(4UL << 16)
#define DN_REV			(1UL << 20)
#define FN_MASK			(3UL << 21)
#define FN_SN			0UL
#define FN_LN			(1UL << 21)
#define FN_OID			(2UL << 21)
#define FN_NONE			(3UL << 21)
#define SPC_EQ			(1UL << 23)
#define DUMP_FIELDS		(1UL << 24)
#define FN_ALIGN		(1UL << 25)

#define XN_COMPAT		0UL
#define XN_RFC2253		(STR_RFC2253 | SEP_COMMA_PLUS | DN_REV | FN_SN | DUMP_FIELDS)
#define XN_ONELINE		(STR_RFC2253 | ESC_QUOTE | SEP_CPLUS_SPC | SPC_EQ | FN_SN)
#define XN_MULTILINE	(ESC_CTRL | ESC_MSB | SEP_MULTILINE | SPC_EQ | FN_LN | FN_ALIGN)
#define XN_DEFAULT		(SEP_CPLUS_SPC | ESC_CTRL | UTF8_CONVERT)
#define ALL				0xffffffffUL

#define FN_WIDTH_SN		10
#define FN_WIDTH_LN		25

typedef struct nameopt_entry {
	const char* name;
	unsigned long flag;
	unsigned long mask;
} nameopt_entry;

/* openssl's -nameopt table: a mask clears those bits before the flag is set */
static const nameopt_entry nameopts[] = {
	{ "esc_2253", ESC_2253, 0 },
	{ "esc_2254", ESC_2254, 0 },
	{ "esc_ctrl", ESC_CTRL, 0 },
	{ "esc_msb", ESC_MSB, 0 },
	{ "use_quote", ESC_QUOTE, 0 },
	{ "utf8", UTF8_CONVERT, 0 },
	{ "ignore_type", IGNORE_TYPE, 0 },
	{ "show_type", SHOW_TYPE, 0 },
	{ "dump_all", DUMP_ALL, 0 },
	{ "dump_nostr", DUMP_UNKNOWN, 0 },
	{ "dump_der", DUMP_DER, 0 },
	{ "compat", XN_COMPAT, ALL },
	{ "sep_comma_plus", SEP_COMMA_PLUS, SEP_MASK },
	{ "sep_comma_plus_space", SEP_CPLUS_SPC, SEP_MASK },
	{ "sep_semi_plus_space", SEP_SPLUS_SPC, SEP_MASK },
	{ "sep_multiline", SEP_MULTILINE, SEP_MASK },
	{ "dn_rev", DN_REV, 0 },
	{ "nofname", FN_NONE, FN_MASK },
	{ "sname", FN_SN, FN_MASK },
	{ "lname", FN_LN, FN_MASK },
	{ "align", FN_ALIGN, 0 },
	{ "oid", FN_OID, FN_MASK },
	{ "space_eq", SPC_EQ, 0 },
	{ "dump_unknown", DUMP_FIELDS, 0 },
	{ "RFC2253", XN_RFC2253, ALL },
	{ "oneline", XN_ONELINE, ALL },
	{ "multiline", XN_MULTILINE, ALL },
	{ "ca_default", XN_MULTILINE, ALL },
	{ NULL, 0, 0 }
};

/* openssl's char_type[] for ASCII: which characters each ESC_ flag escapes */
static const unsigned short char_type[128] = {
	1026, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	120, 0, 1, 40, 0, 0, 0, 16, 1040, 1040, 1024, 25, 25, 16, 16, 16,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 9, 9, 16, 9, 16,
	0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 0, 1025, 0, 0, 0,
	0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 0, 0, 0, 0, 2
};

/* Bytes per character by universal tag: 0 is UTF-8, -1 not a string */
static const signed char tag2nbyte[31] = {
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	0, -1, -1, -1, -1, -1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, -1, 2
};

static const char* const tag_names[31] = {
	"EOC", "BOOLEAN", "INTEGER", "BIT STRING", "OCTET STRING", "NULL", "OBJECT",
	"OBJECT DESCRIPTOR", "EXTERNAL", "REAL", "ENUMERATED", "<ASN1 11>", "UTF8STRING",
	"<ASN1 13>", "<ASN1 14>", "<ASN1 15>", "SEQUENCE", "SET", "NUMERICSTRING",
	"PRINTABLESTRING", "T61STRING", "VIDEOTEXSTRING", "IA5STRING", "UTCTIME",
	"GENERALIZEDTIME", "GRAPHICSTRING", "VISIBLESTRING", "GENERALSTRING",
	"UNIVERSALSTRING", "<ASN1 29>", "BMPSTRING"
};

#define TAG_GENERALSTRING	27

typedef struct attr_name {
	const char* oid;
	size_t len;
	const char* sn;
	const char* ln;
	int tag;
	int min;
	int max;
} attr_name;

/* tag is the string type openssl writes (with its utf8only mask); min/max its size limits, in characters, -1 for none */
#define ATTR(oid, sn, ln)						{ oid, sizeof(oid) - 1, sn, ln, MBEDTLS_ASN1_UTF8_STRING, -1, -1 }
#define ATTR_L(oid, sn, ln, min, max)			{ oid, sizeof(oid) - 1, sn, ln, MBEDTLS_ASN1_UTF8_STRING, min, max }
#define ATTR_T(oid, sn, ln, tag, min, max)		{ oid, sizeof(oid) - 1, sn, ln, tag, min, max }
#define OID_JURISDICTION		"\x2B\x06\x01\x04\x01\x82\x37\x3C\x02\x01"
#define OID_PILOT_ATTR			"\x09\x92\x26\x89\x93\xF2\x2C\x64\x01"

/* openssl's short and long names for the attributes a DN usually holds */
static const attr_name attr_names[] = {
	ATTR_L(MBEDTLS_OID_AT "\x03", "CN", "commonName", 1, 64),
	ATTR_L(MBEDTLS_OID_AT "\x04", "SN", "surname", 1, 32768),
	ATTR_T(MBEDTLS_OID_AT "\x05", "serialNumber", "serialNumber", MBEDTLS_ASN1_PRINTABLE_STRING, 1, 64),
	ATTR_T(MBEDTLS_OID_AT "\x06", "C", "countryName", MBEDTLS_ASN1_PRINTABLE_STRING, 2, 2),
	ATTR_L(MBEDTLS_OID_AT "\x07", "L", "localityName", 1, 128),
	ATTR_L(MBEDTLS_OID_AT "\x08", "ST", "stateOrProvinceName", 1, 128),
	ATTR(MBEDTLS_OID_AT "\x09", "street", "streetAddress"),
	ATTR_L(MBEDTLS_OID_AT "\x0A", "O", "organizationName", 1, 64),
	ATTR_L(MBEDTLS_OID_AT "\x0B", "OU", "organizationalUnitName", 1, 64),
	ATTR(MBEDTLS_OID_AT "\x0C", "title", "title"),
	ATTR(MBEDTLS_OID_AT "\x0D", "description", "description"),
	ATTR(MBEDTLS_OID_AT "\x0F", "businessCategory", "businessCategory"),
	ATTR(MBEDTLS_OID_AT "\x10", "postalAddress", "postalAddress"),
	ATTR(MBEDTLS_OID_AT "\x11", "postalCode", "postalCode"),
	ATTR_L(MBEDTLS_OID_AT "\x29", "name", "name", 1, 32768),
	ATTR_L(MBEDTLS_OID_AT "\x2A", "GN", "givenName", 1, 32768),
	ATTR_L(MBEDTLS_OID_AT "\x2B", "initials", "initials", 1, 32768),
	ATTR(MBEDTLS_OID_AT "\x2C", "generationQualifier", "generationQualifier"),
	ATTR(MBEDTLS_OID_AT "\x2D", "x500UniqueIdentifier", "x500UniqueIdentifier"),
	ATTR_T(MBEDTLS_OID_AT "\x2E", "dnQualifier", "dnQualifier", MBEDTLS_ASN1_PRINTABLE_STRING, -1, -1),
	ATTR(MBEDTLS_OID_AT "\x41", "pseudonym", "pseudonym"),
	ATTR(MBEDTLS_OID_AT "\x48", "role", "role"),
	ATTR(MBEDTLS_OID_AT "\x61", "organizationIdentifier", "organizationIdentifier"),
	ATTR_T(MBEDTLS_OID_PKCS9 "\x01", "emailAddress", "emailAddress", MBEDTLS_ASN1_IA5_STRING, 1, 128),
	ATTR_L(MBEDTLS_OID_PKCS9 "\x02", "unstructuredName", "unstructuredName", 1, -1),
	ATTR(OID_PILOT_ATTR "\x01", "UID", "userId"),
	ATTR_T(OID_PILOT_ATTR "\x19", "DC", "domainComponent", MBEDTLS_ASN1_IA5_STRING, 1, -1),
	ATTR(OID_JURISDICTION "\x01", "jurisdictionL", "jurisdictionLocalityName"),
	ATTR(OID_JURISDICTION "\x02", "jurisdictionST", "jurisdictionStateOrProvinceName"),
	ATTR_T(OID_JURISDICTION "\x03", "jurisdictionC", "jurisdictionCountryName", MBEDTLS_ASN1_PRINTABLE_STRING, 2, 2),
	{ NULL, 0, NULL, NULL, 0, 0, 0 }
};

static const attr_name* attr_lookup(const mbedtls_asn1_buf* oid)
{
	for(const attr_name* a = attr_names; a->oid != NULL; a++)
	{
		if(a->len == oid->len && memcmp(a->oid, oid->p, oid->len) == 0)
		{
			return a;
		}
	}
	return NULL;
}

static const attr_name* attr_by_name(const char* name)
{
	for(const attr_name* a = attr_names; a->oid != NULL; a++)
	{
		if(strcmp(a->sn, name) == 0 || strcmp(a->ln, name) == 0)
		{
			return a;
		}
	}
	return NULL;
}

int clu_name_attr_find(const char* name, const unsigned char** oid, size_t* oid_len, int* tag)
{
	const attr_name* a = attr_by_name(name);
	if(a == NULL)
	{
		return -1;
	}
	*oid = (const unsigned char*)a->oid;
	*oid_len = a->len;
	*tag = a->tag;
	return 0;
}

static int printable_char(unsigned char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		(c != '\0' && strchr(" '()+,-./:=?", c) != NULL);
}

int clu_name_attr_check(const char* name, const char* value, char* err, size_t err_size)
{
	const attr_name* a = attr_by_name(name);
	long chars = 0;

	if(a == NULL)
	{
		snprintf(err, err_size, "unknown attribute type");
		return -1;
	}
	for(const unsigned char* c = (const unsigned char*)value; *c != '\0'; c++)
	{
		if((a->tag == MBEDTLS_ASN1_PRINTABLE_STRING && !printable_char(*c)) ||
			(a->tag == MBEDTLS_ASN1_IA5_STRING && *c >= 0x80))
		{
			snprintf(err, err_size, "illegal characters");
			return -1;
		}
		/* UTF-8 continuation bytes don't start a character */
		chars += ((*c & 0xC0) != 0x80);
	}
	if(a->min >= 0 && chars < a->min)
	{
		snprintf(err, err_size, "string too short (minsize=%d)", a->min);
		return -1;
	}
	if(a->max >= 0 && chars > a->max)
	{
		snprintf(err, err_size, "string too long (maxsize=%d)", a->max);
		return -1;
	}
	return 0;
}

static void attr_numeric(const mbedtls_asn1_buf* oid, char* buf, size_t size)
{
	if(mbedtls_oid_get_numeric_string(buf, size, oid) < 0)
	{
		snprintf(buf, size, "UNKNOWN");
	}
}

/* A growable output buffer */
typedef struct obuf {
	char* s;
	size_t len;
	size_t cap;
} obuf;

static void ob_put(obuf* b, const void* p, size_t n)
{
	if(b->len + n + 1 > b->cap)
	{
		size_t cap = (b->cap == 0 ? 128 : b->cap);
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

static void ob_puts(obuf* b, const char* s)
{
	ob_put(b, s, strlen(s));
}

static void ob_spaces(obuf* b, int n)
{
	while(n-- > 0)
	{
		ob_put(b, " ", 1);
	}
}

static void ob_hex(obuf* b, const unsigned char* p, size_t n)
{
	static const char hex[] = "0123456789ABCDEF";
	for(size_t i = 0; i < n; i++)
	{
		char pair[2] = { hex[p[i] >> 4], hex[p[i] & 0xF] };
		ob_put(b, pair, 2);
	}
}

/* openssl's do_esc_char; flags holds only ESC_ and FIRST/LAST bits */
static void esc_char(obuf* b, unsigned long c, unsigned long flags, int* quotes)
{
	char tmp[24];
	unsigned char ch;
	unsigned long chflags;

	if(c > 0xffff)
	{
		snprintf(tmp, sizeof(tmp), "\\W%08lX", c);
		ob_puts(b, tmp);
		return;
	}
	if(c > 0xff)
	{
		snprintf(tmp, sizeof(tmp), "\\U%04lX", c);
		ob_puts(b, tmp);
		return;
	}
	ch = (unsigned char)c;
	chflags = (ch > 0x7f ? flags & ESC_MSB : char_type[ch] & flags);
	if(chflags & BS_ESC)
	{
		/* Quoting, when allowed, replaces the backslash */
		if(chflags & ESC_QUOTE)
		{
			*quotes = 1;
		}
		else
		{
			ob_put(b, "\\", 1);
		}
		ob_put(b, &ch, 1);
		return;
	}
	if(chflags & (ESC_CTRL | ESC_MSB | ESC_2254))
	{
		snprintf(tmp, sizeof(tmp), "\\%02X", ch);
		ob_puts(b, tmp);
		return;
	}
	/* Any escaping at all means the backslash itself must be escaped */
	if(ch == '\\' && (flags & ESC_FLAGS))
	{
		ob_puts(b, "\\\\");
		return;
	}
	ob_put(b, &ch, 1);
}

static int utf8_get(const unsigned char* p, size_t len, unsigned long* c)
{
	if((p[0] & 0x80) == 0)
	{
		*c = p[0];
		return 1;
	}
	if((p[0] & 0xe0) == 0xc0 && len >= 2 && (p[1] & 0xc0) == 0x80)
	{
		*c = ((unsigned long)(p[0] & 0x1f) << 6) | (p[1] & 0x3f);
		return (*c < 0x80 ? -1 : 2);
	}
	if((p[0] & 0xf0) == 0xe0 && len >= 3 && (p[1] & 0xc0) == 0x80 && (p[2] & 0xc0) == 0x80)
	{
		*c = ((unsigned long)(p[0] & 0x0f) << 12) | ((unsigned long)(p[1] & 0x3f) << 6) | (p[2] & 0x3f);
		return ((*c < 0x800 || (*c >= 0xd800 && *c <= 0xdfff)) ? -1 : 3);
	}
	if((p[0] & 0xf8) == 0xf0 && len >= 4 && (p[1] & 0xc0) == 0x80 && (p[2] & 0xc0) == 0x80 &&
		(p[3] & 0xc0) == 0x80)
	{
		*c = ((unsigned long)(p[0] & 0x07) << 18) | ((unsigned long)(p[1] & 0x3f) << 12) |
			((unsigned long)(p[2] & 0x3f) << 6) | (p[3] & 0x3f);
		return (*c < 0x10000 ? -1 : 4);
	}
	return -1;
}

/* Returns the length, or 0 for a character UTF-8 can't hold (openssl drops it) */
static int utf8_put(unsigned char* out, unsigned long c)
{
	if(c < 0x80)
	{
		out[0] = (unsigned char)c;
		return 1;
	}
	if(c < 0x800)
	{
		out[0] = (unsigned char)(0xc0 | (c >> 6));
		out[1] = (unsigned char)(0x80 | (c & 0x3f));
		return 2;
	}
	if(c < 0x10000)
	{
		if(c >= 0xd800 && c <= 0xdfff)
		{
			return 0;
		}
		out[0] = (unsigned char)(0xe0 | (c >> 12));
		out[1] = (unsigned char)(0x80 | ((c >> 6) & 0x3f));
		out[2] = (unsigned char)(0x80 | (c & 0x3f));
		return 3;
	}
	if(c < 0x110000)
	{
		out[0] = (unsigned char)(0xf0 | (c >> 18));
		out[1] = (unsigned char)(0x80 | ((c >> 12) & 0x3f));
		out[2] = (unsigned char)(0x80 | ((c >> 6) & 0x3f));
		out[3] = (unsigned char)(0x80 | (c & 0x3f));
		return 4;
	}
	return 0;
}

#define BUF_WIDTH_MASK	0x7
#define BUF_CONVUTF8	0x8

/* openssl's do_buf: decode by width (0 = UTF-8), escape each character */
static int esc_buf(obuf* b, const unsigned char* p, size_t len, int type, unsigned long flags, int* quotes)
{
	const unsigned char* end = p + len;
	const unsigned char* start = p;
	int width = type & BUF_WIDTH_MASK;

	if((width == 4 && len % 4 != 0) || (width == 2 && len % 2 != 0))
	{
		return -1;
	}
	while(p != end)
	{
		unsigned long orflags = ((p == start && (flags & ESC_2253)) ? FIRST_ESC_2253 : 0);
		unsigned long c;
		int n;

		switch(width)
		{
		case 4:
			c = ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3];
			p += 4;
			break;
		case 2:
			c = ((unsigned long)p[0] << 8) | p[1];
			p += 2;
			break;
		case 1:
			c = *p++;
			break;
		default:
			if((n = utf8_get(p, (size_t)(end - p), &c)) < 0)
			{
				return -1;
			}
			p += n;
			break;
		}
		if(p == end && (flags & ESC_2253))
		{
			orflags = LAST_ESC_2253;
		}
		if(type & BUF_CONVUTF8)
		{
			unsigned char utf[4];
			int ulen = utf8_put(utf, c);
			for(int i = 0; i < ulen; i++)
			{
				esc_char(b, utf[i], flags | orflags, quotes);
			}
		}
		else
		{
			esc_char(b, c, flags | orflags, quotes);
		}
	}
	return 0;
}

/* openssl's do_dump: #hex of the content, or of the whole DER with DUMP_DER */
static void dump_value(obuf* b, unsigned long lflags, const mbedtls_asn1_buf* val)
{
	ob_put(b, "#", 1);
	if(lflags & DUMP_DER)
	{
		unsigned char hdr[6];
		size_t n = 0;
		hdr[n++] = (unsigned char)val->tag;
		if(val->len < 0x80)
		{
			hdr[n++] = (unsigned char)val->len;
		}
		else
		{
			size_t bytes = 0;
			for(size_t l = val->len; l > 0; l >>= 8)
			{
				bytes++;
			}
			hdr[n++] = (unsigned char)(0x80 | bytes);
			while(bytes-- > 0)
			{
				hdr[n++] = (unsigned char)(val->len >> (8 * bytes));
			}
		}
		ob_hex(b, hdr, n);
	}
	ob_hex(b, val->p, val->len);
}

/* openssl's do_print_ex */
static int print_value(obuf* b, unsigned long lflags, const mbedtls_asn1_buf* val)
{
	int tag = ((val->tag & 0xE0) == 0 ? val->tag : -1);
	int type;
	int quotes = 0;
	obuf v = { 0 };

	if(lflags & SHOW_TYPE)
	{
		ob_puts(b, (tag > 0 && tag < 31 ? tag_names[tag] : "(unknown)"));
		ob_put(b, ":", 1);
	}
	if(lflags & DUMP_ALL)
	{
		type = -1;
	}
	else if(lflags & IGNORE_TYPE)
	{
		type = 1;
	}
	else
	{
		type = ((tag > 0 && tag < 31) ? tag2nbyte[tag] : -1);
		if(type == -1 && !(lflags & DUMP_UNKNOWN))
		{
			type = 1;
		}
	}
	if(type == -1)
	{
		dump_value(b, lflags, val);
		return 0;
	}
	if(lflags & UTF8_CONVERT)
	{
		/* UTF-8 to UTF-8 is a byte copy */
		type = (type == 0 ? 1 : type | BUF_CONVUTF8);
	}
	if(esc_buf(&v, val->p, val->len, type, lflags & ESC_FLAGS, &quotes) != 0)
	{
		free(v.s);
		return -1;
	}
	if(quotes)
	{
		ob_put(b, "\"", 1);
	}
	if(v.len > 0)
	{
		ob_put(b, v.s, v.len);
	}
	if(quotes)
	{
		ob_put(b, "\"", 1);
	}
	free(v.s);
	return 0;
}

typedef struct name_entry {
	const mbedtls_x509_name* n;
	int set;
} name_entry;

/* The entries in order, each with the index of its RDN */
static name_entry* name_entries(const mbedtls_x509_name* name, size_t* count)
{
	size_t n = 0;
	size_t i = 0;
	int set = 0;
	int merged = 0;
	name_entry* e;

	for(const mbedtls_x509_name* cur = name; cur != NULL; cur = cur->next)
	{
		n += (cur->oid.p != NULL);
	}
	e = xmalloc((n == 0 ? 1 : n) * sizeof(*e));
	for(const mbedtls_x509_name* cur = name; cur != NULL; cur = cur->next)
	{
		if(cur->oid.p == NULL)
		{
			continue;
		}
		if(i > 0 && !merged)
		{
			set++;
		}
		e[i].n = cur;
		e[i].set = set;
		i++;
		merged = cur->MBEDTLS_PRIVATE(next_merged);
	}
	*count = n;
	return e;
}

/* openssl's do_name_ex */
static int print_name_ex(obuf* b, const mbedtls_x509_name* name, int indent, unsigned long flags)
{
	const char* sep_dn;
	const char* sep_mv;
	const char* sep_eq = ((flags & SPC_EQ) ? " = " : "=");
	unsigned long fn_opt = flags & FN_MASK;
	name_entry* e;
	size_t count;
	int prev = -1;
	int ret = 0;

	ob_spaces(b, indent);
	switch(flags & SEP_MASK)
	{
	case SEP_MULTILINE:
		sep_dn = "\n";
		sep_mv = " + ";
		break;
	case SEP_COMMA_PLUS:
		sep_dn = ",";
		sep_mv = "+";
		indent = 0;
		break;
	case SEP_CPLUS_SPC:
		sep_dn = ", ";
		sep_mv = " + ";
		indent = 0;
		break;
	case SEP_SPLUS_SPC:
		sep_dn = "; ";
		sep_mv = " + ";
		indent = 0;
		break;
	default:
		return -1;
	}

	e = name_entries(name, &count);
	for(size_t i = 0; i < count && ret == 0; i++)
	{
		const name_entry* ent = &e[(flags & DN_REV) ? count - i - 1 : i];
		const attr_name* attr = attr_lookup(&ent->n->oid);
		unsigned long orflags = 0;

		if(prev != -1)
		{
			if(prev == ent->set)
			{
				ob_puts(b, sep_mv);
			}
			else
			{
				ob_puts(b, sep_dn);
				ob_spaces(b, indent);
			}
		}
		prev = ent->set;

		if(fn_opt != FN_NONE)
		{
			char numeric[128];
			const char* fld;
			int fld_len = 0;
			int len;

			if(fn_opt == FN_OID || attr == NULL)
			{
				attr_numeric(&ent->n->oid, numeric, sizeof(numeric));
				fld = numeric;
			}
			else if(fn_opt == FN_SN)
			{
				fld = attr->sn;
				fld_len = FN_WIDTH_SN;
			}
			else
			{
				fld = attr->ln;
				fld_len = FN_WIDTH_LN;
			}
			len = (int)strlen(fld);
			ob_puts(b, fld);
			if(len < fld_len && (flags & FN_ALIGN))
			{
				ob_spaces(b, fld_len - len);
			}
			ob_puts(b, sep_eq);
		}
		/* Values of unknown attributes are dumped as hex */
		if(attr == NULL && (flags & DUMP_FIELDS))
		{
			orflags = DUMP_ALL;
		}
		ret = print_value(b, flags | orflags, &ent->n->val);
	}
	free(e);
	return ret;
}

int clu_opt_nameopt(void* ctx, const char* name, const char* value)
{
	clu_nameopt* opt = ctx;
	unsigned long count;
	char** parts = clu_split(value, ",", -1, &count);
	int ret = 0;

	for(unsigned long i = 0; i < count && ret == 0; i++)
	{
		const char* part = parts[i];
		const nameopt_entry* e = nameopts;
		int on = 1;

		if(*part == '-' || *part == '+')
		{
			on = (*part == '+');
			part++;
		}
		while(e->name != NULL && strcasecmp(e->name, part) != 0)
		{
			e++;
		}
		if(e->name == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Unknown %s option: %s\n", name, parts[i]);
			ret = -1;
			break;
		}
		opt->flags &= ~e->mask;
		opt->flags = (on ? opt->flags | e->flag : opt->flags & ~e->flag);
	}
	clu_strv_free(parts);
	/* As openssl: anything but compat gets a separator */
	if(opt->flags != XN_COMPAT && (opt->flags & SEP_MASK) == 0)
	{
		opt->flags |= SEP_CPLUS_SPC;
	}
	opt->set = 1;
	return ret;
}

static unsigned long nameopt_flags(const clu_nameopt* opt)
{
	return ((opt != NULL && opt->set) ? opt->flags : XN_DEFAULT);
}

int clu_nameopt_multiline(const clu_nameopt* opt)
{
	return (nameopt_flags(opt) & SEP_MASK) == SEP_MULTILINE;
}

int clu_nameopt_compat(const clu_nameopt* opt)
{
	return nameopt_flags(opt) == XN_COMPAT;
}

/* openssl's X509_NAME_print: the oneline form split at "/X=" or "/XY=" into ", " */
static void name_print_compat(obuf* b, const mbedtls_x509_name* name)
{
	char* one = clu_name_oneline(name);
	const char* c;
	const char* s;

	if(*one == '\0')
	{
		free(one);
		return;
	}
	c = s = one + 1;
	for(;;)
	{
		int upper1 = (s[0] == '/' && s[1] >= 'A' && s[1] <= 'Z');
		if((upper1 && (s[2] == '=' || (s[2] >= 'A' && s[2] <= 'Z' && s[3] == '='))) || *s == '\0')
		{
			ob_put(b, c, (size_t)(s - c));
			c = s + 1;
			if(*s != '\0')
			{
				ob_puts(b, ", ");
			}
		}
		if(*s == '\0')
		{
			break;
		}
		s++;
	}
	free(one);
}

char* clu_name_text(const mbedtls_x509_name* name, int indent, const clu_nameopt* opt)
{
	unsigned long flags = nameopt_flags(opt);
	obuf b = { 0 };

	ob_puts(&b, "");
	if(flags == XN_COMPAT)
	{
		name_print_compat(&b, name);
	}
	else
	{
		print_name_ex(&b, name, indent, flags);
	}
	return b.s;
}

int clu_name_print(FILE* out, const char* title, const mbedtls_x509_name* name, const clu_nameopt* opt)
{
	unsigned long flags = nameopt_flags(opt);
	obuf b = { 0 };
	int ret = 0;

	ob_puts(&b, title);
	if(flags == XN_COMPAT)
	{
		char* s = clu_name_oneline(name);
		ob_puts(&b, s);
		free(s);
	}
	else
	{
		int indent = 0;
		if((flags & SEP_MASK) == SEP_MULTILINE)
		{
			ob_put(&b, "\n", 1);
			indent = 4;
		}
		/* openssl keeps what it printed before a bad value */
		ret = print_name_ex(&b, name, indent, flags);
	}
	ob_put(&b, "\n", 1);
	if(fwrite(b.s, 1, b.len, out) != b.len)
	{
		ret = -1;
	}
	free(b.s);
	return ret;
}

char* clu_name_oneline(const mbedtls_x509_name* name)
{
	obuf b = { 0 };
	name_entry* e;
	size_t count;

	ob_puts(&b, "");
	e = name_entries(name, &count);
	for(size_t i = 0; i < count; i++)
	{
		const mbedtls_asn1_buf* val = &e[i].n->val;
		const attr_name* attr = attr_lookup(&e[i].n->oid);
		char numeric[128];
		int keep[4] = { 1, 1, 1, 1 };

		if(attr == NULL)
		{
			attr_numeric(&e[i].n->oid, numeric, sizeof(numeric));
		}
		ob_puts(&b, (i > 0 && e[i].set == e[i - 1].set ? "+" : "/"));
		ob_puts(&b, (attr != NULL ? attr->sn : numeric));
		ob_put(&b, "=", 1);

		/* A GeneralString of 4-byte characters that are all ASCII prints as its low bytes */
		if(val->tag == TAG_GENERALSTRING && val->len % 4 == 0)
		{
			int nonzero[4] = { 0, 0, 0, 0 };
			for(size_t j = 0; j < val->len; j++)
			{
				nonzero[j & 3] |= (val->p[j] != 0);
			}
			if(!(nonzero[0] | nonzero[1] | nonzero[2]))
			{
				keep[0] = keep[1] = keep[2] = 0;
			}
		}
		for(size_t j = 0; j < val->len; j++)
		{
			unsigned char c = val->p[j];
			if(!keep[j & 3])
			{
				continue;
			}
			if(c < ' ' || c > '~')
			{
				char hex[5];
				snprintf(hex, sizeof(hex), "\\x%02X", c);
				ob_puts(&b, hex);
			}
			else
			{
				if(c == '/' || c == '+')
				{
					ob_put(&b, "\\", 1);
				}
				ob_put(&b, &c, 1);
			}
		}
	}
	free(e);
	return b.s;
}
