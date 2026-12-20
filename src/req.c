/* req -	Generate Certificate Request
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl req -new -out /path/to/file etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 *			Based on example mbedtls/programs/x509/cert_req.c
 *			Copyright The Mbed TLS Contributors
 *			Licensed under the Apache License, Version 2.0
 *			http://www.apache.org/licenses/LICENSE-2.0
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

#include "req.h"
#include "clu_ec.h"
#include "genpkey.h"

/* Output mode: a CSR, or a certificate with -x509 */
#define REQ_TYPE_CSR            0
#define REQ_TYPE_CRT            1

#define DFL_FILENAME            "keyfile.key"
#define DFL_PASSWORD            NULL
#define DFL_DEBUG_LEVEL         0
#define DFL_OUTPUT_FILENAME     "cert.req"
#define DFL_SUBJECT_NAME        "CN=Cert,O=mbed TLS,C=UK"
#define DFL_KEY_USAGE           0
#define DFL_FORCE_KEY_USAGE     0
#define DFL_NS_CERT_TYPE        0
#define DFL_FORCE_NS_CERT_TYPE  0
#define DFL_MD_ALG              MBEDTLS_MD_SHA256

#define DFL_SERIAL				"1"
#define DFL_DAYS				365
#define DFL_VERSION				MBEDTLS_X509_CRT_VERSION_3

#define USAGE \
    "\n usage: req [options]\n"																											\
    "\n\n General options:\n"																											\
    "    -help					Display this summary\n"																					\
    "    -config infile			Filepath to config file\n"																				\
    "							NOTE: Command line parameters will override any config file equivalents\n"								\
    "							If omitted, MBEDTLS_CONF (or OPENSSL_CONF) is used\n"											\
	"    -in infile				X.509 request input file\n"																				\
	"\n\n Certificate options:\n"																										\
    "    -new					New request\n"																							\
    "    -x509					Output an X.509 certificate structure (Default: Version 3) instead of a cert request\n"					\
    "    -x509v1				Output an X.509 certificate structure in version 1 format. Implies -x509\n"								\
    "    -days +int				Number of days the cert is valid for\n"																	\
    "    -set_serial val		Serial number to use (decimal or 0x hex)\n"																					\
    "\n"																																\
    "    -subj val				Set or modify subject of request or cert\n"																\
    "    -extensions val		Cert or request extension section (override value in config file)\n"									\
    "    -reqexts val			An alias for -extensions\n"																			\
    "    -addext val			Additional cert or request extension key=value pair (may be given more than once)\n"					\
	"\n\n Key and signing options:\n"																									\
    "    -key val				Key for signing\n"																						\
    "    -passin val			Private key pass phrase source (pass:, file: or env:)\n"															\
    "    -newkey val			Generate a new key: rsa[:<nbits>], <nbits> or ec[:<paramfile>]\n"								\
    "    -pkeyopt opt:val		Key generation option: rsa_keygen_bits, rsa_keygen_pubexp, ec_paramgen_curve...\n"			\
    "    -keyout outfile		File to write private key to\n"																			\
    "    -passout val		New key pass phrase source (pass:, file: or env:); the key is AES-256 encrypted\n"																			\
    "    -nodes, -noenc		Don't encrypt the new key\n"																			\
	"\n\n Output options:\n"																											\
	"    -out outfile			Output file (default: stdout)\n"																							\
	"    -outform PEM|DER		Output format (DER or PEM)\n"																			\
	"    -inform PEM|DER		-in format (accepted; it is detected)\n"																			\
	"    -text					Text form of the request or certificate, ahead of it in the output\n"	\
	"    -reqopt val			Various request text options, as -certopt\n"																\
	"    -subject				Print the subject, to the output before the request or cert\n"								\
	"    -verify					Verify the self-signature on the request\n"										\
	"    -nameopt val			How to print names, as openssl (e.g. oneline, multiline, utf8)\n"				\
	"    -*						Message Digest (MD) (default SHA256)\n"																	\
	"								possible values:\n"																					\
	"								MD2, MD4, MD5, RIPEMD160, SHA1\n"																	\
	"								SHA224, SHA256, SHA384, SHA512\n"

#if !defined(MBEDTLS_X509_CSR_WRITE_C) || !defined(MBEDTLS_FS_IO) ||  \
    !defined(MBEDTLS_PK_PARSE_C) || !defined(MBEDTLS_SHA256_C) || \
    !defined(MBEDTLS_ENTROPY_C) || !defined(MBEDTLS_CTR_DRBG_C) || \
    !defined(MBEDTLS_PEM_WRITE_C) || \
	!defined(MBEDTLS_X509_CRT_WRITE_C) || \
    !defined(MBEDTLS_X509_CRT_PARSE_C) || \
    !defined(MBEDTLS_ERROR_C)
int req_main(void)
{
    mbedtls_printf("MBEDTLS_X509_CSR_WRITE_C and/or MBEDTLS_FS_IO and/or "
                   "MBEDTLS_PK_PARSE_C and/or MBEDTLS_SHA256_C and/or "
                   "MBEDTLS_ENTROPY_C and/or MBEDTLS_CTR_DRBG_C "
				   "MBEDTLS_X509_CRT_WRITE_C and/or MBEDTLS_X509_CRT_PARSE_C and/or "
                   "MBEDTLS_ERROR_C "
                   "not defined.\n");
    mbedtls_exit(0);
}
#else

static int csr_der(void* req, unsigned char* buf, size_t size, clu_rng* rng)
{
	return mbedtls_x509write_csr_der((mbedtls_x509write_csr*)req, buf, size,
									 mbedtls_ctr_drbg_random, &rng->ctr_drbg);
}

/*
 * Converts an OpenSSL "-subj" style string, e.g.
 * "/C=GB/O=My Org, Ltd/CN=example.com", into mbedtls's native
 * "type=value,type=value" comma-separated DN syntax expected by
 * mbedtls_x509_string_to_names(). OpenSSL's format separates fields with
 * '/' and escapes a literal '/' or '\' in a value with '\'; mbedtls's
 * format separates fields with ',' and escapes a literal ',' or '\'.
 * Naively swapping '/' for ',' would misparse a value containing a literal
 * comma (which needs no escaping under OpenSSL's own rules, e.g.
 * "My Org, Ltd" above) as two separate fields, so this walks the string
 * once, un-escaping OpenSSL's grammar and re-escaping into mbedtls's.
 *
 * subj must start with '/'. A trailing '/' is tolerated (matching
 * OpenSSL). Any segment without a non-empty "type=" before the next '/'
 * or end of string - including an empty "//" segment - is rejected, since
 * mbedtls_x509_string_to_names() would reject an empty type or value
 * anyway; failing here gives a clearer error than a confusing one from
 * deeper in the X.509 write path. Returns a newly allocated string, or
 * NULL if subj is malformed.
 */
static char* convert_openssl_subj_to_mbedtls_subj(const char* subj)
{
	size_t len = strlen(subj);
	char* out = xmalloc(2 * len + 1);
	size_t o = 0;
	int have_field = 0;
	size_t i = 1; // skip the leading '/'

	while(i < len)
	{
		size_t field_start = i;

		while(i < len && subj[i] != '=' && subj[i] != '/')
		{
			i++;
		}

		if(i >= len || subj[i] != '=' || i == field_start)
		{
			free(out);
			return NULL;
		}

		if(have_field)
		{
			out[o++] = ',';
		}
		memcpy(out + o, subj + field_start, i - field_start);
		o += i - field_start;
		out[o++] = '=';
		have_field = 1;
		i++; // skip '='

		while(i < len && subj[i] != '/')
		{
			char c = subj[i];
			if(c == '\\' && i + 1 < len)
			{
				i++;
				c = subj[i];
			}
			if(c == ',' || c == '\\')
			{
				out[o++] = '\\';
			}
			out[o++] = c;
			i++;
		}

		if(i < len && subj[i] == '/')
		{
			i++;
			if(i == len)
			{
				// trailing '/' at the very end - tolerated, nothing follows
				break;
			}
		}
	}

	out[o] = '\0';
	return out;
}

/* -subject (with openssl, on the output stream), then the request or cert unless -noout */
/* What req prints ahead of the request or certificate, in openssl's order: -text, then -subject */
typedef struct req_print {
	int verify;
	int text;
	unsigned long reqopt;
	int subject;
	const clu_nameopt* nameopt;
} req_print;

/* csr or crt is the output, parsed back, for what pr prints */
static int req_output(const char* outfile, int format, const char* label, const unsigned char* der, size_t len,
                      int noout, const mbedtls_x509_csr* csr, const mbedtls_x509_crt* crt, const req_print* pr)
{
	FILE* f;
	int failed;

	if(!pr->text && !pr->subject)
	{
		return (noout ? 0 : clu_write_der_blob(outfile, format, label, der, len));
	}
	if((f = clu_open_output(outfile)) == NULL)
	{
		return -1;
	}
	failed = (pr->text && (crt != NULL ? clu_crt_print_text(f, crt, pr->nameopt, pr->reqopt) :
		clu_csr_print_text(f, csr, pr->nameopt, pr->reqopt)) != 0);
	if(!failed && pr->subject)
	{
		failed = (clu_name_print(f, "subject=", (crt != NULL ? &crt->subject : &csr->subject), pr->nameopt) != 0);
	}
	if(failed)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Could not write %s\n", (outfile == NULL ? "stdout" : outfile));
		if(outfile != NULL)
		{
			fclose(f);
		}
		return -1;
	}
	if(!noout)
	{
		return clu_write_der_to(f, outfile, format, label, der, len);
	}
	if(outfile != NULL ? fclose(f) != 0 : fflush(f) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not write %s: %s\n", (outfile == NULL ? "stdout" : outfile), strerror(errno));
		return -1;
	}
	return 0;
}

/* -verify, as openssl: OK on stdout ahead of any output, failure on stderr. 0 if it verifies */
static int req_verify(int ok)
{
	if(!ok)
	{
		fprintf(stderr, "Certificate request self-signature verify failure\n");
		return -1;
	}
	printf("Certificate request self-signature verify OK\n");
	return (fflush(stdout) == 0 ? 0 : -1);
}

/* -in: show an existing request, and write it out unless -noout */
static int req_show(const char* infile, int noout, const char* outfile, int format, const req_print* pr)
{
	mbedtls_x509_csr csr;
	int ok;
	int ret;

	mbedtls_x509_csr_init(&csr);
	if((ret = clu_csr_parse_file(&csr, infile)) != 0)
	{
		clu_err(ret, "Loading the certificate request");
		goto exit;
	}
	/* As openssl, a bad signature is warned about whenever a request is read */
	if(!(ok = (clu_csr_verify(&csr) == 0)))
	{
		fprintf(stderr, "Warning: CSR self-signature does not match the contents\n");
	}
	if(pr->verify && (ret = req_verify(ok)) != 0)
	{
		goto exit;
	}
	ret = req_output(outfile, format, "CERTIFICATE REQUEST", csr.raw.p, csr.raw.len, noout, &csr, NULL, pr);

exit:
	mbedtls_x509_csr_free(&csr);
	return ret;
}

static int ends_with(const char* s, const char* suffix)
{
	size_t n = strlen(s);
	size_t m = strlen(suffix);
	return n >= m && strcmp(s + n - m, suffix) == 0;
}

/* A config key's value as a number, or -1 if unset, as openssl's app_conf_try_number */
static long conf_number(const clu_conf* conf, const char* section, const char* key, const char* suffix)
{
	char* name = clu_strcat(2, key, suffix);
	const char* v = clu_conf_get(conf, section, name);
	free(name);
	return (v == NULL ? -1 : strtol(v, NULL, 10));
}

/* Appends type=value as "<dotted OID>=#<DER>", so the string type and every byte are exact */
static int subject_append(char** subject, const char* type, const char* value)
{
	const unsigned char* oid_p;
	size_t oid_len;
	int tag;
	mbedtls_asn1_buf oid;
	char dotted[128];
	size_t len = strlen(value);
	char* hex;
	size_t h = 0;

	if(clu_name_attr_find(type, &oid_p, &oid_len, &tag) != 0)
	{
		return -1;
	}
	oid.tag = MBEDTLS_ASN1_OID;
	oid.p = (unsigned char*)oid_p;
	oid.len = oid_len;
	if(mbedtls_oid_get_numeric_string(dotted, sizeof(dotted), &oid) < 0)
	{
		return -1;
	}
	hex = xmalloc(2 * (len + 4) + 1);
	h += (size_t)sprintf(hex + h, "%02X", (unsigned int)tag);
	if(len < 0x80)
	{
		h += (size_t)sprintf(hex + h, "%02X", (unsigned int)len);
	}
	else if(len < 0x100)
	{
		h += (size_t)sprintf(hex + h, "81%02X", (unsigned int)len);
	}
	else
	{
		h += (size_t)sprintf(hex + h, "82%04X", (unsigned int)len);
	}
	for(size_t i = 0; i < len; i++)
	{
		h += (size_t)sprintf(hex + h, "%02X", (unsigned char)value[i]);
	}
	clu_strappend(subject, (*subject == NULL ? "" : ","), dotted);
	clu_strappend(subject, "=#", hex);
	free(hex);
	return 0;
}

/*
 * The subject from the config's distinguished_name section, as openssl -batch builds it:
 * each field in the section's order, from <field>_value or <field>_default, checked against
 * <field>_min/_max; with prompt = no, the keys are the fields. 0, or -1 (logged)
 */
static int req_subject_from_conf(const clu_conf* conf, const char* dn_section, char** subject)
{
	const char* prompt = clu_conf_get(conf, "req", "prompt");
	int no_prompt = (prompt != NULL && strcmp(prompt, "no") == 0);
	const char* key;
	const char* value;
	size_t pos = 0;
	int merged = 0;
	char err[64] = "invalid value";

	*subject = NULL;
	if(dn_section == NULL)
	{
		return 0;
	}
	while(clu_conf_next(conf, dn_section, &pos, &key, &value))
	{
		const char* type = key;
		const char* field;

		if(!no_prompt && (ends_with(key, "_min") || ends_with(key, "_max") ||
			ends_with(key, "_default") || ends_with(key, "_value")))
		{
			continue;
		}
		/* A leading "0." (or "0:", "0,") lets a type repeat */
		for(const char* c = key; *c != '\0'; c++)
		{
			if(*c == ':' || *c == ',' || *c == '.')
			{
				if(c[1] != '\0')
				{
					type = c + 1;
				}
				break;
			}
		}
		/* With prompt = no, "+" joins the previous RDN, which mbedtls can't write */
		if(no_prompt && *type == '+')
		{
			type++;
			merged = 1;
		}

		if(no_prompt)
		{
			field = value;
		}
		else
		{
			const unsigned char* oid;
			size_t oid_len;
			int tag;
			char* name;
			long n_min;
			long n_max;
			size_t len;

			/* Prompts for unknown types are skipped */
			if(clu_name_attr_find(type, &oid, &oid_len, &tag) != 0)
			{
				continue;
			}
			name = clu_strcat(2, key, "_value");
			field = clu_conf_get(conf, dn_section, name);
			free(name);
			if(field != NULL && strcmp(field, ".") == 0)
			{
				continue;
			}
			if(field == NULL || *field == '\0')
			{
				name = clu_strcat(2, key, "_default");
				field = clu_conf_get(conf, dn_section, name);
				free(name);
			}
			if(field == NULL || *field == '\0')
			{
				continue;
			}
			len = strlen(field);
			n_min = conf_number(conf, dn_section, key, "_min");
			n_max = conf_number(conf, dn_section, key, "_max");
			if(n_min > 0 && len < (size_t)n_min)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: %s: String too short, must be at least %ld bytes long\n", key, n_min);
				goto fail;
			}
			if(n_max >= 0 && len > (size_t)n_max)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: %s: String too long, must be at most %ld bytes long\n", key, n_max);
				goto fail;
			}
		}
		if(clu_name_attr_check(type, field, err, sizeof(err)) != 0 || subject_append(subject, type, field) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: %s in [%s]: %s\n", key, dn_section, err);
			goto fail;
		}
	}
	if(*subject == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: No objects specified in config file\n");
		return -1;
	}
	if(merged)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Multi-valued RDN written as separate RDNs\n");
	}
	return 0;

fail:
	free(*subject);
	*subject = NULL;
	return -1;
}

/* The digest named on the command line or in the config, else SHA256 */
/* -addext key=value, repeatable: kept as config lines; a repeated key is refused, as openssl */
static int req_opt_addext(void* ctx, const char* name, const char* value)
{
	char** text = ctx;
	const char* eq = strchr(value, '=');
	char* key;
	char* line;
	char* old;
	(void)name;

	if(eq == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Parse error on -addext: missing '='\n");
		return -1;
	}
	key = xmalloc((size_t)(eq - value) + 1);
	memcpy(key, value, (size_t)(eq - value));
	key[eq - value] = '\0';
	clu_trim(key);
	for(line = *text; line != NULL && *line != '\0'; line = strchr(line, '\n') + 1)
	{
		size_t len = strcspn(line, "=");
		if(len == strlen(key) && strncmp(line, key, len) == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Duplicate extension name: %s\n", key);
			free(key);
			return -1;
		}
	}
	old = *text;
	*text = clu_strcat(5, (old != NULL ? old : ""), key, "=", eq + 1, "\n");
	free(old);
	free(key);
	return 0;
}

static int req_digest(const char* name, mbedtls_md_type_t* md_alg)
{
	char* upper;
	const mbedtls_md_info_t* md_info;

	if(name == NULL)
	{
		*md_alg = DFL_MD_ALG;
		return 0;
	}
	upper = xstrdup(name);
	clu_str_upper(upper);
	md_info = mbedtls_md_info_from_string(upper);
	free(upper);
	if(md_info == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Invalid digest: %s\n", name);
		return -1;
	}
	*md_alg = mbedtls_md_get_type(md_info);
	return 0;
}

/* -pkeyopt options, in order */
#define REQ_MAX_PKEYOPTS 32
typedef struct req_pkeyopts {
	const char* v[REQ_MAX_PKEYOPTS];
	int n;
} req_pkeyopts;

static int req_opt_pkeyopt(void* ctx, const char* name, const char* value)
{
	req_pkeyopts* o = ctx;
	(void)name;
	if(o->n >= REQ_MAX_PKEYOPTS)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Too many -pkeyopt options\n");
		return -1;
	}
	o->v[o->n++] = value;
	return 0;
}

/* -set_serial, as openssl's: decimal or 0x hex. mbedtls can't write a negative serial */
static int req_opt_serial(void* ctx, const char* name, const char* value)
{
	const char* p = value + (value[0] == '-');
	int hex = (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'));
	const char* d = p + (hex ? 2 : 0);
	(void)name;

	if(*d == '\0' || strspn(d, (hex ? "0123456789abcdefABCDEF" : "0123456789")) != strlen(d))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Invalid -set_serial value: %s\n", value);
		return -1;
	}
	if(value[0] == '-')
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: A negative -set_serial is not supported: mbedtls writes non-negative serials\n");
		return -1;
	}
	*(const char**)ctx = value;
	return 0;
}

/* One -pkeyopt for algo, as openssl: 0; -1 if it isn't algo's or can't be read (openssl's "Key parameter error") */
static int req_pkeyopt(mbedtls_pk_type_t algo, const char* opt, long* bits, int* exp, mbedtls_ecp_group_id* curve, int* curve_bad)
{
	const char* v = strchr(opt, ':');
	size_t klen;

	if(v == NULL)
	{
		return -1;
	}
	klen = (size_t)(v++ - opt);
#define KEY_IS(k) (klen == strlen(k) && strncmp(opt, k, klen) == 0)
	if(algo == MBEDTLS_PK_RSA && KEY_IS("rsa_keygen_bits"))
	{
		char* end;
		long b = strtol(v, &end, 10);
		if(*v == '\0' || *end != '\0' || b <= 0)
		{
			return -1;
		}
		*bits = b;
	}
	else if(algo == MBEDTLS_PK_RSA && KEY_IS("rsa_keygen_pubexp"))
	{
		return genpkey_parse_pubexp(v, exp);
	}
	else if(algo == MBEDTLS_PK_RSA && KEY_IS("rsa_keygen_primes"))
	{
		/* mbedtls makes 2-prime keys; others fail at generation, as an unsupported count does in openssl */
		*exp = (strcmp(v, "2") == 0 ? *exp : -1);
	}
	else if(algo == MBEDTLS_PK_ECKEY && (KEY_IS("ec_paramgen_curve") || KEY_IS("group")))
	{
		const clu_curve* c = clu_curve_by_name(v);
		*curve = (c != NULL ? c->id : MBEDTLS_ECP_DP_NONE);
		*curve_bad = (c == NULL);
	}
	else if(algo == MBEDTLS_PK_ECKEY && KEY_IS("ec_param_enc"))
	{
		if(strcmp(v, "explicit") == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: ec_param_enc:explicit is not supported (keys are written with a named curve)\n");
			*curve_bad = 1;
		}
		else if(strcmp(v, "named_curve") != 0)
		{
			return -1;
		}
	}
	else
	{
		return -1;
	}
#undef KEY_IS
	return 0;
}

/*
 * -newkey rsa[:bits], <bits>, ec[:<paramfile>] (any case), then -pkeyopt:
 * generate the key, write it to keyout and leave it in key. RSA without bits
 * uses default_bits, else 2048
 */
static int req_newkey(const char* spec, const char* default_bits, const req_pkeyopts* pkeyopts, const char* keyout,
                      int encrypt, const char* pass, mbedtls_pk_context* key, clu_rng* rng)
{
	const char* colon = strchr(spec, ':');
	size_t alg_len = (colon == NULL ? strlen(spec) : (size_t)(colon - spec));
	mbedtls_pk_type_t algo;
	long bits = 0;
	int exp = 0;
	mbedtls_ecp_group_id curve = MBEDTLS_ECP_DP_NONE;
	int curve_from_file = 0;
	int curve_bad = 0;

	if(spec[0] != '\0' && strspn(spec, "0123456789") == strlen(spec))
	{
		algo = MBEDTLS_PK_RSA;
		colon = spec - 1;
	}
	else if(alg_len == 3 && strncasecmp(spec, "rsa", 3) == 0)
	{
		algo = MBEDTLS_PK_RSA;
	}
	else if(alg_len == 2 && strncasecmp(spec, "ec", 2) == 0)
	{
		algo = MBEDTLS_PK_ECKEY;
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Unsupported -newkey value: %s (use rsa[:bits] or ec[:paramfile])\n", spec);
		return -1;
	}

	if(algo == MBEDTLS_PK_RSA)
	{
		const char* size = (colon != NULL ? colon + 1 : (default_bits != NULL ? default_bits : "2048"));
		char* end;
		bits = strtol(size, &end, 10);
		if(*size == '\0' || *end != '\0' || bits < 1024 || bits > MBEDTLS_MPI_MAX_BITS)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Invalid -newkey RSA size (1024 to %d): %s\n", MBEDTLS_MPI_MAX_BITS, size);
			return -1;
		}
	}
	else if(colon != NULL)
	{
		/* As openssl: a PEM parameter file, whose curve wins over -pkeyopt */
		int ret = clu_ec_params_read(colon + 1, FORMAT_PEM, &curve);
		if(ret != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, (ret == CLU_EC_ENOFILE ? "Cannot open parameter file %s\n" :
				"Error reading parameter file %s\n"), colon + 1);
			clu_ec_params_hint(ret);
			return -1;
		}
		curve_from_file = 1;
	}

	for(int i = 0; i < pkeyopts->n; i++)
	{
		mbedtls_ecp_group_id c = curve;
		if(req_pkeyopt(algo, pkeyopts->v[i], &bits, &exp, &c, &curve_bad) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Key parameter error \"%s\"\n", pkeyopts->v[i]);
			return -1;
		}
		if(!curve_from_file)
		{
			curve = c;
		}
		else
		{
			curve_bad = 0;
		}
	}

	if(algo == MBEDTLS_PK_RSA)
	{
		if(bits < 1024 || bits > MBEDTLS_MPI_MAX_BITS)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Invalid -newkey RSA size (1024 to %d): %ld\n", MBEDTLS_MPI_MAX_BITS, bits);
			return -1;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO, "  . Generating a %ld bit RSA key ...\n", bits);
		if(exp < 0 || genpkey_generate(key, MBEDTLS_PK_RSA, (int)bits, exp, MBEDTLS_ECP_DP_NONE, rng) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Error generating rsa key\n");
			return -1;
		}
	}
	else if(curve == MBEDTLS_ECP_DP_NONE || curve_bad || genpkey_generate(key, MBEDTLS_PK_ECKEY, 0, 0, curve, rng) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Error generating ec key\n");
		return -1;
	}

	/* As openssl: AES-256-CBC unless -nodes; its pass phrase is asked for here, after generating */
	if(encrypt && pass == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: The new key is encrypted, as openssl's: give its pass phrase with -passout, "
			"or use -nodes/-noenc (there is no prompt)\n");
		return -1;
	}
	return genpkey_write_key(key, 0, FORMAT_PEM, keyout, (encrypt ? MBEDTLS_CIPHER_AES_256_CBC : MBEDTLS_CIPHER_NONE), pass, rng);
}

/* -x509: a self-signed certificate for subject and key */
static int req_build_crt(mbedtls_x509write_cert* crt, mbedtls_pk_context* key, const char* subject,
                         mbedtls_md_type_t md_alg, int version, const char* serialin, const char* daysin,
                         const clu_ext_source* ext_src, mbedtls_mpi* serial, clu_rng* rng)
{
	char not_before[16];
	char not_after[16];
	int days = (daysin != NULL ? atoi(daysin) : DFL_DAYS);
	time_t now = time(NULL);
	struct tm tm;
	int ret;

	if(days <= 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -days must be greater than 0\n");
		return -1;
	}
	if(serialin != NULL)
	{
		int hex = (serialin[0] == '0' && (serialin[1] == 'x' || serialin[1] == 'X'));
		if((ret = mbedtls_mpi_read_string(serial, (hex ? 16 : 10), serialin + (hex ? 2 : 0))) != 0)
		{
			clu_err(ret, "Reading -set_serial");
			return ret;
		}
		if(mbedtls_mpi_size(serial) > MBEDTLS_X509_RFC5280_MAX_SERIAL_LEN)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -set_serial is longer than %d bytes, which mbedtls can't write\n",
				MBEDTLS_X509_RFC5280_MAX_SERIAL_LEN);
			return -1;
		}
	}
	else if((ret = clu_random_serial(serial, rng)) != 0)
	{
		return ret;
	}

	// Self-signed: the request's subject and key are the issuer's too
	mbedtls_x509write_crt_set_subject_key(crt, key);
	mbedtls_x509write_crt_set_issuer_key(crt, key);
	if((ret = clu_x509write_crt_set_subject_name(crt, subject)) != 0 ||
		(ret = clu_x509write_crt_set_issuer_name(crt, subject)) != 0)
	{
		clu_err(ret, "Setting the certificate names");
		return ret;
	}

	// -x509v1 gives way to V3 if there are extensions to add
	if(version == MBEDTLS_X509_CRT_VERSION_1 && clu_x509_has_extensions(ext_src))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Version promoted from 1 to 3 for the extensions\n");
		version = MBEDTLS_X509_CRT_VERSION_3;
	}
	mbedtls_x509write_crt_set_version(crt, version);
	mbedtls_x509write_crt_set_md_alg(crt, md_alg);
	if((ret = clu_x509write_crt_set_serial(crt, serial)) != 0)
	{
		clu_err(ret, "Setting the serial");
		return ret;
	}

	tm = *gmtime(&now);
	strftime(not_before, sizeof(not_before), "%Y%m%d%H%M%S", &tm);
	now += (time_t)days * 24 * 60 * 60;
	tm = *gmtime(&now);
	strftime(not_after, sizeof(not_after), "%Y%m%d%H%M%S", &tm);
	if((ret = mbedtls_x509write_crt_set_validity(crt, not_before, not_after)) != 0)
	{
		clu_err(ret, "Setting the validity");
		return ret;
	}

	if(version == MBEDTLS_X509_CRT_VERSION_3)
	{
		return clu_x509_add_extensions(crt, ext_src);
	}
	return 0;
}

int req_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_pk_context key;
	mbedtls_x509write_csr req;
	mbedtls_x509write_cert crt;
	mbedtls_mpi serial;
	clu_rng rng;
	int ret;

	int reqtype = REQ_TYPE_CSR;
	int text = 0;
	const char* outfile = NULL;
	int output_format = FORMAT_PEM;
	int input_format = FORMAT_PEM;	/* accepted; -in's format is detected */
	const char* conffilein = NULL;
	const char* subj_in = NULL;
	char* subject_name = NULL;
	const char* key_filein = NULL;
	char* key_passin = NULL;
	mbedtls_md_type_t md_alg = MBEDTLS_MD_NONE;
	const char* md_alg_in = NULL;
	const char* daysin = NULL;
	const char* serialin = NULL;
	const char* newkey_optsin = NULL;
	const char* newkey_outfile = NULL;
	int newreq = 0;
	int x509v1 = 0;
	const char* csr_infile = NULL;
	int noout = 0;
	int print_subject = 0;
	clu_nameopt nameopt = { 0, 0 };
	unsigned long reqopt = 0;
	req_print pr = { 0 };
	req_pkeyopts pkeyopts = { { NULL }, 0 };
	int version = DFL_VERSION;
	unsigned char* der_buf = NULL;
	unsigned char* der = NULL;
	size_t der_len = 0;
	mbedtls_x509_csr shown_csr;
	mbedtls_x509_crt shown_crt;

	clu_conf* conf = NULL;
	const char* conffile;
	const char* dn_section;
	clu_ext_source ext_src;
	const char* extensions_in = NULL;
	char* addext_text = NULL;
	clu_conf* addext_conf = NULL;

	memset(&ext_src, 0, sizeof(ext_src));

	mbedtls_x509write_csr_init(&req);
	mbedtls_x509write_crt_init(&crt);
	mbedtls_x509_csr_init(&shown_csr);
	mbedtls_x509_crt_init(&shown_crt);
	mbedtls_mpi_init(&serial);
	mbedtls_pk_init(&key);
	clu_rng_init(&rng);

	// Accepted for openssl compatibility: -batch and no key encryption are
	// already the behaviour, and -utf8 is not supported
	int ignored = 0;
	int nodes = 0;
	const char* passout_src = NULL;
	char* key_passout = NULL;
	const clu_opt opts[] = {
		{ "-batch",      CLU_OPT_FLAG,   &ignored,        1, NULL },
		{ "-utf8",       CLU_OPT_FLAG,   &ignored,        1, NULL },
		{ "-nodes",      CLU_OPT_FLAG,   &nodes,          1, NULL },
		{ "-noenc",      CLU_OPT_FLAG,   &nodes,          1, NULL },
		{ "-passout",    CLU_OPT_STR,    &passout_src,    0, NULL },
		{ "-new",        CLU_OPT_FLAG,   &newreq,         1, NULL },
		{ "-in",         CLU_OPT_STR,    &csr_infile,     0, NULL },
		{ "-x509",       CLU_OPT_FLAG,   &reqtype,        REQ_TYPE_CRT, NULL },
		{ "-x509v1",     CLU_OPT_FLAG,   &x509v1,         1, NULL },
		{ "-days",       CLU_OPT_STR,    &daysin,         0, NULL },
		{ "-set_serial", CLU_OPT_FN_ARG, &serialin,       0, req_opt_serial },
		{ "-config",     CLU_OPT_STR,    &conffilein,     0, NULL },
		{ "-subj",       CLU_OPT_STR,    &subj_in,        0, NULL },
		{ "-extensions", CLU_OPT_STR,    &extensions_in,  0, NULL },
		{ "-reqexts",    CLU_OPT_STR,    &extensions_in,  0, NULL },
		{ "-addext",     CLU_OPT_FN_ARG, &addext_text,    0, req_opt_addext },
		{ "-key",        CLU_OPT_STR,    &key_filein,     0, NULL },
		{ "-newkey",     CLU_OPT_STR,    &newkey_optsin,  0, NULL },
		{ "-keyout",     CLU_OPT_STR,    &newkey_outfile, 0, NULL },
		{ "-passin",     CLU_OPT_FN_ARG, &key_passin,     0, clu_opt_passphrase },
		{ "-text",       CLU_OPT_FLAG,   &text,           1, NULL },
		{ "-reqopt",     CLU_OPT_FN_ARG, &reqopt,         0, clu_opt_certopt },
		{ "-out",        CLU_OPT_STR,    &outfile,        0, NULL },
		{ "-outform",    CLU_OPT_FORMAT, &output_format,  0, NULL },
		{ "-inform",     CLU_OPT_FORMAT, &input_format,   0, NULL },
		{ "-noout",      CLU_OPT_FLAG,   &noout,          1, NULL },
		{ "-subject",    CLU_OPT_FLAG,   &print_subject,  1, NULL },
		{ "-verify",     CLU_OPT_FLAG,   &pr.verify,      1, NULL },
		{ "-pkeyopt",    CLU_OPT_FN_ARG, &pkeyopts,       0, req_opt_pkeyopt },
		{ "-nameopt",    CLU_OPT_FN_ARG, &nameopt,        0, clu_opt_nameopt },
		{ NULL }
	};
	clu_opts parser = { "req", opts, clu_opt_digest, &md_alg_in, NULL, 0, 0 };

	/*
	 * 1. Options
	 */
	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	(void)ignored;
	(void)input_format;
	pr.text = text;
	pr.reqopt = reqopt;
	pr.subject = print_subject;
	pr.nameopt = &nameopt;
	if(argc <= argi)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	if(x509v1)
	{
		// Ignored, and V3 used, if any extensions are added
		version = MBEDTLS_X509_CRT_VERSION_1;
		reqtype = REQ_TYPE_CRT;
	}
	if(newreq && csr_infile != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -new and -in cannot be used together\n");
		goto exit;
	}
	if(newkey_optsin != NULL && key_filein != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -key and -newkey cannot be used together\n");
		goto exit;
	}
	if(pr.verify && reqtype == REQ_TYPE_CRT && csr_infile == NULL)
	{
		/* openssl fails too, verifying the new certificate as a request */
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -verify checks a request, not a new -x509 certificate\n");
		goto exit;
	}

	/*
	 * 2. -in only shows (and rewrites) a request
	 */
	if(csr_infile != NULL)
	{
		if(reqtype == REQ_TYPE_CRT)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -x509 with -in is not supported; sign the request with ca\n");
			goto exit;
		}
		if(req_show(csr_infile, noout, outfile, output_format, &pr) == 0)
		{
			exit_code = MBEDTLS_EXIT_SUCCESS;
		}
		goto exit;
	}

	/*
	 * 3. Config, then the subject, key file and digest
	 */
	if(subj_in != NULL)
	{
		// "/type=value/..." is openssl's syntax; otherwise mbedtls's "type=value,..."
		subject_name = (subj_in[0] == '/' ? convert_openssl_subj_to_mbedtls_subj(subj_in) : xstrdup(subj_in));
		if(subject_name == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: Invalid -subj value: %s\n", subj_in);
			goto exit;
		}
	}
	conffile = clu_resolve_config(conffilein);
	if(conffile != NULL && (conf = clu_conf_load(conffile)) == NULL)
	{
		goto exit;
	}
	if(conf != NULL && !clu_conf_has_section(conf, "req"))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ req ] not found in config file\n");
	}
	/* The section for a certificate (x509_extensions) or a request (req_extensions), as openssl */
	ext_src.conf = conf;
	ext_src.section = (extensions_in != NULL ? extensions_in :
		clu_conf_get(conf, "req", (reqtype == REQ_TYPE_CRT ? "x509_extensions" : "req_extensions")));
	if(ext_src.section != NULL && !clu_conf_has_section(conf, ext_src.section))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error checking %s extension section %s\n",
			(reqtype == REQ_TYPE_CRT ? "x509" : "request"), ext_src.section);
		goto exit;
	}
	if(addext_text != NULL && (addext_conf = clu_conf_parse(addext_text, "-addext")) == NULL)
	{
		goto exit;
	}
	ext_src.addext = addext_conf;
	ext_src.no_default_key_ids = x509v1;
	// Looked up even with -subj, so a missing section is warned about as in openssl
	dn_section = clu_conf_get_section(conf, "req", "distinguished_name");
	if(subject_name == NULL && req_subject_from_conf(conf, dn_section, &subject_name) != 0)
	{
		goto exit;
	}
	if(key_filein == NULL && newkey_optsin == NULL)
	{
		key_filein = clu_conf_get(conf, "req", "default_keyfile");
	}
	if(md_alg_in == NULL)
	{
		md_alg_in = clu_conf_get(conf, "req", "default_md");
	}

	if(key_filein == NULL && newkey_optsin == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: No key: use -key, or set default_keyfile in the config\n");
		goto exit;
	}
	if(req_digest(md_alg_in, &md_alg) != 0)
	{
		goto exit;
	}
	if(subject_name == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: No subject: use -subj, or set distinguished_name in the config\n");
		goto exit;
	}
	if(newkey_optsin != NULL && noout)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: -newkey and -noout cannot be used together\n");
		goto exit;
	}
	if(newkey_optsin != NULL)
	{
		/* As openssl: the key goes to -keyout, else default_keyfile, else stdout */
		const char* encrypt = clu_conf_get(conf, "req", "encrypt_rsa_key");
		if(encrypt == NULL)
		{
			encrypt = clu_conf_get(conf, "req", "encrypt_key");
		}
		if(newkey_outfile == NULL)
		{
			newkey_outfile = clu_conf_get(conf, "req", "default_keyfile");
		}
		nodes |= (encrypt != NULL && strcmp(encrypt, "no") == 0);
	}
	/* -passout, else the config's output_password (the pass phrase itself) */
	if(passout_src != NULL)
	{
		if((key_passout = clu_passphrase_read(passout_src)) == NULL)
		{
			goto exit;
		}
	}
	else if(clu_conf_get(conf, "req", "output_password") != NULL)
	{
		key_passout = xstrdup(clu_conf_get(conf, "req", "output_password"));
	}
	if(key_passin == NULL && clu_conf_get(conf, "req", "input_password") != NULL)
	{
		key_passin = xstrdup(clu_conf_get(conf, "req", "input_password"));
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"subject: %s, keyfile: %s, digest: %s\n", subject_name, key_filein, md_alg_in);

	/*
	 * 4. The key: generated, or loaded
	 */
	if((ret = clu_rng_seed(&rng, "req")) != 0)
	{
		goto exit;
	}
	if(newkey_optsin != NULL)
	{
		if(req_newkey(newkey_optsin, clu_conf_get(conf, "req", "default_bits"), &pkeyopts, newkey_outfile,
			!nodes, key_passout, &key, &rng) != 0)
		{
			goto exit;
		}
	}
	else if((ret = mbedtls_pk_parse_keyfile(&key, key_filein, key_passin, mbedtls_ctr_drbg_random, &rng.ctr_drbg)) != 0)
	{
		clu_err(ret, "Loading the private key");
		goto exit;
	}
	else if(newkey_outfile != NULL)
	{
		/* As openssl: -keyout gets a copy of -key, encrypted as a new key would be */
		if(!nodes && key_passout == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "req: The -keyout copy is encrypted, as openssl's: give its pass phrase with "
				"-passout, or use -nodes/-noenc (there is no prompt)\n");
			goto exit;
		}
		if(genpkey_write_key(&key, 0, FORMAT_PEM, newkey_outfile, (nodes ? MBEDTLS_CIPHER_NONE : MBEDTLS_CIPHER_AES_256_CBC),
			key_passout, &rng) != 0)
		{
			goto exit;
		}
	}

	/*
	 * 5. The request, or with -x509 a self-signed certificate
	 */
	if(reqtype == REQ_TYPE_CSR)
	{
		mbedtls_x509write_csr_set_md_alg(&req, md_alg);
		mbedtls_x509write_csr_set_key(&req, &key);
		if((ret = clu_x509write_csr_set_subject_name(&req, subject_name)) != 0)
		{
			clu_err(ret, "Setting the subject");
			goto exit;
		}
		if(clu_x509_add_csr_extensions(&req, &ext_src) != 0)
		{
			goto exit;
		}
		if((ret = clu_encode_der(csr_der, &req, &rng, &der_buf, &der, &der_len)) != 0)
		{
			clu_err(ret, "Encoding the request");
			goto exit;
		}
		if((print_subject || text || pr.verify) && (ret = clu_csr_parse_der(&shown_csr, der, der_len)) != 0)
		{
			clu_err(ret, "Reading back the request");
			goto exit;
		}
		if(pr.verify && req_verify(clu_csr_verify(&shown_csr) == 0) != 0)
		{
			goto exit;
		}
		if(req_output(outfile, output_format, "CERTIFICATE REQUEST", der, der_len, noout, &shown_csr, NULL, &pr) != 0)
		{
			goto exit;
		}
	}
	else
	{
		if(req_build_crt(&crt, &key, subject_name, md_alg, version, serialin, daysin, &ext_src, &serial, &rng) != 0)
		{
			goto exit;
		}
		if((ret = clu_encode_der(clu_crt_der, &crt, &rng, &der_buf, &der, &der_len)) != 0)
		{
			clu_err(ret, "Encoding the certificate");
			goto exit;
		}
		if((print_subject || text) && (ret = mbedtls_x509_crt_parse_der(&shown_crt, der, der_len)) != 0)
		{
			clu_err(ret, "Reading back the certificate");
			goto exit;
		}
		if(req_output(outfile, output_format, "CERTIFICATE", der, der_len, noout, NULL, &shown_crt, &pr) != 0)
		{
			goto exit;
		}
	}

	exit_code = MBEDTLS_EXIT_SUCCESS;

exit:
	mbedtls_x509write_csr_free(&req);
	mbedtls_x509write_crt_free(&crt);
	mbedtls_x509_csr_free(&shown_csr);
	mbedtls_x509_crt_free(&shown_crt);
	free(der_buf);
	mbedtls_mpi_free(&serial);
	mbedtls_pk_free(&key);
	clu_rng_free(&rng);
	clu_passphrase_free(key_passin);
	clu_passphrase_free(key_passout);
	free(subject_name);
	clu_conf_free(conf);
	clu_conf_free(addext_conf);
	free(addext_text);

	return exit_code;
}
#endif /* MBEDTLS_X509_CSR_WRITE_C && MBEDTLS_PK_PARSE_C && MBEDTLS_FS_IO &&
          MBEDTLS_ENTROPY_C && MBEDTLS_CTR_DRBG_C && MBEDTLS_PEM_WRITE_C */
