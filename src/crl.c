/* crl -	Display and verify x509 CRLs
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl crl -in /path/to/file -text -noout etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 *			Based on example mbedtls/programs/x509/crl_app.c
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

#include "crl.h"


#define USAGE \
    "\n usage: crl [options]\n"															\
    "\n\n General options:\n"																\
    "    -help					Display this summary\n"										\
	"    -in infile				CRL input file (default stdin)\n"				\
	"    -inform PEM|DER		Input format (default PEM)\n"				\
	"    -out outfile			Write the CRL, and its text, to a file (default: stdout)\n"			\
	"    -outform PEM|DER		Output format for -out (default PEM)\n"						\
	"    -noout					Don't output the CRL\n"			\
	"\n\n CRL printing options, printed in the order given:\n"															\
	"    -issuer				Print the issuer DN\n"										\
	"    -crlnumber				Print the CRL number\n"										\
	"    -lastupdate			Print the lastUpdate field\n"								\
	"    -nextupdate			Print the nextUpdate field\n"								\
	"    -fingerprint			Print the fingerprint (SHA1, or -<digest>)\n"		\
	"    -text					Print the CRL in text form, into the output\n"								\
	"    -nameopt val			How to print names, as openssl (e.g. oneline, multiline, utf8)\n" \
	"    -dateopt val			Date format for -lastupdate/-nextupdate: rfc_822 or iso_8601\n"	\
	"\n\n CRL verification options:\n"														\
	"    -verify				Verify the CRL's signature\n"			\
	"    -CAfile infile			Trusted CA certificate (or PEM bundle) to verify against; implies -verify\n"

#if !defined(MBEDTLS_BIGNUM_C) || !defined(MBEDTLS_ENTROPY_C) ||  \
    !defined(MBEDTLS_X509_CRL_PARSE_C) || !defined(MBEDTLS_X509_CRT_PARSE_C) || \
	!defined(MBEDTLS_FS_IO) || !defined(MBEDTLS_CTR_DRBG_C) || \
	!defined(MBEDTLS_PK_C) || !defined(MBEDTLS_MD_C)
int crl_main(void)
{
    mbedtls_printf("MBEDTLS_BIGNUM_C and/or MBEDTLS_ENTROPY_C and/or "
                   "MBEDTLS_X509_CRL_PARSE_C and/or MBEDTLS_X509_CRT_PARSE_C and/or "
                   "MBEDTLS_FS_IO and/or MBEDTLS_CTR_DRBG_C and/or "
                   "MBEDTLS_PK_C and/or MBEDTLS_MD_C "
                   "not defined.\n");
    mbedtls_exit(0);
}
#else

/* Printing options, numbered in command-line order as openssl does */
enum { P_ISSUER, P_CRLNUMBER, P_LASTUPDATE, P_NEXTUPDATE, P_FINGERPRINT, P_COUNT };

typedef struct crl_prints {
	int order[P_COUNT];
	int num;
} crl_prints;

static int opt_print(void* ctx, const char* name, const char* value)
{
	static const char* const names[P_COUNT] = { "-issuer", "-crlnumber", "-lastupdate", "-nextupdate", "-fingerprint" };
	crl_prints* p = ctx;
	(void)value;

	for(int i = 0; i < P_COUNT; i++)
	{
		if(strcmp(name, names[i]) == 0)
		{
			p->order[i] = ++p->num;
		}
	}
	return 0;
}

/* The CRL Number extension's INTEGER contents, or NULL */
static const unsigned char* crl_number(const mbedtls_x509_crl* crl, size_t* len)
{
	unsigned char* p = crl->crl_ext.p;
	const unsigned char* end = p + crl->crl_ext.len;
	size_t n;

	if(crl->crl_ext.len == 0 || mbedtls_asn1_get_tag(&p, end, &n, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
	{
		return NULL;
	}
	while(p < end)
	{
		const unsigned char* ext_end;
		unsigned char* oid;
		size_t oid_len;
		int critical;

		if(mbedtls_asn1_get_tag(&p, end, &n, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
		{
			return NULL;
		}
		ext_end = p + n;
		if(mbedtls_asn1_get_tag(&p, ext_end, &oid_len, MBEDTLS_ASN1_OID) != 0)
		{
			return NULL;
		}
		oid = p;
		p += oid_len;
		mbedtls_asn1_get_bool(&p, ext_end, &critical);
		if(MBEDTLS_OID_CMP_RAW(MBEDTLS_OID_CRL_NUMBER, oid, oid_len) == 0)
		{
			if(mbedtls_asn1_get_tag(&p, ext_end, &n, MBEDTLS_ASN1_OCTET_STRING) != 0 ||
				mbedtls_asn1_get_tag(&p, ext_end, len, MBEDTLS_ASN1_INTEGER) != 0)
			{
				return NULL;
			}
			return p;
		}
		p = (unsigned char*)ext_end;
	}
	return NULL;
}

/* As openssl's i2a_ASN1_INTEGER: the magnitude in hex, a "-" if negative */
static void print_integer_hex(const unsigned char* p, size_t len)
{
	unsigned char* mag = xmalloc(len + 1);
	size_t n = len;
	int neg = (len > 0 && (p[0] & 0x80));

	memcpy(mag, p, len);
	if(neg)
	{
		/* two's complement */
		int carry = 1;
		for(size_t i = len; i-- > 0; )
		{
			int v = (unsigned char)~mag[i] + carry;
			mag[i] = (unsigned char)v;
			carry = v >> 8;
		}
	}
	p = mag;
	while(n > 1 && p[0] == 0)
	{
		p++;
		n--;
	}
	printf("%s", neg ? "-" : "");
	for(size_t i = 0; i < n; i++)
	{
		printf("%s%02X", (i != 0 && i % 35 == 0) ? "\\\n" : "", p[i]);
	}
	free(mag);
}

static void print_update(const char* label, const mbedtls_x509_time* t, int iso)
{
	char buf[64];

	if(t->year == 0)
	{
		printf("%s=NONE\n", label);
		return;
	}
	clu_time_text(buf, sizeof(buf), t, iso);
	printf("%s=%s\n", label, buf);
}

/* As openssl: the issuer's certificate from cafile, then the signature. 0 or -1 (logged) */
static int crl_verify(const mbedtls_x509_crl* crl, const char* cafile)
{
	mbedtls_x509_crt ca;
	const mbedtls_x509_crt* cur;
	unsigned char hash[MBEDTLS_MD_MAX_SIZE];
	const mbedtls_md_info_t* md = mbedtls_md_info_from_type(crl->MBEDTLS_PRIVATE(sig_md));
	int ret;

	mbedtls_x509_crt_init(&ca);
	if((ret = mbedtls_x509_crt_parse_file(&ca, cafile)) != 0)
	{
		clu_err(ret, "Reading -CAfile");
		mbedtls_x509_crt_free(&ca);
		return -1;
	}
	for(cur = &ca; cur != NULL && x509_name_cmp(&crl->issuer, &cur->subject) != 0; cur = cur->next);
	if(cur == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error getting CRL issuer certificate\n");
		mbedtls_x509_crt_free(&ca);
		return -1;
	}
	ret = -1;
	if(md != NULL && mbedtls_md(md, crl->tbs.p, crl->tbs.len, hash) == 0)
	{
		ret = mbedtls_pk_verify_ext(crl->MBEDTLS_PRIVATE(sig_pk), crl->MBEDTLS_PRIVATE(sig_opts),
			(mbedtls_pk_context*)&cur->pk, crl->MBEDTLS_PRIVATE(sig_md), hash, mbedtls_md_get_size(md),
			crl->MBEDTLS_PRIVATE(sig).p, crl->MBEDTLS_PRIVATE(sig).len);
	}
	mbedtls_x509_crt_free(&ca);
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "verify failure\n");
		return -1;
	}
	fprintf(stderr, "verify OK\n");
	return 0;
}

int crl_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_x509_crl crl;
	int text = 0;
	int noout = 0;
	int do_verify = 0;
	int informat = FORMAT_PEM;
	int outformat = FORMAT_PEM;
	int iso = 0;
	clu_nameopt nameopt = { 0, 0 };
	crl_prints prints;
	const char* infile = NULL;
	const char* outfile = NULL;
	const char* cafile = NULL;
	const char* digest = NULL;
	char* data = NULL;
	size_t len;
	int pem;
	FILE* out = NULL;
	int ret;

	memset(&prints, 0, sizeof(prints));
	mbedtls_x509_crl_init(&crl);

	const clu_opt opts[] = {
		{ "-in",          CLU_OPT_STR,    &infile,    0, NULL },
		{ "-inform",      CLU_OPT_FORMAT, &informat,  0, NULL },
		{ "-out",         CLU_OPT_STR,    &outfile,   0, NULL },
		{ "-outform",     CLU_OPT_FORMAT, &outformat, 0, NULL },
		{ "-CAfile",      CLU_OPT_STR,    &cafile,    0, NULL },
		{ "-text",        CLU_OPT_FLAG,   &text,      1, NULL },
		{ "-noout",       CLU_OPT_FLAG,   &noout,     1, NULL },
		{ "-verify",      CLU_OPT_FLAG,   &do_verify, 1, NULL },
		{ "-issuer",      CLU_OPT_FN,     &prints,    0, opt_print },
		{ "-crlnumber",   CLU_OPT_FN,     &prints,    0, opt_print },
		{ "-lastupdate",  CLU_OPT_FN,     &prints,    0, opt_print },
		{ "-nextupdate",  CLU_OPT_FN,     &prints,    0, opt_print },
		{ "-fingerprint", CLU_OPT_FN,     &prints,    0, opt_print },
		{ "-nameopt",     CLU_OPT_FN_ARG, &nameopt,   0, clu_opt_nameopt },
		{ "-dateopt",     CLU_OPT_FN_ARG, &iso,       0, clu_opt_dateopt },
		{ NULL }
	};
	clu_opts parser = { "crl", opts, clu_opt_digest, &digest, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}

	if((data = clu_read_file(infile, &len)) == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "crl: Could not read %s\n", (infile == NULL ? "stdin" : infile));
		goto exit;
	}
	/* As openssl, the input must be in -inform's format. PEM must include its NUL */
	pem = (strstr(data, "-----BEGIN") != NULL);
	if(pem != (informat == FORMAT_PEM) ||
		(ret = mbedtls_x509_crl_parse(&crl, (const unsigned char*)data, (pem ? len + 1 : len))) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find CRL from %s\n", (infile == NULL ? "<stdin>" : infile));
		goto exit;
	}

	if((do_verify || cafile != NULL) && (cafile == NULL || crl_verify(&crl, cafile) != 0))
	{
		if(cafile == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error getting CRL issuer certificate\n");
		}
		goto exit;
	}

	/* Fields to stdout; the text and the CRL to -out, as openssl */
	for(int n = 1; n <= prints.num; n++)
	{
		for(int i = 0; i < P_COUNT; i++)
		{
			if(prints.order[i] != n)
			{
				continue;
			}
			switch(i)
			{
				case P_ISSUER:
					ret = clu_name_print(stdout, "issuer=", &crl.issuer, &nameopt);
					break;
				case P_CRLNUMBER:
				{
					size_t num_len;
					const unsigned char* num = crl_number(&crl, &num_len);
					printf("crlNumber=");
					if(num != NULL)
					{
						printf("0x");
						print_integer_hex(num, num_len);
					}
					else
					{
						printf("<NONE>");
					}
					printf("\n");
					ret = 0;
					break;
				}
				case P_LASTUPDATE:
					print_update("lastUpdate", &crl.this_update, iso);
					ret = 0;
					break;
				case P_NEXTUPDATE:
					print_update("nextUpdate", &crl.next_update, iso);
					ret = 0;
					break;
				default:
					ret = clu_print_fingerprint(stdout, "crl", crl.raw.p, crl.raw.len, digest, 1);
					break;
			}
			if(ret != 0)
			{
				goto exit;
			}
		}
	}
	fflush(stdout);

	if((text || !noout) && (out = clu_open_output(outfile)) == NULL)
	{
		goto exit;
	}
	if(text && clu_crl_print_text(out, &crl, &nameopt) != 0)
	{
		goto exit;
	}
	if(!noout)
	{
		FILE* f = out;
		out = NULL;
		if(clu_write_der_to(f, outfile, outformat, "X509 CRL", crl.raw.p, crl.raw.len) != 0)
		{
			goto exit;
		}
	}
	exit_code = MBEDTLS_EXIT_SUCCESS;

exit:
	if(out != NULL && out != stdout)
	{
		fclose(out);
	}
	free(data);
	mbedtls_x509_crl_free(&crl);
	return exit_code;
}
#endif /* MBEDTLS_BIGNUM_C && MBEDTLS_ENTROPY_C && MBEDTLS_X509_CRL_PARSE_C &&
		MBEDTLS_X509_CRT_PARSE_C && MBEDTLS_FS_IO && MBEDTLS_CTR_DRBG_C &&
		MBEDTLS_PK_C && MBEDTLS_MD_C */
