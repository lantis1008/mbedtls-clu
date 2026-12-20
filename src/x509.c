/* x509 -	Display and convert x509 certificates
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

#include "x509.h"

#define USAGE \
	"\n usage: x509 [options]\n"													\
	"\n\n General options:\n"														\
	"    -help					Display this summary\n"								\
	"\n\n Input options:\n"															\
	"    -in infile				Certificate input file (default stdin)\n"			\
	"    -inform PEM|DER		Input format (either is read)\n"					\
	"\n\n Output options:\n"														\
	"    -out outfile			Output file (default stdout)\n"						\
	"    -outform PEM|DER		Certificate output format (default PEM)\n"			\
	"    -noout					No certificate output\n"							\
	"\n\n Certificate printing options, printed in the order given:\n"				\
	"    -text					Print the certificate in text form\n"				\
	"    -serial				Print the serial number\n"							\
	"    -subject				Print the subject name\n"							\
	"    -issuer				Print the issuer name\n"							\
	"    -startdate				Print the notBefore date\n"							\
	"    -enddate				Print the notAfter date\n"							\
	"    -dates					Print both dates\n"									\
	"    -fingerprint			Print the fingerprint (SHA1, or -<digest>)\n"		\
	"    -pubkey				Print the public key in PEM\n"						\
	"    -modulus				Print the RSA modulus\n"							\
	"    -checkend arg			Check whether the certificate expires in the next arg seconds (exit 1 if so)\n" \
	"    -nameopt val			How to print names, as openssl (e.g. oneline, multiline, utf8)\n" \
	"    -certopt val			Which parts -text prints, as openssl (e.g. no_pubkey, no_sigdump)\n" \
	"    -dateopt val			Date format: rfc_822 (default) or iso_8601\n"

#if !defined(MBEDTLS_BIGNUM_C) || !defined(MBEDTLS_RSA_C) || \
	!defined(MBEDTLS_X509_CRT_PARSE_C) || !defined(MBEDTLS_FS_IO)
int x509_main(void)
{
	mbedtls_printf("MBEDTLS_BIGNUM_C and/or MBEDTLS_FS_IO and/or "
				   "MBEDTLS_RSA_C and/or MBEDTLS_X509_CRT_PARSE_C "
				   "not defined.\n");
	mbedtls_exit(0);
}
#else

#include <time.h>

/* Printing options, numbered in command-line order as openssl does */
enum { P_TEXT, P_SERIAL, P_SUBJECT, P_ISSUER, P_STARTDATE, P_ENDDATE, P_FINGERPRINT, P_PUBKEY, P_MODULUS, P_COUNT };

typedef struct x509_prints {
	int order[P_COUNT];
	int num;
} x509_prints;

static int opt_print(void* ctx, const char* name, const char* value)
{
	static const char* const names[P_COUNT] = {
		"-text", "-serial", "-subject", "-issuer", "-startdate", "-enddate", "-fingerprint", "-pubkey", "-modulus"
	};
	x509_prints* p = ctx;
	(void)value;

	if(strcmp(name, "-dates") == 0)
	{
		p->order[P_STARTDATE] = ++p->num;
		p->order[P_ENDDATE] = ++p->num;
		return 0;
	}
	for(int i = 0; i < P_COUNT; i++)
	{
		if(strcmp(name, names[i]) == 0)
		{
			p->order[i] = ++p->num;
		}
	}
	return 0;
}

static int opt_dateopt(void* ctx, const char* name, const char* value)
{
	if(strcasecmp(value, "rfc_822") == 0 || strcasecmp(value, "iso_8601") == 0)
	{
		*(int*)ctx = (strcasecmp(value, "iso_8601") == 0);
		return 0;
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Invalid date format: %s\n", value);
	(void)name;
	return -1;
}

static int print_fingerprint(FILE* out, const mbedtls_x509_crt* crt, const char* digest)
{
	char* upper = xstrdup(digest == NULL ? "SHA1" : digest);
	const mbedtls_md_info_t* md;
	unsigned char hash[MBEDTLS_MD_MAX_SIZE];
	unsigned char n;

	clu_str_upper(upper);
	md = mbedtls_md_info_from_string(upper);
	free(upper);
	if(md == NULL || mbedtls_md(md, crt->raw.p, crt->raw.len, hash) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "x509: Unknown digest\n");
		return -1;
	}
	n = mbedtls_md_get_size(md);
	fprintf(out, "%s Fingerprint=", (digest == NULL ? "SHA1" : digest));
	for(unsigned char i = 0; i < n; i++)
	{
		fprintf(out, "%02X%c", hash[i], (i + 1 == n ? '\n' : ':'));
	}
	return 0;
}

static int print_modulus(FILE* out, const mbedtls_x509_crt* crt)
{
	mbedtls_mpi N;
	char hex[2 * MBEDTLS_MPI_MAX_SIZE + 3];
	size_t olen;
	const char* h = hex;
	int ret = 0;

	fputs("Modulus=", out);
	if(mbedtls_pk_get_type(&crt->pk) != MBEDTLS_PK_RSA)
	{
		fputs("No modulus for this public key type\n", out);
		return 0;
	}
	mbedtls_mpi_init(&N);
	if(mbedtls_rsa_export(mbedtls_pk_rsa(crt->pk), &N, NULL, NULL, NULL, NULL) != 0 ||
		mbedtls_mpi_write_string(&N, 16, hex, sizeof(hex), &olen) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "x509: Could not read the modulus\n");
		ret = -1;
	}
	else
	{
		/* openssl's BN_print has no leading zeros */
		while(h[0] == '0' && h[1] != '\0')
		{
			h++;
		}
		fprintf(out, "%s\n", h);
	}
	mbedtls_mpi_free(&N);
	return ret;
}

static int print_pubkey(FILE* out, const mbedtls_x509_crt* crt)
{
	char* pem;
	int ret = clu_pem_encode("PUBLIC KEY", crt->pk_raw.p, crt->pk_raw.len, &pem);

	if(ret != 0)
	{
		clu_err(ret, "x509: Encoding the public key");
		return -1;
	}
	fputs(pem, out);
	free(pem);
	return 0;
}

static int print_item(FILE* out, int item, const mbedtls_x509_crt* crt, const clu_nameopt* nameopt,
	unsigned long certopt, int iso, const char* digest)
{
	char buf[64];
	char* s;

	switch(item)
	{
		case P_TEXT:
			return clu_crt_print_text(out, crt, nameopt, certopt);
		case P_SERIAL:
			s = clu_serial_hex(&crt->serial);
			fprintf(out, "serial=%s\n", s);
			free(s);
			return 0;
		case P_SUBJECT:
			return clu_name_print(out, "subject=", &crt->subject, nameopt);
		case P_ISSUER:
			return clu_name_print(out, "issuer=", &crt->issuer, nameopt);
		case P_STARTDATE:
			clu_time_text(buf, sizeof(buf), &crt->valid_from, iso);
			fprintf(out, "notBefore=%s\n", buf);
			return 0;
		case P_ENDDATE:
			clu_time_text(buf, sizeof(buf), &crt->valid_to, iso);
			fprintf(out, "notAfter=%s\n", buf);
			return 0;
		case P_FINGERPRINT:
			return print_fingerprint(out, crt, digest);
		case P_PUBKEY:
			return print_pubkey(out, crt);
		case P_MODULUS:
			return print_modulus(out, crt);
	}
	return 0;
}

/* Whether t is before now + offset seconds, as openssl's X509_cmp_time */
static int expires_by(const mbedtls_x509_time* t, long long offset)
{
	time_t when = time(NULL) + (time_t)offset;
	struct tm tm;
	char a[48];
	char b[48];

	gmtime_r(&when, &tm);
	snprintf(a, sizeof(a), "%04d%02d%02d%02d%02d%02d", t->year, t->mon, t->day, t->hour, t->min, t->sec);
	snprintf(b, sizeof(b), "%04d%02d%02d%02d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
	return strcmp(a, b) < 0;
}

int x509_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_x509_crt crt;
	const char* infile = NULL;
	const char* outfile = NULL;
	const char* checkend_in = NULL;
	const char* digest = NULL;
	int informat = FORMAT_PEM;
	int outformat = FORMAT_PEM;
	int noout = 0;
	int iso = 0;
	unsigned long certopt = 0;
	clu_nameopt nameopt = { 0, 0 };
	x509_prints prints;
	char* data = NULL;
	size_t len;
	FILE* out = NULL;
	int ret;

	memset(&prints, 0, sizeof(prints));
	mbedtls_x509_crt_init(&crt);

	const clu_opt opts[] = {
		{ "-in",          CLU_OPT_STR,    &infile,      0, NULL },
		{ "-inform",      CLU_OPT_FORMAT, &informat,    0, NULL },
		{ "-out",         CLU_OPT_STR,    &outfile,     0, NULL },
		{ "-outform",     CLU_OPT_FORMAT, &outformat,   0, NULL },
		{ "-noout",       CLU_OPT_FLAG,   &noout,       1, NULL },
		{ "-text",        CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-serial",      CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-subject",     CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-issuer",      CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-startdate",   CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-enddate",     CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-dates",       CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-fingerprint", CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-pubkey",      CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-modulus",     CLU_OPT_FN,     &prints,      0, opt_print },
		{ "-checkend",    CLU_OPT_STR,    &checkend_in, 0, NULL },
		{ "-nameopt",     CLU_OPT_FN_ARG, &nameopt,     0, clu_opt_nameopt },
		{ "-certopt",     CLU_OPT_FN_ARG, &certopt,     0, clu_opt_certopt },
		{ "-dateopt",     CLU_OPT_FN_ARG, &iso,         0, opt_dateopt },
		{ NULL }
	};
	clu_opts parser = { "x509", opts, clu_opt_digest, &digest, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	(void)informat;

	if(checkend_in != NULL)
	{
		char* end;
		errno = 0;
		strtoll(checkend_in, &end, 10);
		if(*checkend_in == '\0' || *end != '\0' || errno != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "x509: Invalid number \"%s\" for option -checkend\n", checkend_in);
			goto exit;
		}
	}

	if((data = clu_read_file(infile, &len)) == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "x509: Could not read %s\n", (infile == NULL ? "stdin" : infile));
		goto exit;
	}
	/* mbedtls takes either encoding; PEM must include its NUL */
	ret = mbedtls_x509_crt_parse(&crt, (const unsigned char*)data, (strstr(data, "-----BEGIN") != NULL ? len + 1 : len));
	if(ret != 0)
	{
		clu_err(ret, "Reading the certificate");
		goto exit;
	}

	if((out = clu_open_output(outfile)) == NULL)
	{
		goto exit;
	}
	for(int n = 1; n <= prints.num; n++)
	{
		for(int i = 0; i < P_COUNT; i++)
		{
			if(prints.order[i] == n && print_item(out, i, &crt, &nameopt, certopt, iso, digest) != 0)
			{
				goto exit;
			}
		}
	}
	if(checkend_in != NULL)
	{
		int expires = expires_by(&crt.valid_to, strtoll(checkend_in, NULL, 10));
		fprintf(out, "Certificate will%s expire\n", (expires ? "" : " not"));
		exit_code = (expires ? MBEDTLS_EXIT_FAILURE : MBEDTLS_EXIT_SUCCESS);
		goto exit;
	}
	if(!noout)
	{
		FILE* f = out;
		out = NULL;
		if(clu_write_der_to(f, outfile, outformat, "CERTIFICATE", crt.raw.p, crt.raw.len) != 0)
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
	mbedtls_x509_crt_free(&crt);
	return exit_code;
}
#endif /* MBEDTLS_BIGNUM_C && MBEDTLS_RSA_C && MBEDTLS_X509_CRT_PARSE_C && MBEDTLS_FS_IO */
