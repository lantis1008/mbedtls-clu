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
	"    -in infile				CRL input file (PEM or DER, auto-detected)\n"				\
	"    -out outfile			Write the CRL to a file (default: stdout)\n"			\
	"    -outform PEM|DER		Output format for -out (default PEM)\n"						\
	"    -noout					Don't output the CRL (only print requested fields)\n"			\
	"\n\n CRL printing options:\n"															\
	"    -text					Print the CRL in text form\n"								\
	"    -issuer				Print the issuer DN\n"										\
	"    -crlnumber				Print the CRL number\n"										\
	"    -lastupdate			Print the lastUpdate field\n"								\
	"    -nextupdate			Print the nextUpdate field\n"								\
	"\n\n CRL verification options:\n"														\
	"    -verify				Verify the CRL's signature (requires -CAfile)\n"			\
	"    -CAfile infile			Trusted CA certificate (or PEM bundle) to verify against\n"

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

int crl_main(int argc, char** argv, int argi)
{
    int ret = 1;
    int exit_code = MBEDTLS_EXIT_FAILURE;
    char buf[16000];
    mbedtls_x509_crl crl;
    mbedtls_x509_crt cacert;

	int text = 0;
	int noout = 0;
	int print_issuer = 0;
	int print_crlnumber = 0;
	int print_lastupdate = 0;
	int print_nextupdate = 0;
	int do_verify = 0;
	int output_format = FORMAT_PEM;
	const char* crlfile_in = NULL;
	const char* crlfile_out = NULL;
	const char* cafile_in = NULL;

    /*
     * Set to sane values
     */
	mbedtls_x509_crl_init(&crl);
	mbedtls_x509_crt_init(&cacert);


	const clu_opt opts[] = {
		{ "-in",         CLU_OPT_STR,    &crlfile_in,       0, NULL },
		{ "-out",        CLU_OPT_STR,    &crlfile_out,      0, NULL },
		{ "-outform",    CLU_OPT_FORMAT, &output_format,    0, NULL },
		{ "-CAfile",     CLU_OPT_STR,    &cafile_in,        0, NULL },
		{ "-text",       CLU_OPT_FLAG,   &text,             1, NULL },
		{ "-noout",      CLU_OPT_FLAG,   &noout,            1, NULL },
		{ "-issuer",     CLU_OPT_FLAG,   &print_issuer,     1, NULL },
		{ "-crlnumber",  CLU_OPT_FLAG,   &print_crlnumber,  1, NULL },
		{ "-lastupdate", CLU_OPT_FLAG,   &print_lastupdate, 1, NULL },
		{ "-nextupdate", CLU_OPT_FLAG,   &print_nextupdate, 1, NULL },
		{ "-verify",     CLU_OPT_FLAG,   &do_verify,        1, NULL },
		{ NULL }
	};
	clu_opts parser = { "crl", opts, NULL, NULL, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(crlfile_in == NULL)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	if(do_verify && cafile_in == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "crl: -verify requires -CAfile\n");
		goto exit;
	}

	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: crlfile_in: %s\n", crlfile_in);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: crlfile_out: %s\n", crlfile_out);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: outform: %s\n", (output_format == FORMAT_PEM ? "PEM" : "DER"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: noout: %d\n", noout);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: text: %d\n", text);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: verify: %d\n", do_verify);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: cafile_in: %s\n", cafile_in);

	/*
	 * 1.0. Load the CRL
	 */
	mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"\n  . Loading the CRL ...");
	fflush(stdout);

	ret = mbedtls_x509_crl_parse_file(&crl, crlfile_in);
	if (ret != 0) {
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crl_parse_file returned -0x%04x\n\n", (unsigned int) -ret);
		goto exit;
	}

	mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

	if(text)
	{
		ret = mbedtls_x509_crl_info(buf, sizeof(buf) - 1, "      ", &crl);
		if (ret == -1) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crl_info returned %d\n\n", ret);
			goto exit;
		}
		mbedtls_printf("%s\n", buf);
	}

	if(print_issuer)
	{
		char dnbuf[512];
		ret = mbedtls_x509_dn_gets(dnbuf, sizeof(dnbuf), &crl.issuer);
		if (ret < 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_dn_gets returned %d\n\n", ret);
			goto exit;
		}
		mbedtls_printf("issuer=%s\n", dnbuf);
	}

	if(print_crlnumber)
	{
		size_t len;
		const unsigned char* num = crl_number(&crl, &len);
		printf("crlNumber=");
		if(num != NULL)
		{
			printf("0x");
			print_integer_hex(num, len);
		}
		else
		{
			printf("<NONE>");
		}
		printf("\n");
	}

	if(print_lastupdate)
	{
		mbedtls_printf("lastUpdate=%04d-%02d-%02d %02d:%02d:%02d UTC\n",
			crl.this_update.year, crl.this_update.mon, crl.this_update.day,
			crl.this_update.hour, crl.this_update.min, crl.this_update.sec);
	}

	if(print_nextupdate)
	{
		mbedtls_printf("nextUpdate=%04d-%02d-%02d %02d:%02d:%02d UTC\n",
			crl.next_update.year, crl.next_update.mon, crl.next_update.day,
			crl.next_update.hour, crl.next_update.min, crl.next_update.sec);
	}

	if(do_verify)
	{
		mbedtls_x509_crt* cur;
		int verify_ok = 0;

		ret = mbedtls_x509_crt_parse_file(&cacert, cafile_in);
		if (ret != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crt_parse_file returned -0x%04x\n\n", (unsigned int) -ret);
			goto exit;
		}

		cur = &cacert;
		while(cur != NULL && x509_name_cmp(&crl.issuer, &cur->subject) != 0)
		{
			cur = cur->next;
		}

		if(cur == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"verify failure\n  !  CRL issuer does not match any subject in -CAfile\n\n");
		}
		else
		{
			unsigned char hash[MBEDTLS_MD_MAX_SIZE];
			size_t hash_length = 0;

#if defined(MBEDTLS_USE_PSA_CRYPTO)
			psa_algorithm_t psa_algorithm = mbedtls_md_psa_alg_from_type(crl.MBEDTLS_PRIVATE(sig_md));
			if (psa_hash_compute(psa_algorithm, crl.tbs.p, crl.tbs.len,
								 hash, sizeof(hash), &hash_length) != PSA_SUCCESS) {
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"verify failure\n  !  psa_hash_compute failed\n\n");
				goto exit;
			}
#else
			const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(crl.MBEDTLS_PRIVATE(sig_md));
			hash_length = mbedtls_md_get_size(md_info);
			if (mbedtls_md(md_info, crl.tbs.p, crl.tbs.len, hash) != 0) {
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"verify failure\n  !  mbedtls_md failed\n\n");
				goto exit;
			}
#endif /* MBEDTLS_USE_PSA_CRYPTO */

			ret = mbedtls_pk_verify_ext(crl.MBEDTLS_PRIVATE(sig_pk), crl.MBEDTLS_PRIVATE(sig_opts),
										&cur->pk, crl.MBEDTLS_PRIVATE(sig_md),
										hash, hash_length,
										crl.MBEDTLS_PRIVATE(sig).p, crl.MBEDTLS_PRIVATE(sig).len);
			verify_ok = (ret == 0);
		}

		if(verify_ok)
		{
			fprintf(stderr, "verify OK\n");
		}
		else
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"verify failure\n");
			goto exit;
		}
	}

	// Without -out the CRL goes to stdout unless -noout, as with openssl
	if(!noout)
	{
		if(clu_write_der_blob(crlfile_out, output_format, "X509 CRL", crl.raw.p, crl.raw.len) != 0)
		{
			goto exit;
		}
	}

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:

	mbedtls_x509_crl_free(&crl);
	mbedtls_x509_crt_free(&cacert);

    return exit_code;
}
#endif /* MBEDTLS_BIGNUM_C && MBEDTLS_ENTROPY_C && MBEDTLS_X509_CRL_PARSE_C &&
		MBEDTLS_X509_CRT_PARSE_C && MBEDTLS_FS_IO && MBEDTLS_CTR_DRBG_C &&
		MBEDTLS_PK_C && MBEDTLS_MD_C */
