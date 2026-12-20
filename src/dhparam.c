/* dhparam -	Generate and output an ASN.1 compliant DH paramter file
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl dhparam -out /path/to/file bits
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 *			Based on example mbedtls/programs/pkey/dh_genprime.c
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

#include "dhparam.h"

#if !defined(MBEDTLS_BIGNUM_C) || !defined(MBEDTLS_ENTROPY_C) ||   \
    !defined(MBEDTLS_FS_IO) || !defined(MBEDTLS_CTR_DRBG_C) ||     \
    !defined(MBEDTLS_GENPRIME)
int dhparam_main(void)
{
    mbedtls_printf("MBEDTLS_BIGNUM_C and/or MBEDTLS_ENTROPY_C and/or "
                   "MBEDTLS_FS_IO and/or MBEDTLS_CTR_DRBG_C and/or "
                   "MBEDTLS_GENPRIME not defined.\n");
    mbedtls_exit(0);
}
#else

#define USAGE \
    "\n usage: dhparam [options] [numbits]\n"														\
    "\n\n General options:\n"																		\
    "    -help					Display this summary\n"												\
	"\n\n Input options:\n"																			\
	"    -in infile				Input file\n"														\
	"    -check					Check for valid/safe DH Params\n"									\
	"\n\n Output options:\n"																		\
	"    -out outfile			Output file (default: stdout)\n"														\
	"    -outform PEM|DER		Output format, DER or PEM\n"										\
	"    -text					Prints a text form of the DH parameters\n"							\
	"    -noout					Don't output any DH parameters\n"									\
	"    -2						Generate parameters using 2 as the generator value (default)\n"		\
	"    -3						Generate parameters using 3 as the generator value\n"				\
	"    -5						Generate parameters using 5 as the generator value\n"				\
	"\n\n Parameters:\n"																			\
	"    numbits				Nubmer of bits if generating parameters (optional, default 2048)\n"
	

#define DFL_BITS    2048

/*
 * For historical reasons dhparam has always offered G = 2, 3 or 5, with 2 being the default
 */
#define DFL_GENERATOR 2

int clu_dhm_params_write_der(mbedtls_mpi* G, mbedtls_mpi* P, unsigned char *buf, size_t size)
{
    int ret = MBEDTLS_ERR_ERROR_CORRUPTION_DETECTED;
    unsigned char *c, *start;
    unsigned char **p;
    size_t len = 0;

    if (size == 0) {
        return MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
    }

	start = buf;
    c = buf + size;
	p = &c;

    /* Export G */
    if ((ret = mbedtls_asn1_write_mpi(p, start, G)) < 0) {
        goto end_of_export;
    }
    len += ret;

    /* Export P */
    if ((ret = mbedtls_asn1_write_mpi(p, start, P)) < 0) {
        goto end_of_export;
    }
    len += ret;

end_of_export:

    if (ret < 0) {
        return ret;
    }

    MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(p, start, len));
    MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(p, start, MBEDTLS_ASN1_CONSTRUCTED |
                                                     MBEDTLS_ASN1_SEQUENCE));

    if (c - buf < 1) {
        return MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
    }

    return (int) len;
}

typedef struct dhm_params {
	mbedtls_mpi* G;
	mbedtls_mpi* P;
} dhm_params;

static int dhm_params_der(void* obj, unsigned char* buf, size_t size, clu_rng* rng)
{
	dhm_params* params = obj;
	(void)rng;
	return clu_dhm_params_write_der(params->G, params->P, buf, size);
}

static int print_dhm_text(mbedtls_mpi* G, mbedtls_mpi* P)
{
	int ret;

	mbedtls_printf("\nDH Parameters: (%zd bit)\n",mbedtls_mpi_bitlen(P));
	if((ret = print_mpi_hex_text(P, "P")) == 0)
	{
		ret = print_mpi_inthex_text(G, "G");
	}
	return ret;
}

int write_dhm_params(mbedtls_mpi* G, mbedtls_mpi* P, int textout, int output_format, const char* output_file)
{
	int ret;
	dhm_params params = { G, P };
	int format = output_format;
	unsigned char* buf;
	unsigned char* der;
	size_t len;

	if ((ret = clu_encode_der(dhm_params_der, &params, NULL, &buf, &der, &len)) != 0) {
		clu_err(ret, "Encoding the DH parameters");
		return ret;
	}

	if(format == FORMAT_PEM && textout)
	{
		char* pem;
		if((ret = clu_pem_encode("DH PARAMETERS", der, len, &pem)) != 0)
		{
			clu_err(ret, "PEM encoding");
			free(buf);
			return ret;
		}
		ret = print_dhm_text(G, P);
		// To stdout, the PEM written below follows the text directly
		if(ret == 0 && output_file != NULL)
		{
			mbedtls_printf("%s\n", pem);
		}
		free(pem);
		if(ret != 0)
		{
			free(buf);
			return ret;
		}
	}

	ret = clu_write_der_blob(output_file, format, "DH PARAMETERS", der, len);
	free(buf);
	return ret;
}

int dhparam_main(int argc, char** argv, int argi)
{
	int ret = 1;
    int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_mpi G, P, Q;
    clu_rng rng;
    const char* pers = "dhparam";
    int nbits = DFL_BITS;
	const char* outfile = NULL;
	int generator = DFL_GENERATOR;
	int output_format = FORMAT_PEM;
	int noout = 0;
	int text = 0;
	const char* infile = NULL;
	int check = 0;
	int nbits_given = 0;

	mbedtls_mpi_init(&G); mbedtls_mpi_init(&P); mbedtls_mpi_init(&Q);
    clu_rng_init(&rng);
	
	const char* nbits_arg = NULL;
	const clu_opt opts[] = {
		{ "-in",      CLU_OPT_STR,    &infile,        0, NULL },
		{ "-out",     CLU_OPT_STR,    &outfile,       0, NULL },
		{ "-outform", CLU_OPT_FORMAT, &output_format, 0, NULL },
		{ "-check",   CLU_OPT_FLAG,   &check,         1, NULL },
		{ "-text",    CLU_OPT_FLAG,   &text,          1, NULL },
		{ "-noout",   CLU_OPT_FLAG,   &noout,         1, NULL },
		{ "-2",       CLU_OPT_FLAG,   &generator,     2, NULL },
		{ "-3",       CLU_OPT_FLAG,   &generator,     3, NULL },
		{ "-5",       CLU_OPT_FLAG,   &generator,     5, NULL },
		{ NULL }
	};
	clu_opts parser = { "dhparam", opts, NULL, NULL, &nbits_arg, 1, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(nbits_arg != NULL)
	{
		char* endp;
		long n = strtol(nbits_arg, &endp, 10);
		if(*endp != '\0' || n <= 0 || n > MBEDTLS_MPI_MAX_BITS)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "dhparam: Invalid number of bits: %s\n", nbits_arg);
			goto exit;
		}
		nbits = (int)n;
		nbits_given = 1;
	}

	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"out: %s\n", outfile);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"outform: %s\n", (output_format == FORMAT_PEM ? "PEM" : "DER"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"noout: %d\n", noout);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"text: %d\n", text);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"bits: %d\n", nbits);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"generator: %d\n", generator);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"infile: %s\n", infile);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"check: %d\n", check);
	
	if(infile != NULL && !nbits_given)
	{
		// Use the existing file's params for everything below (check/text/out)
		// instead of generating fresh ones.
		mbedtls_dhm_context dhm;
		mbedtls_dhm_init(&dhm);

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Parsing DHM File...");
		if ((ret = mbedtls_dhm_parse_dhmfile(&dhm, infile)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_dhm_parse_dhmfile %d\n", ret);
			mbedtls_dhm_free(&dhm);
			goto exit;
		}

		// Copy DHM params into public variables
		if ((ret = mbedtls_dhm_get_value(&dhm, MBEDTLS_DHM_PARAM_P, &P)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_dhm_get_value MBEDTLS_DHM_PARAM_P returned %d\n", ret);
			mbedtls_dhm_free(&dhm);
			goto exit;
		}
		if ((ret = mbedtls_dhm_get_value(&dhm, MBEDTLS_DHM_PARAM_G, &G)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_dhm_get_value MBEDTLS_DHM_PARAM_G returned %d\n", ret);
			mbedtls_dhm_free(&dhm);
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		mbedtls_dhm_free(&dhm);
	}
	else
	{
		if(infile != NULL && nbits_given)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"Warning, input file %s ignored\n", infile);
		}

		// Set generator value
		if ((ret = mbedtls_mpi_lset(&G, generator)) != 0) {
			clu_err(ret, "Setting the generator");
			goto exit;
		}

		fprintf(stderr, "Generating DH parameters, %d bit long safe prime\n", nbits);
		if ((ret = clu_rng_seed(&rng, pers)) != 0) {
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Generating the modulus, please wait...");
		fflush(stdout);

		//Generate the prime number. This can take a long time...
		if ((ret = mbedtls_mpi_gen_prime(&P, nbits, 1,
										 mbedtls_ctr_drbg_random, &rng.ctr_drbg)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_gen_prime returned %d\n\n", ret);
			goto exit;
		}

		// Verify it is actually prime
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n  . Verifying that Q = (P-1)/2 is prime...");
		fflush(stdout);

		if ((ret = mbedtls_mpi_sub_int(&Q, &P, 1)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_sub_int returned %d\n\n", ret);
			goto exit;
		}

		if ((ret = mbedtls_mpi_div_int(&Q, NULL, &Q, 2)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_div_int returned %d\n\n", ret);
			goto exit;
		}

		if ((ret = mbedtls_mpi_is_prime_ext(&Q, 50, mbedtls_ctr_drbg_random, &rng.ctr_drbg)) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_is_prime returned %d\n\n", ret);
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
	}

	if(check)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"Checking DH Params...\n");

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Checking DHM modulus P size...");
		int n = mbedtls_mpi_bitlen(&P);
		if (n < 512 || n > 10000) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! Invalid DHM modulus size\n\n");
			fprintf(stderr, "DH parameters not OK\n");
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n  . Checking P is (probably) prime...");
		n = mbedtls_mpi_get_bit(&P, 0);
		if(n != 1)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_get_bit returned %d\n\n", n);
			fprintf(stderr, "DH parameters not OK\n");
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n  . Checking DHM generator G is suitable...");
		// Must be > 1
		if ((ret = mbedtls_mpi_cmp_int(&G, 1)) <= 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_cmp_int returned %d\n\n", ret);
			fprintf(stderr, "DH parameters not OK\n");
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n  . Checking DHM modulus P > generator G...");
		if ((ret = mbedtls_mpi_cmp_mpi(&P, &G)) <= 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_cmp_mpi returned %d\n\n", ret);
			fprintf(stderr, "DH parameters not OK\n");
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		fprintf(stderr, "DH parameters appear to be OK\n");
	}

	// Without -out the parameters go to stdout, as with openssl
	if(!noout)
	{
		// Write the values out
#ifdef DEBUG
		// START DEBUG PRINT TO FILE
		FILE* fout;
		if(outfile != NULL) {
		char* debugoutfile = clu_strcat(2, outfile, ".debug");
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Exporting the debug values in %s...", debugoutfile);
		fflush(stdout);

		if ((fout = fopen(debugoutfile, "wb+")) == NULL) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! Could not create %s\n\n",debugoutfile);
			free(debugoutfile);
			goto exit;
		}

		if (((ret = mbedtls_mpi_write_file("P = ", &P, 16, fout)) != 0) ||
			((ret = mbedtls_mpi_write_file("G = ", &G, 16, fout)) != 0)) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! mbedtls_mpi_write_file returned %d\n\n", ret);
			fclose(fout);
			free(debugoutfile);
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n\n");
		fclose(fout);
		free(debugoutfile);
		}
		// END DEBUG PRINT TO FILE
#endif

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Exporting the values to %s...", (outfile ? outfile : "stdout"));
		fflush(stdout);

		if((ret = write_dhm_params(&G, &P, text, output_format, outfile)) != 0) {
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n\n");
	}
	else if(text && print_dhm_text(&G, &P) != 0)
	{
		// -noout still prints -text, as with openssl
		goto exit;
	}

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:
	mbedtls_mpi_free(&G); mbedtls_mpi_free(&P); mbedtls_mpi_free(&Q);
    clu_rng_free(&rng);
	
	return exit_code;
}
#endif
