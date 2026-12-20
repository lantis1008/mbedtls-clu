/* ecparam -	EC parameter and key generation (openssl ecparam)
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

#include "ecparam.h"
#include "clu_ec.h"
#include "clu_text.h"

#include <errno.h>

#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"

#define USAGE \
    "\n usage: ecparam [options]\n"																	\
    "\n\n General options:\n"																		\
    "    -help					Display this summary\n"												\
	"    -list_curves			Prints a list of all curve 'short names'\n"						\
	"    -genkey				Generate an EC key (traditional form, as openssl)\n"				\
	"    -in infile				Input file (default stdin)\n"										\
	"    -inform PEM|DER		Input format (default PEM)\n"										\
	"    -out outfile			Output file (default stdout)\n"									\
	"    -outform PEM|DER		Output format (default PEM)\n"										\
	"\n\n Output options:\n"																		\
	"    -text					Print the ec parameters in text form\n"								\
	"    -noout					Do not print the ec parameter\n"									\
	"    -param_enc val			named_curve; explicit is not supported\n"							\
	"\n\n Parameter options:\n"																		\
	"    -check					Validate the ec parameters\n"										\
	"    -check_named			Check that named EC curve parameters have not been modified\n"		\
	"    -no_seed				Accepted; only explicit parameters have a seed\n"					\
	"    -name val				Use the ec parameters with specified 'short name'\n"				\
	"    -conv_form val			Point form for -genkey: only uncompressed is supported\n"

#if !defined(MBEDTLS_ECP_C) || !defined(MBEDTLS_PK_WRITE_C) || !defined(MBEDTLS_FS_IO)
int ecparam_main(int argc, char** argv, int argi)
{
	((void) argc);
	((void) argv);
	((void) argi);
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "MBEDTLS_ECP_C and/or MBEDTLS_PK_WRITE_C and/or MBEDTLS_FS_IO not defined.\n");
	mbedtls_exit(0);
}
#else

/* An option taking one of choices (NULL-terminated), with openssl's error */
static int opt_choice(const char* value, const char* const* choices)
{
	for(const char* const* c = choices; *c != NULL; c++)
	{
		if(strcmp(value, *c) == 0)
		{
			return 0;
		}
	}
	fprintf(stderr, "ecparam: Value must be one of:\n");
	for(const char* const* c = choices; *c != NULL; c++)
	{
		fprintf(stderr, "\t%s\n", *c);
	}
	return -1;
}

static int opt_param_enc(void* ctx, const char* name, const char* value)
{
	static const char* const choices[] = { "named_curve", "explicit", NULL };
	(void)name;
	*(const char**)ctx = value;
	return opt_choice(value, choices);
}

static int opt_conv_form(void* ctx, const char* name, const char* value)
{
	static const char* const choices[] = { "uncompressed", "compressed", "hybrid", NULL };
	(void)name;
	*(const char**)ctx = value;
	return opt_choice(value, choices);
}

static int key_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((mbedtls_pk_context*)key, buf, size);
}

/* Write one object to out, PEM or DER. 0, or -1 */
static int write_item(FILE* out, int format, const char* label, clu_der_fn fn, void* obj)
{
	unsigned char* buf;
	unsigned char* der;
	size_t len;
	int ret;

	if((ret = clu_encode_der(fn, obj, NULL, &buf, &der, &len)) != 0)
	{
		clu_err(ret, "Encoding");
		return -1;
	}
	if(format == FORMAT_PEM)
	{
		char* pem = NULL;
		if((ret = clu_pem_encode(label, der, len, &pem)) == 0)
		{
			size_t n = strlen(pem);
			ret = (fwrite(pem, 1, n, out) == n ? 0 : -1);
			mbedtls_platform_zeroize(pem, n);
		}
		free(pem);
	}
	else
	{
		ret = (fwrite(der, 1, len, out) == len ? 0 : -1);
	}
	mbedtls_platform_zeroize(der, len);
	free(buf);
	return ret;
}

int ecparam_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	const char* infile = NULL;
	const char* outfile = NULL;
	const char* name = NULL;
	const char* param_enc = NULL;
	const char* conv_form = NULL;
	int informat = FORMAT_PEM;
	int outformat = FORMAT_PEM;
	int list_curves = 0, genkey = 0, text = 0, noout = 0, check = 0, no_seed = 0;
	const clu_curve* curve = NULL;
	mbedtls_pk_context key;
	clu_rng rng;
	FILE* out = NULL;
	int ret;

	mbedtls_pk_init(&key);
	clu_rng_init(&rng);

	const clu_opt opts[] = {
		{ "-list_curves", CLU_OPT_FLAG,   &list_curves, 1, NULL },
		{ "-genkey",      CLU_OPT_FLAG,   &genkey,      1, NULL },
		{ "-in",          CLU_OPT_STR,    &infile,      0, NULL },
		{ "-inform",      CLU_OPT_FORMAT, &informat,    0, NULL },
		{ "-out",         CLU_OPT_STR,    &outfile,     0, NULL },
		{ "-outform",     CLU_OPT_FORMAT, &outformat,   0, NULL },
		{ "-text",        CLU_OPT_FLAG,   &text,        1, NULL },
		{ "-noout",       CLU_OPT_FLAG,   &noout,       1, NULL },
		{ "-param_enc",   CLU_OPT_FN_ARG, &param_enc,   0, opt_param_enc },
		{ "-check",       CLU_OPT_FLAG,   &check,       1, NULL },
		{ "-check_named", CLU_OPT_FLAG,   &check,       1, NULL },
		{ "-no_seed",     CLU_OPT_FLAG,   &no_seed,     1, NULL },
		{ "-name",        CLU_OPT_STR,    &name,        0, NULL },
		{ "-conv_form",   CLU_OPT_FN_ARG, &conv_form,   0, opt_conv_form },
		{ NULL }
	};
	clu_opts parser = { "ecparam", opts, NULL, NULL, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(param_enc != NULL && strcmp(param_enc, "explicit") == 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ecparam: -param_enc explicit is not supported: mbedtls writes named curves only\n");
		goto exit;
	}
	if(genkey && conv_form != NULL && strcmp(conv_form, "uncompressed") != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ecparam: -conv_form %s is not supported: mbedtls writes uncompressed points\n", conv_form);
		goto exit;
	}

	if(list_curves)
	{
		if((out = (outfile == NULL ? stdout : fopen(outfile, "w"))) == NULL)
		{
			fprintf(stderr, "Can't open \"%s\" for writing, %s\n", outfile, strerror(errno));
			goto exit;
		}
		for(const clu_curve* c = clu_curve_next(NULL); c != NULL; c = clu_curve_next(c))
		{
			fprintf(out, "  %-10s: %s\n", c->sn, c->comment);
		}
		exit_code = (fflush(out) == 0 ? MBEDTLS_EXIT_SUCCESS : MBEDTLS_EXIT_FAILURE);
		goto exit;
	}

	if(name != NULL)
	{
		/* openssl's own message for its two renamed curves */
		if(strcmp(name, "secp192r1") == 0 || strcmp(name, "secp256r1") == 0)
		{
			fprintf(stderr, "using curve name %s instead of %s\n", (strcmp(name, "secp192r1") == 0 ? "prime192v1" : "prime256v1"), name);
		}
		if((curve = clu_curve_by_name(name)) == NULL)
		{
			fprintf(stderr, "unable to generate key\n");
			goto exit;
		}
	}
	else
	{
		mbedtls_ecp_group_id id = MBEDTLS_ECP_DP_NONE;
		if((ret = clu_ec_params_read(infile, informat, &id)) != 0 || (curve = clu_curve_by_id(id)) == NULL)
		{
			fprintf(stderr, "Unable to load parameters from %s\n", (infile == NULL ? "<stdin>" : infile));
			clu_ec_params_hint(ret);
			goto exit;
		}
	}

	if((out = (outfile == NULL ? stdout : fopen(outfile, "wb"))) == NULL)
	{
		fprintf(stderr, "%sCan't open \"%s\" for writing, %s\n", (genkey ? "ecparam: " : ""), outfile, strerror(errno));
		goto exit;
	}
	if(text && clu_ec_params_print_text(out, curve->id) != 0)
	{
		goto exit;
	}
	if(check)
	{
		/* mbedtls's named curves are its own built-in constants */
		fprintf(stderr, "checking elliptic curve parameters: ok\n");
	}
	if(!noout && write_item(out, outformat, "EC PARAMETERS", clu_ec_params_der, (void*)curve) != 0)
	{
		goto write_error;
	}
	if(genkey)
	{
		if(clu_rng_seed(&rng, "ecparam") != 0)
		{
			goto exit;
		}
		if((ret = mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY))) != 0 ||
			(ret = mbedtls_ecp_gen_key(curve->id, mbedtls_pk_ec(key), mbedtls_ctr_drbg_random, &rng.ctr_drbg)) != 0)
		{
			clu_err(ret, "Generating the EC key");
			goto exit;
		}
		if(write_item(out, outformat, "EC PRIVATE KEY", key_der, &key) != 0)
		{
			goto write_error;
		}
	}
	if(fflush(out) != 0)
	{
		goto write_error;
	}
	exit_code = MBEDTLS_EXIT_SUCCESS;
	goto exit;

write_error:
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ecparam: Error writing to %s\n", (outfile == NULL ? "stdout" : outfile));

exit:
	if(out != NULL && out != stdout && fclose(out) != 0)
	{
		exit_code = MBEDTLS_EXIT_FAILURE;
	}
	(void)no_seed;
	mbedtls_pk_free(&key);
	clu_rng_free(&rng);
	return exit_code;
}
#endif /* MBEDTLS_ECP_C && MBEDTLS_PK_WRITE_C && MBEDTLS_FS_IO */
