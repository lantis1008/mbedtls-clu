/* pkey -	Public and private key processing
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl pkey -in key.pem -pubout etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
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

#include "pkey.h"
#include "clu_text.h"

#include "mbedtls/ecp.h"
#include "mbedtls/rsa.h"
#include "mbedtls/platform_util.h"


/* -inform not given: either format */
#define PKEY_FORMAT_ANY	-1

#define USAGE \
    "\n usage: pkey [options]\n"																	\
    "\n\n General options:\n"																		\
    "    -help					Display this summary\n"												\
	"    -check					Check key consistency\n"											\
	"    -pubcheck				Check public key consistency\n"										\
	"\n\n Input options:\n"																			\
	"    -in val				Input key (default stdin)\n"										\
	"    -inform PEM|DER		Key input format (default: either)\n"								\
	"    -passin val			Key input pass phrase source (pass:, file: or env:)\n"				\
	"    -pubin					Read only the public components from the input\n"					\
	"\n\n Output options:\n"																		\
	"    -out outfile			Output file for the key and/or text (default stdout)\n"				\
	"    -outform PEM|DER		Output encoding format (default PEM)\n"								\
	"    -traditional			Use the traditional format for a private key in PEM\n"				\
	"    -pubout				Output only the public components\n"								\
	"    -noout					Do not output the key in encoded form\n"							\
	"    -text					Output the key components in plain text\n"							\
	"    -text_pub				Output only the public key components in text form\n"				\
	"    -ec_conv_form val		EC point form: only uncompressed is supported\n"					\
	"    -ec_param_enc val		EC parameters encoding: only named_curve is supported\n"			\
	"    -passout val			Output file pass phrase source (pass:, file: or env:)\n"			\
	"    -<cipher>				Encrypt the PEM key (PKCS#8): aes128, aes192, aes256 (or aes-256-cbc...) or des3\n"

#if !defined(MBEDTLS_PK_PARSE_C) || !defined(MBEDTLS_PK_WRITE_C) || !defined(MBEDTLS_FS_IO)
int pkey_main(int argc, char** argv, int argi)
{
	((void) argc);
	((void) argv);
	((void) argi);
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "MBEDTLS_PK_PARSE_C and/or MBEDTLS_PK_WRITE_C and/or MBEDTLS_FS_IO not defined.\n");
	mbedtls_exit(0);
}
#else

static int pub_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_pubkey_der((const mbedtls_pk_context*)key, buf, size);
}

static int traditional_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((const mbedtls_pk_context*)key, buf, size);
}

static int pkcs8_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return clu_pk_write_pkcs8_der((const mbedtls_pk_context*)key, buf, size);
}

/* Read the key as openssl's load_key/load_pubkey. 0, or -1 after logging */
static int load_key(mbedtls_pk_context* key, const char* path, int informat, int pubin, const char* pass, clu_rng* rng)
{
	const char* what = (pubin ? "Public Key" : "key");
	const char* name = (path == NULL ? "<stdin>" : path);
	size_t len;
	char* data;
	int pem;
	int ret = -1;

	errno = 0;
	if((data = clu_read_file(path, &len)) == NULL)
	{
		if(errno != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not open file or uri for loading private key of %s from %s: %s\n",
				what, name, strerror(errno));
		}
		else
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find private key of %s from %s\n", what, name);
		}
		return -1;
	}
	/* PEM must include its NUL. As openssl, -inform is enforced once given */
	pem = (strstr(data, "-----BEGIN") != NULL);
	if(informat == PKEY_FORMAT_ANY || pem == (informat == FORMAT_PEM))
	{
		len += (pem ? 1 : 0);
		if(pubin)
		{
			ret = mbedtls_pk_parse_public_key(key, (const unsigned char*)data, len);
		}
		if(ret != 0)
		{
			mbedtls_pk_free(key);
			mbedtls_pk_init(key);
			ret = mbedtls_pk_parse_key(key, (const unsigned char*)data, len, (const unsigned char*)pass,
				(pass == NULL ? 0 : strlen(pass)), mbedtls_ctr_drbg_random, &rng->ctr_drbg);
		}
	}
	mbedtls_platform_zeroize(data, len);
	free(data);
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not find private key of %s from %s\n", what, name);
		return -1;
	}
	return 0;
}

/* -check (with the private key) or -pubcheck. 0 if the key is valid */
static int check_key(mbedtls_pk_context* key, int pub_only, clu_rng* rng)
{
	mbedtls_pk_type_t type = mbedtls_pk_get_type(key);

	if(!pub_only)
	{
		return mbedtls_pk_check_pair(key, key, mbedtls_ctr_drbg_random, &rng->ctr_drbg);
	}
	if(type == MBEDTLS_PK_RSA)
	{
		return mbedtls_rsa_check_pubkey(mbedtls_pk_rsa(*key));
	}
	if(type == MBEDTLS_PK_ECKEY)
	{
		mbedtls_ecp_group grp;
		mbedtls_ecp_point q;
		mbedtls_mpi d;
		int ret;
		mbedtls_ecp_group_init(&grp);
		mbedtls_ecp_point_init(&q);
		mbedtls_mpi_init(&d);
		ret = mbedtls_ecp_export(mbedtls_pk_ec(*key), &grp, &d, &q);
		if(ret == 0)
		{
			ret = mbedtls_ecp_check_pubkey(&grp, &q);
		}
		mbedtls_mpi_free(&d);
		mbedtls_ecp_point_free(&q);
		mbedtls_ecp_group_free(&grp);
		return ret;
	}
	return -1;
}

int pkey_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_pk_context key;
	clu_rng rng;
	const char* infile = NULL;
	const char* outfile = NULL;
	const char* passout = NULL;
	char* pass_out = NULL;
	clu_key_cipher kc = { "pkey", NULL, MBEDTLS_CIPHER_NONE };
	const char* cipher;
	const char* conv_form = NULL;
	const char* param_enc = NULL;
	char* passin = NULL;
	int informat = PKEY_FORMAT_ANY;
	int outformat = FORMAT_PEM;
	int pubin = 0;
	int pubout = 0;
	int traditional = 0;
	int noout = 0;
	int text = 0;
	int text_pub = 0;
	int check = 0;
	int pubcheck = 0;
	FILE* out = NULL;
	unsigned char* buf = NULL;
	unsigned char* der;
	size_t len = 0;

	mbedtls_pk_init(&key);
	clu_rng_init(&rng);

	const clu_opt opts[] = {
		{ "-in",           CLU_OPT_STR,    &infile,      0, NULL },
		{ "-inform",       CLU_OPT_FORMAT, &informat,    0, NULL },
		{ "-passin",       CLU_OPT_FN_ARG, &passin,      0, clu_opt_passphrase },
		{ "-pubin",        CLU_OPT_FLAG,   &pubin,       1, NULL },
		{ "-out",          CLU_OPT_STR,    &outfile,     0, NULL },
		{ "-outform",      CLU_OPT_FORMAT, &outformat,   0, NULL },
		{ "-passout",      CLU_OPT_STR,    &passout,     0, NULL },
		{ "-traditional",  CLU_OPT_FLAG,   &traditional, 1, NULL },
		{ "-pubout",       CLU_OPT_FLAG,   &pubout,      1, NULL },
		{ "-noout",        CLU_OPT_FLAG,   &noout,       1, NULL },
		{ "-text",         CLU_OPT_FLAG,   &text,        1, NULL },
		{ "-text_pub",     CLU_OPT_FLAG,   &text_pub,    1, NULL },
		{ "-check",        CLU_OPT_FLAG,   &check,       1, NULL },
		{ "-pubcheck",     CLU_OPT_FLAG,   &pubcheck,    1, NULL },
		{ "-ec_conv_form", CLU_OPT_STR,    &conv_form,   0, NULL },
		{ "-ec_param_enc", CLU_OPT_STR,    &param_enc,   0, NULL },
		{ NULL }
	};
	clu_opts parser = { "pkey", opts, clu_opt_key_cipher, &kc, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	cipher = kc.opt;

	/* openssl's checks and warnings, in its order */
	if(traditional && (noout || outformat != FORMAT_PEM))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Warning: The -traditional is ignored since there is no PEM output\n");
	}
	if(cipher == NULL && passout != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Warning: The -passout option is ignored without a cipher option\n");
	}
	else if(cipher != NULL && (noout || outformat != FORMAT_PEM))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error: Cipher options are supported only for PEM output\n");
		goto exit;
	}
	else if(cipher != NULL && traditional && !pubout && !pubin)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: Writing an encrypted key in the traditional form is not supported: leave out -traditional for PKCS#8\n");
		goto exit;
	}
	if((text || text_pub) && !noout && outformat == FORMAT_DER)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error: Text output cannot be combined with DER output\n");
		goto exit;
	}
	if(text && text_pub)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Warning: The -text option is ignored with -text_pub\n");
	}
	if(conv_form != NULL && strcmp(conv_form, "uncompressed") != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: -ec_conv_form %s is not supported: mbedtls writes uncompressed points\n", conv_form);
		goto exit;
	}
	if(param_enc != NULL && strcmp(param_enc, "named_curve") != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: -ec_param_enc %s is not supported: mbedtls writes named curves only\n", param_enc);
		goto exit;
	}
	pubout |= pubin;
	if(cipher != NULL && !pubout)
	{
		/* No prompt: the pass phrase has to be given */
		if(passout == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: %s needs -passout: there is no pass phrase prompt\n", cipher);
			goto exit;
		}
		if((pass_out = clu_passphrase_read(passout)) == NULL)
		{
			goto exit;
		}
	}

	if(clu_rng_seed(&rng, "pkey") != 0 || load_key(&key, infile, informat, pubin, passin, &rng) != 0)
	{
		goto exit;
	}
	if(!pubin && !mbedtls_pk_can_do(&key, MBEDTLS_PK_RSA) && !mbedtls_pk_can_do(&key, MBEDTLS_PK_ECKEY))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: Only RSA and EC keys are supported\n");
		goto exit;
	}
	if((out = clu_open_output(outfile)) == NULL)
	{
		goto exit;
	}

	if(check || pubcheck)
	{
		if(check_key(&key, (pubcheck || pubin), &rng) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Key is invalid\n");
			goto exit;
		}
		fprintf(out, "Key is valid\n");
	}

	if(!noout)
	{
		const char* label = "PRIVATE KEY";
		clu_der_fn fn = pkcs8_der;
		void* obj = &key;
		clu_pk_enc enc = { &key, kc.type, pass_out };
		int ret;
		if(pubout)
		{
			label = "PUBLIC KEY";
			fn = pub_der;
		}
		else if(pass_out != NULL)
		{
			label = "ENCRYPTED PRIVATE KEY";
			fn = clu_der_pkcs8_enc;
			obj = &enc;
		}
		else if(traditional || outformat == FORMAT_DER)
		{
			/* openssl's DER is the traditional form too */
			label = (mbedtls_pk_get_type(&key) == MBEDTLS_PK_RSA ? "RSA PRIVATE KEY" : "EC PRIVATE KEY");
			fn = traditional_der;
		}
		if((ret = clu_encode_der(fn, obj, &rng, &buf, &der, &len)) != 0)
		{
			clu_err(ret, "Encoding the key");
			goto exit;
		}
		if(outformat == FORMAT_PEM)
		{
			char* pem = NULL;
			if((ret = clu_pem_encode(label, der, len, &pem)) != 0)
			{
				clu_err(ret, "PEM encoding");
				goto exit;
			}
			fputs(pem, out);
			mbedtls_platform_zeroize(pem, strlen(pem));
			free(pem);
		}
		else if(fwrite(der, 1, len, out) != len)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: Could not write the key\n");
			goto exit;
		}
	}
	if((text || text_pub) && clu_pk_print_text(out, &key, !(pubout || text_pub)) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: Could not print the key\n");
		goto exit;
	}
	if(fflush(out) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "pkey: Could not write %s\n", (outfile == NULL ? "stdout" : outfile));
		goto exit;
	}
	exit_code = MBEDTLS_EXIT_SUCCESS;

exit:
	if(out != NULL && out != stdout)
	{
		fclose(out);
	}
	if(buf != NULL)
	{
		mbedtls_platform_zeroize(der, len);
		free(buf);
	}
	clu_passphrase_free(passin);
	clu_passphrase_free(pass_out);
	mbedtls_pk_free(&key);
	clu_rng_free(&rng);
	return exit_code;
}
#endif /* MBEDTLS_PK_PARSE_C && MBEDTLS_PK_WRITE_C && MBEDTLS_FS_IO */
