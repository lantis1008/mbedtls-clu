/* genpkey -	Generate Private Keys
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl genpkey -algorithm algo -out /path/to/file etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 *			Based on example mbedtls/programs/pkey/gen_key.c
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

#include "genpkey.h"
#include "clu_text.h"
#include "clu_ec.h"

#include <ctype.h>

#if defined(MBEDTLS_PK_WRITE_C) && defined(MBEDTLS_FS_IO) && \
    defined(MBEDTLS_ENTROPY_C) && defined(MBEDTLS_CTR_DRBG_C)

#define DEV_RANDOM_THRESHOLD        32

int dev_random_entropy_poll(void *data, unsigned char *output,
                            size_t len, size_t *olen)
{
    FILE *file;
    size_t ret, left = len;
    unsigned char *p = output;
    ((void) data);

    *olen = 0;

    file = fopen("/dev/random", "rb");
    if (file == NULL) {
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }

    while (left > 0) {
        /* /dev/random can return much less than requested. If so, try again */
        ret = fread(p, 1, left, file);
        if (ret == 0 && ferror(file)) {
            fclose(file);
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }

        p += ret;
        left -= ret;
        sleep(1);
    }
    fclose(file);
    *olen = len;

    return 0;
}
#endif

#if defined(MBEDTLS_FS_IO)
#define USAGE_DEV_RANDOM \
	"    -usedevrandom			Use /dev/random (default no)\n"
#else
#define USAGE_DEV_RANDOM ""
#endif /* MBEDTLS_FS_IO */

#if defined(MBEDTLS_ECP_C)
#define USAGE_EC_PKEYOPT \
	"    ec_paramgen_curve:curve			The curve for an EC key (required); group:curve also works\n"	\
	"    ec_param_enc:named_curve		EC parameter format (explicit is not supported)\n"
#else
#define USAGE_EC_PKEYOPT ""
#endif /* MBEDTLS_ECP_C */

#define FORMAT_NAMED_CURVE 0


#define DFL_TYPE                MBEDTLS_PK_RSA
#define DFL_RSA_KEYSIZE         2048
#define DFL_FILENAME            "keyfile.key"
#define DFL_FORMAT              FORMAT_PEM
#define DFL_EC_PARAMENC         FORMAT_NAMED_CURVE
#define DFL_USE_DEV_RANDOM      0

#define USAGE \
    "\n usage: genpkey [options]\n"																	\
    "\n\n General options:\n"																		\
    "    -help					Display this summary\n"												\
    "    -algorithm val			The public key algorithm: RSA or EC (any case)\n"								\
    "    -pkeyopt val			Set the public key algorithm option as opt:value\n"					\
    "    -paramfile infile		EC parameters (PEM, from ecparam) for the key, instead of -algorithm\n"	\
    USAGE_DEV_RANDOM																				\
	"\n\n Output options:\n"																		\
	"    -out outfile			Output file (default: stdout)\n"														\
	"    -outform PEM|DER		Output format (DER or PEM): PEM is PKCS#8, DER the traditional form\n"	\
	"    -outpubkey outfile		Output file for the public key, in -outform (- for stdout)\n"	\
	"    -pass val				Output file pass phrase source (pass:, file: or env:), with a cipher\n"	\
	"    -text					Print the private key in text, after the key\n"									\
	"    -<cipher>				Encrypt the PEM key (PKCS#8): aes128, aes192, aes256 (or aes-256-cbc...) or des3\n"	\
	"\n\n available pkeyopt values (opt:value):\n"													\
	"    rsa_keygen_bits:bits				Sets bit size of RSA key. Default bits 2048\n"			\
	"    rsa_keygen_pubexp:value			Sets the RSA public exponent (odd, decimal or 0x hex). Default 65537\n"	\
	USAGE_EC_PKEYOPT

#if !defined(MBEDTLS_PK_WRITE_C) || !defined(MBEDTLS_PEM_WRITE_C) || \
    !defined(MBEDTLS_FS_IO) || !defined(MBEDTLS_ENTROPY_C) || \
    !defined(MBEDTLS_CTR_DRBG_C)
int genpkey_main(void)
{
    mbedtls_printf("MBEDTLS_PK_WRITE_C and/or MBEDTLS_FS_IO and/or "
                   "MBEDTLS_ENTROPY_C and/or MBEDTLS_CTR_DRBG_C and/or "
                   "MBEDTLS_PEM_WRITE_C"
                   "not defined.\n");
    mbedtls_exit(0);
}
#else

static int key_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((mbedtls_pk_context*)key, buf, size);
}

static int pkcs8_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return clu_pk_write_pkcs8_der((mbedtls_pk_context*)key, buf, size);
}

static int pub_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_pubkey_der((mbedtls_pk_context*)key, buf, size);
}

int genpkey_write_key(mbedtls_pk_context* key, int textout, int format, const char* output_file,
                      mbedtls_cipher_type_t cipher, const char* pass, clu_rng* rng)
{
	/* As openssl 3: PEM is PKCS#8, encrypted if there's a cipher; DER the traditional form */
	clu_pk_enc enc = { key, cipher, pass };
	int encrypt = (format == FORMAT_PEM && cipher != MBEDTLS_CIPHER_NONE);
	unsigned char* buf;
	unsigned char* der;
	size_t len;
	FILE* out;
	int ret;

	if(encrypt)
	{
		ret = clu_encode_der(clu_der_pkcs8_enc, &enc, rng, &buf, &der, &len);
	}
	else
	{
		ret = clu_encode_der((format == FORMAT_PEM ? pkcs8_der : key_der), key, NULL, &buf, &der, &len);
	}
	if(ret != 0)
	{
		clu_err(ret, "Encoding the private key");
		return -1;
	}
	if((out = clu_open_output(output_file)) == NULL)
	{
		mbedtls_platform_zeroize(der, len);
		free(buf);
		return -1;
	}
	if(format == FORMAT_PEM)
	{
		char* pem = NULL;
		if((ret = clu_pem_encode((encrypt ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY"), der, len, &pem)) == 0)
		{
			ret = (fputs(pem, out) < 0 ? -1 : 0);
			mbedtls_platform_zeroize(pem, strlen(pem));
		}
		free(pem);
	}
	else
	{
		ret = (fwrite(der, 1, len, out) == len ? 0 : -1);
	}
	mbedtls_platform_zeroize(der, len);
	free(buf);

	/* The text follows the key, in the same output */
	if(ret == 0 && textout)
	{
		ret = clu_pk_print_text(out, key, 1);
	}
	if(fflush(out) != 0)
	{
		ret = -1;
	}
	if(out != stdout && fclose(out) != 0)
	{
		ret = -1;
	}
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Could not write the key to %s\n", (output_file == NULL ? "stdout" : output_file));
		return -1;
	}
	return 0;
}

int genpkey_write_pubkey(mbedtls_pk_context* key, int format, const char* path)
{
	int ret;
	FILE* out = (strcmp(path, "-") == 0 ? stdout : fopen(path, "wb"));

	if(out == NULL)
	{
		/* openssl's messages */
		int err = errno;
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Can't open \"%s\" for writing, %s\n", path, strerror(err));
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error writing to outpubkey: '%s'. Error: %s\n", path, strerror(err));
		return -1;
	}
	unsigned char* buf;
	unsigned char* der;
	size_t len;
	if((ret = clu_encode_der(pub_der, key, NULL, &buf, &der, &len)) != 0)
	{
		clu_err(ret, "Encoding the public key");
		if(out != stdout)
		{
			fclose(out);
		}
		return -1;
	}
	ret = clu_write_der_to(out, (out == stdout ? NULL : path), format, "PUBLIC KEY", der, len);
	free(buf);
	return (ret == 0 ? 0 : -1);
}

typedef struct genpkey_opts {
	int algo_set;
	int already_set;
	int algo;
	int rsa_bits_set;
	int rsa_keysize;
	int ec_curve;
	int ec_curve_paramenc;
	const char* paramfile;
	int rsa_exp;
	const char* rsa_exp_opt;
} genpkey_opts;

static void genpkey_usage(int requested)
{
	FILE* f = (requested ? stdout : stderr);

	fputs(USAGE, f);
#if defined(MBEDTLS_ECP_C)
	fprintf(f, " available ec_curve values (ecparam -list_curves describes them):\n");
	for(const clu_curve* c = clu_curve_next(NULL); c != NULL; c = clu_curve_next(c))
	{
		fprintf(f, "    %s%s%s\n", c->sn, (c->nist != NULL ? ", " : ""), (c->nist != NULL ? c->nist : ""));
	}
#endif /* MBEDTLS_ECP_C */
}

static int opt_algorithm(void* ctx, const char* name, const char* value)
{
	genpkey_opts* o = ctx;
	(void)name;

	/* Reported after parsing, without openssl's -help hint */
	o->already_set |= o->algo_set;
	o->algo_set = 1;

	if(strcasecmp(value, "rsa") == 0)
	{
		o->algo = MBEDTLS_PK_RSA;
	}
	else if(strcasecmp(value, "ec") == 0)
	{
		o->algo = MBEDTLS_PK_ECKEY;
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Unsupported algorithm: %s\n", value);
		return -1;
	}
	return 0;
}

static int opt_paramfile(void* ctx, const char* name, const char* value)
{
	genpkey_opts* o = ctx;
	(void)name;

	/* Reported after parsing, without openssl's -help hint */
	o->already_set |= o->algo_set;
	o->algo_set = 1;
	o->algo = MBEDTLS_PK_ECKEY;
	o->paramfile = value;
	return 0;
}

static int opt_pkeyopt(void* ctx, const char* name, const char* value)
{
	genpkey_opts* o = ctx;
	const char* v = strchr(value, ':');
	size_t klen;
	(void)name;

	if(v == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: -pkeyopt expects opt:value, got %s\n", value);
		return -1;
	}
	klen = (size_t)(v++ - value);

	if(klen == strlen("rsa_keygen_bits") && strncmp(value, "rsa_keygen_bits", klen) == 0)
	{
		char* endp;
		long bits = strtol(v, &endp, 10);
		if(*endp != '\0' || bits < 1024 || bits > MBEDTLS_MPI_MAX_BITS)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Invalid RSA key size (1024 to %d): %s\n", MBEDTLS_MPI_MAX_BITS, v);
			return -1;
		}
		o->rsa_keysize = (int)bits;
		o->rsa_bits_set = 1;
	}
	else if(klen == strlen("rsa_keygen_pubexp") && strncmp(value, "rsa_keygen_pubexp", klen) == 0)
	{
		if(genpkey_parse_pubexp(v, &o->rsa_exp) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Error setting %s parameter:\n", value);
			return -1;
		}
		o->rsa_exp_opt = value;
	}
	else if((klen == strlen("ec_paramgen_curve") && strncmp(value, "ec_paramgen_curve", klen) == 0) ||
		(klen == strlen("group") && strncmp(value, "group", klen) == 0))
	{
		const clu_curve* curve = clu_curve_by_name(v);
		if(curve == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Unknown curve: %s\n", v);
			return -1;
		}
		o->ec_curve = curve->id;
	}
	else if(klen == strlen("ec_param_enc") && strncmp(value, "ec_param_enc", klen) == 0)
	{
		if(strcmp(v, "named_curve") == 0)
		{
			o->ec_curve_paramenc = FORMAT_NAMED_CURVE;
		}
		else if(strcmp(v, "explicit") == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: ec_param_enc:explicit is not supported (keys are written with a named curve)\n");
			return -1;
		}
		else
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Invalid ec_param_enc: %s\n", v);
			return -1;
		}
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Unknown -pkeyopt: %s\n", value);
		return -1;
	}
	return 0;
}

int genpkey_parse_pubexp(const char* s, int* exp)
{
	/* openssl's: decimal or 0x hex */
	int hex = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'));
	const char* digits = s + (hex ? 2 : 0);
	char* end;
	long v;

	if(*digits == '\0' || *digits == '-' || *digits == '+' || isspace((unsigned char)*digits))
	{
		return -1;
	}
	errno = 0;
	v = strtol(digits, &end, (hex ? 16 : 10));
	if(*end != '\0' || errno != 0 || v < 1 || v > INT_MAX)
	{
		return -1;
	}
	*exp = (int)v;
	return 0;
}

int genpkey_generate(mbedtls_pk_context* key, mbedtls_pk_type_t algo, int rsa_bits, int rsa_exp,
                     mbedtls_ecp_group_id curve, clu_rng* rng)
{
    int ret;

    if ((ret = mbedtls_pk_setup(key, mbedtls_pk_info_from_type(algo))) != 0) {
        clu_err(ret, "Setting up the key");
        return ret;
    }
#if defined(MBEDTLS_RSA_C) && defined(MBEDTLS_GENPRIME)
    if (algo == MBEDTLS_PK_RSA) {
        /* mbedtls loops forever looking for primes for an even exponent */
        if (rsa_exp != 0 && (rsa_exp < 3 || rsa_exp % 2 == 0)) {
            mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Generating the RSA key failed: the public exponent must be odd and at least 3\n");
            return -1;
        }
        if ((ret = mbedtls_rsa_gen_key(mbedtls_pk_rsa(*key), mbedtls_ctr_drbg_random, &rng->ctr_drbg,
                                       rsa_bits, (rsa_exp != 0 ? rsa_exp : 65537))) != 0) {
            clu_err(ret, "Generating the RSA key");
        }
        return ret;
    }
#endif /* MBEDTLS_RSA_C */
#if defined(MBEDTLS_ECP_C)
    if (algo == MBEDTLS_PK_ECKEY) {
        if ((ret = mbedtls_ecp_gen_key(curve, mbedtls_pk_ec(*key),
                                       mbedtls_ctr_drbg_random, &rng->ctr_drbg)) != 0) {
            clu_err(ret, "Generating the EC key");
        }
        return ret;
    }
#endif /* MBEDTLS_ECP_C */
    (void)rsa_bits;
    (void)curve;
    (void)rng;
    mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Key type not supported\n");
    return -1;
}


int genpkey_main(int argc, char** argv, int argi)
{
	int ret = 1;
    int exit_code = MBEDTLS_EXIT_FAILURE;
	mbedtls_pk_context key;
	char buf[1024];
    clu_rng rng;
    const char* pers = "genpkey";
	int text = 0;
	const char* outfile = NULL;
	const char* outpubkey = NULL;
	const char* pass_src = NULL;
	char* pass = NULL;
	clu_key_cipher kc = { "genpkey", NULL, MBEDTLS_CIPHER_NONE };
	int output_format = DFL_FORMAT;
	int algo, rsa_keysize, ec_curve, ec_curve_paramenc;
	int use_dev_random = DFL_USE_DEV_RANDOM;
	
    mbedtls_pk_init(&key);
    clu_rng_init(&rng);
    memset(buf, 0, sizeof(buf));
	
	
	genpkey_opts o = { 0, 0, DFL_TYPE, 0, DFL_RSA_KEYSIZE, 0, DFL_EC_PARAMENC, NULL, 0, NULL };
	const clu_opt opts[] = {
		{ "-algorithm",    CLU_OPT_FN_ARG, &o,              0, opt_algorithm },
		{ "-pkeyopt",      CLU_OPT_FN_ARG, &o,              0, opt_pkeyopt },
		{ "-paramfile",    CLU_OPT_FN_ARG, &o,              0, opt_paramfile },
		{ "-out",          CLU_OPT_STR,    &outfile,        0, NULL },
		{ "-outform",      CLU_OPT_FORMAT, &output_format,  0, NULL },
		{ "-text",         CLU_OPT_FLAG,   &text,           1, NULL },
		{ "-outpubkey",    CLU_OPT_STR,    &outpubkey,      0, NULL },
		{ "-usedevrandom", CLU_OPT_FLAG,   &use_dev_random, 1, NULL },
		{ "-pass",         CLU_OPT_STR,    &pass_src,       0, NULL },
		{ NULL }
	};
	clu_opts parser = { "genpkey", opts, clu_opt_key_cipher, &kc, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			genpkey_usage(1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(o.already_set)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Algorithm already set!\n");
		goto exit;
	}
	if(pass_src != NULL && (pass = clu_passphrase_read(pass_src)) == NULL)
	{
		goto exit;
	}
	if(kc.opt != NULL && output_format == FORMAT_PEM && pass == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: %s needs -pass: there is no pass phrase prompt\n", kc.opt);
		goto exit;
	}
	if(o.paramfile != NULL)
	{
		/* As openssl: PEM only; the file's curve wins over ec_paramgen_curve */
		mbedtls_ecp_group_id grp_id;
		if(o.rsa_bits_set || o.rsa_exp_opt != NULL)
		{
			if(o.rsa_bits_set)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Error setting rsa_keygen_bits:%d parameter:\n", o.rsa_keysize);
			}
			else
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Error setting %s parameter:\n", o.rsa_exp_opt);
			}
			goto exit;
		}
		if((ret = clu_ec_params_read(o.paramfile, FORMAT_PEM, &grp_id)) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, (ret == CLU_EC_ENOFILE ? "Can't open parameter file %s\n" :
				"Error reading parameter file %s\n"), o.paramfile);
			clu_ec_params_hint(ret);
			goto exit;
		}
		o.ec_curve = grp_id;
	}
	else if(o.algo == MBEDTLS_PK_ECKEY && o.ec_curve == 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: -algorithm ec needs a curve: -pkeyopt ec_paramgen_curve:<curve>\n");
		goto exit;
	}
	algo = o.algo;
	rsa_keysize = o.rsa_keysize;
	ec_curve = o.ec_curve;
	ec_curve_paramenc = o.ec_curve_paramenc;
	
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"out: %s\n", outfile);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"outform: %s\n", (output_format == FORMAT_PEM ? "PEM" : "DER"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"text: %d\n", text);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"algo: %s\n", (algo == MBEDTLS_PK_RSA ? "RSA" : "EC"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"rsa_bits: %d\n", rsa_keysize);
	const mbedtls_ecp_curve_info* tmpcurve;
	tmpcurve = mbedtls_ecp_curve_info_from_grp_id(ec_curve);
	if(tmpcurve != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"ec_curve: %s\n", tmpcurve->name);
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"ec_curve: %s\n", "NULL");
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"ec_param_enc: %s\n", (ec_curve_paramenc == FORMAT_NAMED_CURVE ? "named curve" : "explicit"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"usedevrandom: %d\n", use_dev_random);
	
#if defined(MBEDTLS_FS_IO)
    if (use_dev_random) {
        if ((ret = mbedtls_entropy_add_source(&rng.entropy, dev_random_entropy_poll,
                                              NULL, DEV_RANDOM_THRESHOLD,
                                              MBEDTLS_ENTROPY_SOURCE_STRONG)) != 0) {
            clu_err(ret, "Adding /dev/random as an entropy source");
            goto exit;
        }

        mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"\n    Using /dev/random, so can take a long time! ");
        fflush(stdout);
    }
#endif /* MBEDTLS_FS_IO */

	if ((ret = clu_rng_seed(&rng, pers)) != 0) {
		goto exit;
	}
	
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"\n  . Generating the private key ...");
    if ((ret = genpkey_generate(&key, (mbedtls_pk_type_t) algo, rsa_keysize, o.rsa_exp, (mbedtls_ecp_group_id) ec_curve, &rng)) != 0) {
        goto exit;
    }
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

    /*
     * 1.3 Export key
     */
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Writing key to file...");

    /* As openssl: the public key first; if it can't be written, the private key still is, but we fail */
    int pub_failed = (outpubkey != NULL && genpkey_write_pubkey(&key, output_format, outpubkey) != 0);
    if ((ret = genpkey_write_key(&key, text, output_format, outfile, kc.type, pass, &rng)) != 0 || pub_failed) {
        goto exit;
    }

    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:

    mbedtls_pk_free(&key);
    clu_rng_free(&rng);
    clu_passphrase_free(pass);

    return exit_code;
}
#endif
