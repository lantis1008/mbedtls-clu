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

#if defined(MBEDTLS_ECP_C)
#define DFL_EC_CURVE            mbedtls_ecp_curve_list()->grp_id
#else
#define DFL_EC_CURVE            0
#endif

#if defined(MBEDTLS_FS_IO)
#define USAGE_DEV_RANDOM \
	"    -usedevrandom			Use /dev/random (default no)\n"
#else
#define USAGE_DEV_RANDOM ""
#endif /* MBEDTLS_FS_IO */

#if defined(MBEDTLS_ECP_C)
#define USAGE_EC_PKEYOPT \
	"    ec_paramgen_curve:curve			Sets which curve for EC key. See available curves\n"	\
	"    ec_param_enc:named_curve|explicit	Sets the format for EC key parameters\n"
#else
#define USAGE_EC_PKEYOPT ""
#endif /* MBEDTLS_ECP_C */

#define FORMAT_NAMED_CURVE 0
#define FORMAT_EXPLICIT 1

#define EC_PUB_FORMAT_COMPRESSED 0
#define EC_PUB_FORMAT_UNCOMPRESSED 1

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
    "    -algorithm val			The public key algorithm (rsa or ec)\n"								\
    "    -pkeyopt val			Set the public key algorithm option as opt:value\n"					\
    USAGE_DEV_RANDOM																				\
	"\n\n Output options:\n"																		\
	"    -out outfile			Output file (default: stdout)\n"														\
	"    -outform PEM|DER		Output format (DER or PEM)\n"										\
	"    -pass val				UNSUPPORTED Output file pass phrase source\n"						\
	"    -text					Print the private key in text\n"									\
	"    -*						UNSUPPORTED Cipher to use to encrypt the key\n"						\
	"\n\n available pkeyopt values (opt:value):\n"													\
	"    rsa_keygen_bits:bits				Sets bit size of RSA key. Default bits 2048\n"			\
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

static int mbedtls_ecp_point_get_coordinates(const mbedtls_ecp_group *grp,
                                      const mbedtls_ecp_point *pt,
                                      mbedtls_mpi *X,
                                      mbedtls_mpi *Y,
                                      mbedtls_mpi *Z /* optional, can be NULL */)
{
    int ret = 0;
    unsigned char buf[MBEDTLS_ECP_MAX_PT_LEN];
    size_t olen = 0;
    size_t coord_len = (grp->pbits + 7) / 8;

    if ((ret = mbedtls_ecp_point_write_binary(grp, pt,
                  MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, buf, sizeof(buf))) != 0) {
        return ret;
    }

    // Ensure the buffer contains expected format
    if (olen != 1 + 2 * coord_len || buf[0] != 0x04) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    if ((ret = mbedtls_mpi_read_binary(X, buf + 1, coord_len)) != 0 ||
        (ret = mbedtls_mpi_read_binary(Y, buf + 1 + coord_len, coord_len)) != 0) {
        return ret;
    }

    // If Z is requested, set it to 1 (normal form)
    if (Z != NULL)
        mbedtls_mpi_lset(Z, 1);

    return 0;
}

static int print_mpi_ec_pub_hex_text(mbedtls_mpi* X, mbedtls_mpi* Y, char* heading, int format)
{
	int ret = 0;
	size_t n;
	char s[MBEDTLS_MPI_RW_BUFFER_SIZE];
	char t[MBEDTLS_MPI_RW_BUFFER_SIZE];
	char* u = s;
	int skip = 0;
	memset(s, 0, sizeof(s));
	memset(t, 0, sizeof(t));
	
	// Generate X Str
	if((ret = mbedtls_mpi_write_string(X, 16, s, sizeof(s) - 2, &n)) != 0)
	{
		return ret;
	}
	
	// Generate Y Str
	if((ret = mbedtls_mpi_write_string(Y, 16, t, sizeof(t) - 2, &n)) != 0)
	{
		return ret;
	}
	
	mbedtls_printf("%s:\n\t",heading);
	if(format == EC_PUB_FORMAT_UNCOMPRESSED)
	{
		// Need to prepend leading 0x04 byte
		mbedtls_printf("%s:","04");
		u = clu_strcat(2, s, t);
	}
	else
	{
		if(mbedtls_mpi_get_bit(Y, 0) == 0)
		{
			// Even, apply 0x02
			mbedtls_printf("%s:","02");
		}
		else
		{
			// Odd, apply 0x03
			mbedtls_printf("%s:","03");
		}
	}
	skip = 2;

	ret = print_hex_text(u, skip);
	if(u != s)
	{
		free(u);
	}
	if(ret != 0)
	{
		return ret;
	}
	mbedtls_printf("\n");
	
	return ret;
}

static int key_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((mbedtls_pk_context*)key, buf, size);
}

static int write_private_key(mbedtls_pk_context *key, int textout, int format, const char *output_file)
{
    int ret;
    unsigned char* buf;
    unsigned char* der;
    size_t len;
    // Same armour mbedtls_pk_write_key_pem uses for these DER forms
    const char* label = (mbedtls_pk_get_type(key) == MBEDTLS_PK_RSA ? "RSA PRIVATE KEY" : "EC PRIVATE KEY");

    if ((ret = clu_encode_der(key_der, key, NULL, &buf, &der, &len)) != 0) {
        clu_err(ret, "Encoding the private key");
        return -1;
    }
	
	// To stdout the key comes first, then any text (as openssl orders it)
	if(output_file == NULL && clu_write_der_blob(NULL, format, label, der, len) != 0)
	{
		free(buf);
		return -1;
	}

	if(textout)
	{
		char* pem = NULL;
		if(format == FORMAT_PEM && output_file != NULL && (ret = clu_pem_encode(label, der, len, &pem)) != 0)
		{
			clu_err(ret, "PEM encoding");
			free(buf);
			return -1;
		}
		if(pem != NULL)
		{
			mbedtls_printf("\n%s\n", pem);
		}
		free(pem);
		if(mbedtls_pk_get_type(key) == MBEDTLS_PK_RSA)
		{
			mbedtls_mpi N, P, Q, D, E, DP, DQ, QP;
			mbedtls_mpi_init(&N); mbedtls_mpi_init(&P); mbedtls_mpi_init(&Q);
			mbedtls_mpi_init(&D); mbedtls_mpi_init(&E); mbedtls_mpi_init(&DP);
			mbedtls_mpi_init(&DQ); mbedtls_mpi_init(&QP);
			mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*key);

			if ((ret = mbedtls_rsa_export(rsa, &N, &P, &Q, &D, &E)) != 0 ||
				(ret = mbedtls_rsa_export_crt(rsa, &DP, &DQ, &QP))      != 0) {
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! could not export RSA parameters\n\n");
				return ret;
			}
			
			mbedtls_printf("Private-Key: (%zd bit, 2 primes)\n",mbedtls_mpi_bitlen(&N));
			if((ret = print_mpi_hex_text(&N, "modulus")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_inthex_text(&E, "publicExponent")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&D, "privateExponent")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&P, "prime1")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&Q, "prime2")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&DP, "exponent1")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&DQ, "exponent2")) != 0)
			{
				return ret;
			}
			if((ret = print_mpi_hex_text(&QP, "coefficient")) != 0)
			{
				return ret;
			}
			
			mbedtls_mpi_free(&N); mbedtls_mpi_free(&P); mbedtls_mpi_free(&Q);
			mbedtls_mpi_free(&D); mbedtls_mpi_free(&E); mbedtls_mpi_free(&DP);
			mbedtls_mpi_free(&DQ); mbedtls_mpi_free(&QP);
		}
		else if(mbedtls_pk_get_type(key) == MBEDTLS_PK_ECKEY)
		{
			mbedtls_ecp_group grp;
			mbedtls_mpi d, X, Y;
			mbedtls_ecp_point Q;
			mbedtls_mpi_init(&d);
			mbedtls_mpi_init(&X);
			mbedtls_mpi_init(&Y);
			mbedtls_ecp_group_init(&grp);
			mbedtls_ecp_point_init(&Q);
			mbedtls_ecp_keypair* ecp = mbedtls_pk_ec(*key);
			
			if((ret = mbedtls_ecp_export(ecp, &grp, &d, &Q)) != 0)
			{
				mbedtls_mpi_free(&d);
				return ret;
			}
			
			const mbedtls_ecp_curve_info* curveinfo = mbedtls_ecp_curve_info_from_grp_id(grp.id);

			mbedtls_printf("Private-Key: (%u bit)\n", (unsigned int)(curveinfo->bit_size));
			if((ret = print_mpi_hex_text(&d, "priv")) != 0)
			{
				mbedtls_mpi_free(&d);
				return ret;
			}
			
			mbedtls_mpi_free(&d);
			
			if((ret = mbedtls_ecp_point_get_coordinates(&grp, &Q, &X, &Y, NULL)) != 0)
			{
				return ret;
			}
			mbedtls_ecp_point_free(&Q);
			
			if((ret = print_mpi_ec_pub_hex_text(&X, &Y, "pub", EC_PUB_FORMAT_UNCOMPRESSED)) != 0)
			{
				mbedtls_mpi_free(&X);
				mbedtls_mpi_free(&Y);
				return ret;
			}
			mbedtls_printf("ASN1 OID: %s\n", curveinfo->name);
			// RFC 4492 Appendix A
			if(strcmp(curveinfo->name, "secp521r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s", "P-521");
			}
			else if(strcmp(curveinfo->name, "secp384r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s", "P-384");
			}
			else if(strcmp(curveinfo->name, "secp256r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s", "P-256");
			}
			mbedtls_mpi_free(&X);
			mbedtls_mpi_free(&Y);
		}
	}

    ret = (output_file != NULL ? clu_write_der_blob(output_file, format, label, der, len) : 0);
    free(buf);
    return (ret == 0 ? 0 : -1);
}

typedef struct genpkey_opts {
	int algo;
	int rsa_keysize;
	int ec_curve;
	int ec_curve_paramenc;
} genpkey_opts;

static void genpkey_usage(int requested)
{
	FILE* f = (requested ? stdout : stderr);

	fputs(USAGE, f);
#if defined(MBEDTLS_ECP_C)
	const mbedtls_ecp_curve_info* curve_info = mbedtls_ecp_curve_list();
	fprintf(f, " available ec_curve values:\n");
	fprintf(f, "    %s (default)\n", curve_info->name);
	while((++curve_info)->name != NULL)
	{
		fprintf(f, "    %s\n", curve_info->name);
	}
#endif /* MBEDTLS_ECP_C */
}

static int opt_algorithm(void* ctx, const char* name, const char* value)
{
	genpkey_opts* o = ctx;
	(void)name;

	if(strcmp(value, "rsa") == 0)
	{
		o->algo = MBEDTLS_PK_RSA;
	}
	else if(strcmp(value, "ec") == 0)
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
	}
	else if(klen == strlen("ec_paramgen_curve") && strncmp(value, "ec_paramgen_curve", klen) == 0)
	{
		const mbedtls_ecp_curve_info* curve_info = mbedtls_ecp_curve_info_from_name(v);
		if(curve_info == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "genpkey: Unknown curve: %s\n", v);
			return -1;
		}
		o->ec_curve = curve_info->grp_id;
	}
	else if(klen == strlen("ec_param_enc") && strncmp(value, "ec_param_enc", klen) == 0)
	{
		if(strcmp(v, "named_curve") == 0)
		{
			o->ec_curve_paramenc = FORMAT_NAMED_CURVE;
		}
		else if(strcmp(v, "explicit") == 0)
		{
			o->ec_curve_paramenc = FORMAT_EXPLICIT;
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
	int output_format = DFL_FORMAT;
	int algo, rsa_keysize, ec_curve, ec_curve_paramenc;
	int use_dev_random = DFL_USE_DEV_RANDOM;
	
    mbedtls_pk_init(&key);
    clu_rng_init(&rng);
    memset(buf, 0, sizeof(buf));
	
	
	genpkey_opts o = { DFL_TYPE, DFL_RSA_KEYSIZE, 0, DFL_EC_PARAMENC };
	const clu_opt opts[] = {
		{ "-algorithm",    CLU_OPT_FN_ARG, &o,              0, opt_algorithm },
		{ "-pkeyopt",      CLU_OPT_FN_ARG, &o,              0, opt_pkeyopt },
		{ "-out",          CLU_OPT_STR,    &outfile,        0, NULL },
		{ "-outform",      CLU_OPT_FORMAT, &output_format,  0, NULL },
		{ "-text",         CLU_OPT_FLAG,   &text,           1, NULL },
		{ "-usedevrandom", CLU_OPT_FLAG,   &use_dev_random, 1, NULL },
		{ NULL }
	};
	clu_opts parser = { "genpkey", opts, NULL, NULL, NULL, 0, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			genpkey_usage(1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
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
	
	/*
     * 1.1. Generate the key
     */
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"\n  . Generating the private key ...");
    fflush(stdout);

    if ((ret = mbedtls_pk_setup(&key,
                                mbedtls_pk_info_from_type((mbedtls_pk_type_t) algo))) != 0) {
        mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_pk_setup returned -0x%04x", (unsigned int) -ret);
        goto exit;
    }
	
#if defined(MBEDTLS_RSA_C) && defined(MBEDTLS_GENPRIME)
    if (algo == MBEDTLS_PK_RSA) {
        ret = mbedtls_rsa_gen_key(mbedtls_pk_rsa(key), mbedtls_ctr_drbg_random, &rng.ctr_drbg,
                                  rsa_keysize, 65537);
        if (ret != 0) {
            mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_rsa_gen_key returned -0x%04x",
                           (unsigned int) -ret);
            goto exit;
        }
    } else
#endif /* MBEDTLS_RSA_C */
#if defined(MBEDTLS_ECP_C)
    if (algo == MBEDTLS_PK_ECKEY) {
        ret = mbedtls_ecp_gen_key((mbedtls_ecp_group_id) ec_curve,
                                  mbedtls_pk_ec(key),
                                  mbedtls_ctr_drbg_random, &rng.ctr_drbg);
        if (ret != 0) {
            mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_ecp_gen_key returned -0x%04x",
                           (unsigned int) -ret);
            goto exit;
        }
    } else
#endif /* MBEDTLS_ECP_C */
    {
        mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  key type not supported\n");
        goto exit;
    }
	
#ifdef DEBUG
	/*
     * 1.2 Print the key
     */
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n  . Key information:\n");

#if defined(MBEDTLS_RSA_C)
    if (mbedtls_pk_get_type(&key) == MBEDTLS_PK_RSA) {
		mbedtls_mpi N, P, Q, D, E, DP, DQ, QP;
		
		mbedtls_mpi_init(&N); mbedtls_mpi_init(&P); mbedtls_mpi_init(&Q);
		mbedtls_mpi_init(&D); mbedtls_mpi_init(&E); mbedtls_mpi_init(&DP);
		mbedtls_mpi_init(&DQ); mbedtls_mpi_init(&QP);
		mbedtls_rsa_context *rsa = mbedtls_pk_rsa(key);

        if ((ret = mbedtls_rsa_export(rsa, &N, &P, &Q, &D, &E)) != 0 ||
            (ret = mbedtls_rsa_export_crt(rsa, &DP, &DQ, &QP))      != 0) {
            mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  ! could not export RSA parameters\n\n");
            goto exit;
        }

		mbedtls_mpi_write_file("N:  ",  &N,  16, NULL);
		mbedtls_mpi_write_file("E:  ",  &E,  16, NULL);
		mbedtls_mpi_write_file("D:  ",  &D,  16, NULL);
		mbedtls_mpi_write_file("P:  ",  &P,  16, NULL);
		mbedtls_mpi_write_file("Q:  ",  &Q,  16, NULL);
		mbedtls_mpi_write_file("DP: ",  &DP, 16, NULL);
		mbedtls_mpi_write_file("DQ:  ", &DQ, 16, NULL);
		mbedtls_mpi_write_file("QP:  ", &QP, 16, NULL);
		
		mbedtls_mpi_free(&N); mbedtls_mpi_free(&P); mbedtls_mpi_free(&Q);
		mbedtls_mpi_free(&D); mbedtls_mpi_free(&E); mbedtls_mpi_free(&DP);
		mbedtls_mpi_free(&DQ); mbedtls_mpi_free(&QP);
    } else
#endif
#if defined(MBEDTLS_ECP_C)
    if (mbedtls_pk_get_type(&key) == MBEDTLS_PK_ECKEY) {
        mbedtls_ecp_keypair* ecp = mbedtls_pk_ec(key);
		const mbedtls_ecp_curve_info* curveinfo = mbedtls_ecp_curve_info_from_grp_id(ecp->MBEDTLS_PRIVATE(grp).id);
        mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"curve: %s\n",curveinfo->name);

		mbedtls_mpi_write_file("X_Q:   ", &ecp->MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(X), 16, NULL);
		mbedtls_mpi_write_file("Y_Q:   ", &ecp->MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(Y), 16, NULL);
		mbedtls_mpi_write_file("D:     ", &ecp->MBEDTLS_PRIVATE(d), 16, NULL);
    } else
#endif
    mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"  ! key type not supported\n");
#else
	mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
#endif /* DEBUG */

    /*
     * 1.3 Export key
     */
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Writing key to file...");

    if ((ret = write_private_key(&key, text, output_format, outfile)) != 0) {
        goto exit;
    }

    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:

    mbedtls_pk_free(&key);
    clu_rng_free(&rng);

    return exit_code;
}
#endif
