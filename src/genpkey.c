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

/* The public point, uncompressed, as fixed-width hex in openssl's layout */
static int print_ec_pub_text(const mbedtls_ecp_group* grp, const mbedtls_ecp_point* pt)
{
	unsigned char bin[MBEDTLS_ECP_MAX_PT_LEN];
	char hex[2 * MBEDTLS_ECP_MAX_PT_LEN + 1];
	size_t olen = 0;
	int ret;

	if((ret = mbedtls_ecp_point_write_binary(grp, pt, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, bin, sizeof(bin))) != 0)
	{
		return ret;
	}
	for(size_t i = 0; i < olen; i++)
	{
		snprintf(hex + 2 * i, 3, "%02x", bin[i]);
	}
	mbedtls_printf("pub:\n\t");
	print_hex_text(hex, 0);
	mbedtls_printf("\n");
	return 0;
}

static int key_der(void* key, unsigned char* buf, size_t size, clu_rng* rng)
{
	(void)rng;
	return mbedtls_pk_write_key_der((mbedtls_pk_context*)key, buf, size);
}

int genpkey_write_key(mbedtls_pk_context *key, int textout, int format, const char *output_file)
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
			mbedtls_mpi d;
			mbedtls_ecp_point Q;
			mbedtls_mpi_init(&d);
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
			
			ret = print_ec_pub_text(&grp, &Q);
			mbedtls_ecp_point_free(&Q);
			mbedtls_ecp_group_free(&grp);
			if(ret != 0)
			{
				return ret;
			}
			mbedtls_printf("ASN1 OID: %s\n", curveinfo->name);
			// RFC 4492 Appendix A
			if(strcmp(curveinfo->name, "secp521r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s\n", "P-521");
			}
			else if(strcmp(curveinfo->name, "secp384r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s\n", "P-384");
			}
			else if(strcmp(curveinfo->name, "secp256r1") == 0)
			{
				mbedtls_printf("NIST CURVE: %s\n", "P-256");
			}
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
	for(; curve_info->name != NULL; curve_info++)
	{
		fprintf(f, "    %s\n", curve_info->name);
	}
	fprintf(f, "    (and openssl's prime256v1, P-256, P-384, P-521 and similar)\n");
#endif /* MBEDTLS_ECP_C */
}

/* openssl's other names for the curves mbedtls knows */
static const char* clu_curve_name(const char* name)
{
	static const char* const aliases[][2] = {
		{ "prime192v1", "secp192r1" }, { "P-192", "secp192r1" },
		{ "P-224", "secp224r1" },
		{ "prime256v1", "secp256r1" }, { "P-256", "secp256r1" },
		{ "P-384", "secp384r1" },
		{ "P-521", "secp521r1" },
	};
	for(size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); i++)
	{
		if(strcasecmp(name, aliases[i][0]) == 0)
		{
			return aliases[i][1];
		}
	}
	return name;
}

static int opt_algorithm(void* ctx, const char* name, const char* value)
{
	genpkey_opts* o = ctx;
	(void)name;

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
	else if((klen == strlen("ec_paramgen_curve") && strncmp(value, "ec_paramgen_curve", klen) == 0) ||
		(klen == strlen("group") && strncmp(value, "group", klen) == 0))
	{
		const mbedtls_ecp_curve_info* curve_info = mbedtls_ecp_curve_info_from_name(clu_curve_name(v));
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

int genpkey_generate(mbedtls_pk_context* key, mbedtls_pk_type_t algo, int rsa_bits,
                     mbedtls_ecp_group_id curve, clu_rng* rng)
{
    int ret;

    if ((ret = mbedtls_pk_setup(key, mbedtls_pk_info_from_type(algo))) != 0) {
        clu_err(ret, "Setting up the key");
        return ret;
    }
#if defined(MBEDTLS_RSA_C) && defined(MBEDTLS_GENPRIME)
    if (algo == MBEDTLS_PK_RSA) {
        if ((ret = mbedtls_rsa_gen_key(mbedtls_pk_rsa(*key), mbedtls_ctr_drbg_random, &rng->ctr_drbg,
                                       rsa_bits, 65537)) != 0) {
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

#if defined(MBEDTLS_ECP_C)
int genpkey_read_ec_params(const char* path, mbedtls_ecp_group_id* grp_id)
{
    size_t len;
    unsigned char* data = (unsigned char*)clu_read_file(path, &len);
    mbedtls_pem_context pem;
    const unsigned char* der = data;
    size_t der_len = len;
    size_t used;
    unsigned char* p;
    size_t oid_len;
    mbedtls_asn1_buf oid;
    int ret = -1;

    if (data == NULL) {
        mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Can't read EC parameters %s: %s\n", path, strerror(errno));
        return -1;
    }
    mbedtls_pem_init(&pem);
    if (mbedtls_pem_read_buffer(&pem, "-----BEGIN EC PARAMETERS-----", "-----END EC PARAMETERS-----",
                                data, NULL, 0, &used) == 0) {
        der = mbedtls_pem_get_buffer(&pem, &der_len);
    }

    /* A named curve is just its OID; explicit parameters are a SEQUENCE */
    p = (unsigned char*)der;
    if (der_len > 0 && mbedtls_asn1_get_tag(&p, der + der_len, &oid_len, MBEDTLS_ASN1_OID) == 0) {
        oid.tag = MBEDTLS_ASN1_OID;
        oid.p = p;
        oid.len = oid_len;
        if (mbedtls_oid_get_ec_grp(&oid, grp_id) == 0) {
            ret = 0;
        } else {
            mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Unsupported curve in EC parameters %s\n", path);
        }
    } else {
        mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s doesn't hold named-curve EC parameters "
                               "(explicit parameters aren't supported)\n", path);
    }
    mbedtls_pem_free(&pem);
    free(data);
    return ret;
}
#endif /* MBEDTLS_ECP_C */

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
	if(o.algo == MBEDTLS_PK_ECKEY && o.ec_curve == 0)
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
    if ((ret = genpkey_generate(&key, (mbedtls_pk_type_t) algo, rsa_keysize, (mbedtls_ecp_group_id) ec_curve, &rng)) != 0) {
        goto exit;
    }
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

    /*
     * 1.3 Export key
     */
    mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Writing key to file...");

    if ((ret = genpkey_write_key(&key, text, output_format, outfile)) != 0) {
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
