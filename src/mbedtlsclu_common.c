/* mbedtlsclu_common -	Common function file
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

#include "mbedtlsclu_common.h"
#include "clu_conf.h"

#include "mbedtls/asn1.h"
#include "mbedtls/base64.h"
#include "mbedtls/pem.h"
#include "mbedtls/platform_util.h"

int log_level = MBEDTLSCLU_DFL_MSG_LEVEL;

void clu_err(int ret, const char* what)
{
	char buf[256];
#if defined(MBEDTLS_ERROR_C)
	mbedtls_strerror(ret, buf, sizeof(buf));
#else
	snprintf(buf, sizeof(buf), "error");
#endif
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s failed: %s (-0x%04x)\n", what, buf, (unsigned int)-ret);
}

void clu_rng_init(clu_rng* rng)
{
	mbedtls_entropy_init(&rng->entropy);
	mbedtls_ctr_drbg_init(&rng->ctr_drbg);
}

int clu_rng_seed(clu_rng* rng, const char* pers)
{
	int ret;

	mbedtlsclu_prio_printf(MBEDTLSCLU_INFO, "  . Seeding the random number generator...\n");
	ret = mbedtls_ctr_drbg_seed(&rng->ctr_drbg, mbedtls_entropy_func, &rng->entropy,
								(const unsigned char*)pers, strlen(pers));
	if(ret != 0)
	{
		clu_err(ret, "Seeding the random number generator");
	}
	return ret;
}

void clu_rng_free(clu_rng* rng)
{
	mbedtls_ctr_drbg_free(&rng->ctr_drbg);
	mbedtls_entropy_free(&rng->entropy);
}

int print_mpi_inthex_text(mbedtls_mpi* X, char* heading)
{
	int ret = 0;
	size_t n;
	char si[MBEDTLS_MPI_RW_BUFFER_SIZE];
	char sh[MBEDTLS_MPI_RW_BUFFER_SIZE];
	memset(si, 0, sizeof(si));
	memset(sh, 0, sizeof(sh));
	
	// Generate X Int Str
	if((ret = mbedtls_mpi_write_string(X, 10, si, sizeof(si) - 2, &n)) != 0)
	{
		return ret;
	}
	
	// Generate X Hex Str
	if((ret = mbedtls_mpi_write_string(X, 16, sh, sizeof(sh) - 2, &n)) != 0)
	{
		return ret;
	}
	
	mbedtls_printf("\n%s:\t%s (0x%s)\n",heading,si,sh);
	
	return ret;
}

int print_hex_text(char* s, int skip)
{
	int ret = 0;
	for(size_t i = 0; i < strlen(s); i += 2)
	{
		mbedtls_printf("%c%c%s%s",
						*(s+i),
						*(s+i+1),
						(i + 2 >= strlen(s) ? "" : ":"),
						(i > 0 && (i+2+skip) % 30 == 0 ? "\n\t" : ""));
	}
	
	return ret;
}

int print_mpi_hex_text(mbedtls_mpi* X, char* heading)
{
	int ret = 0;
	size_t n, slen;
	char s[MBEDTLS_MPI_RW_BUFFER_SIZE];
	int skip = 0;
	memset(s, 0, sizeof(s));
	
	// Generate X Str
	if((ret = mbedtls_mpi_write_string(X, 16, s, sizeof(s) - 2, &n)) != 0)
	{
		return ret;
	}
	slen = strlen(s);
	
	mbedtls_printf("%s:\n\t",heading);
	if(slen % 8 == 0 && s[0] != '0')
	{
		// Need to prepend leading sign byte
		int cmp = mbedtls_mpi_cmp_int(X, 0);
		mbedtls_printf("%s:",(cmp >= 0 ? "00" : "01"));
		skip = 2;
	}
	if((ret = print_hex_text(s, skip)) != 0)
	{
		return ret;
	}
	mbedtls_printf("\n");
	
	return ret;
}

void initialise_conf_req_csr_parameters(conf_req_csr_parameters* X)
{
	X->default_keyfile = NULL;
	X->default_md = NULL;
	X->distinguished_name_tag = NULL;
	X->x509_extensions_tag = NULL;
	
	X->default_country = NULL;
	X->default_state = NULL;
	X->default_locality = NULL;
	X->default_org = NULL;
	X->default_orgunit = NULL;
	X->default_commonname = NULL;
	X->default_email = NULL;
	X->default_serial = NULL;
	
	X->subject_key_identifier = NULL;
	X->authority_key_identifier = NULL;
	X->basic_contraints = NULL;
	X->key_usage = NULL;
	X->extended_key_usage = NULL;
	X->ns_cert_type = NULL;
	
	return;
}

void initialise_conf_req_crt_parameters(conf_req_crt_parameters* X)
{
	X->default_ca_tag = NULL;
	X->x509_extensions_tag = NULL;
	X->crl_extensions_tag = NULL;
	X->policy_tag = NULL;
	
	X->pki_dir = NULL;
	X->certs_dir = NULL;
	X->crl_dir = NULL;
	X->database = NULL;
	X->new_certs_dir = NULL;
	
	X->certificate = NULL;
	X->serial = NULL;
	X->crl = NULL;
	X->private_key = NULL;
	
	X->default_days = NULL;
	X->default_crl_days = NULL;
	X->default_md = NULL;
	
	X->preserve = NULL;
	X->unique_subject = NULL;
	
	X->policy_country = NULL;
	X->policy_state = NULL;
	X->policy_locality = NULL;
	X->policy_org = NULL;
	X->policy_orgunit = NULL;
	X->policy_commonname = NULL;
	X->policy_email = NULL;
	
	X->subject_key_identifier = NULL;
	X->authority_key_identifier = NULL;
	X->basic_contraints = NULL;
	X->key_usage = NULL;
	X->extended_key_usage = NULL;
	X->ns_cert_type = NULL;
	
	X->crl_authority_key_identifier = NULL;
	
	return;
}

const char* clu_resolve_config(const char* cli_conf)
{
	const char* conf = cli_conf;

	if(conf == NULL)
	{
		conf = getenv(MBEDTLS_ENV_CONF);
	}
#ifdef OPENSSL_ENV_CONF_COMPAT
	if(conf == NULL)
	{
		conf = getenv(OPENSSL_ENV_CONF);
	}
#endif
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Final conffile: %s\n", (conf == NULL ? "(none)" : conf));
	return conf;
}

/* Replace *field with the value of key, if set. fallback: also look in the default section */
static void conf_take(const clu_conf* conf, const char* section, const char* key, char** field, int fallback)
{
	const char* value = (fallback ? clu_conf_get(conf, section, key) : clu_conf_get_in(conf, section, key));

	if(value != NULL)
	{
		free(*field);
		*field = xstrdup(value);
	}
}

/* Look up a section named by the config, warning if it's missing */
static int conf_find_section(const clu_conf* conf, const char* section)
{
	if(!clu_conf_has_section(conf, section))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n", section);
		return 0;
	}
	return 1;
}

static void parse_x509_extensions(const clu_conf* conf, const char* section, char** ski, char** aki,
	char** bc, char** ku, char** eku, char** nct)
{
	conf_take(conf, section, "subjectKeyIdentifier", ski, 0);
	conf_take(conf, section, "authorityKeyIdentifier", aki, 0);
	conf_take(conf, section, "basicConstraints", bc, 0);
	conf_take(conf, section, "keyUsage", ku, 0);
	conf_take(conf, section, "extendedKeyUsage", eku, 0);
	conf_take(conf, section, "nsCertType", nct, 0);
}

static void parse_req_section(const clu_conf* conf, conf_req_csr_parameters* p)
{
	conf_find_section(conf, "req");
	conf_take(conf, "req", "default_keyfile", &p->default_keyfile, 1);
	conf_take(conf, "req", "default_md", &p->default_md, 1);
	conf_take(conf, "req", "distinguished_name", &p->distinguished_name_tag, 1);
	conf_take(conf, "req", "x509_extensions", &p->x509_extensions_tag, 1);

	if(p->distinguished_name_tag != NULL && conf_find_section(conf, p->distinguished_name_tag))
	{
		const char* dn = p->distinguished_name_tag;
		conf_take(conf, dn, "countryName_default", &p->default_country, 0);
		conf_take(conf, dn, "stateOrProvinceName_default", &p->default_state, 0);
		conf_take(conf, dn, "localityName_default", &p->default_locality, 0);
		conf_take(conf, dn, "0.organizationName_default", &p->default_org, 0);
		conf_take(conf, dn, "organizationalUnitName_default", &p->default_orgunit, 0);
		conf_take(conf, dn, "commonName_default", &p->default_commonname, 0);
		conf_take(conf, dn, "emailAddress_default", &p->default_email, 0);
		conf_take(conf, dn, "serialNumber_default", &p->default_serial, 0);
	}
	if(p->x509_extensions_tag != NULL && conf_find_section(conf, p->x509_extensions_tag))
	{
		parse_x509_extensions(conf, p->x509_extensions_tag, &p->subject_key_identifier,
			&p->authority_key_identifier, &p->basic_contraints, &p->key_usage,
			&p->extended_key_usage, &p->ns_cert_type);
	}
}

static void parse_crt_extensions(const clu_conf* conf, const char* section, conf_req_crt_parameters* p)
{
	parse_x509_extensions(conf, section, &p->subject_key_identifier, &p->authority_key_identifier,
		&p->basic_contraints, &p->key_usage, &p->extended_key_usage, &p->ns_cert_type);
}

static void parse_ca_section(const clu_conf* conf, conf_req_crt_parameters* p)
{
	const char* ca;

	if(!conf_find_section(conf, "ca"))
	{
		return;
	}
	conf_take(conf, "ca", "default_ca", &p->default_ca_tag, 1);
	if(p->default_ca_tag == NULL || !conf_find_section(conf, p->default_ca_tag))
	{
		return;
	}

	ca = p->default_ca_tag;
	conf_take(conf, ca, "dir", &p->pki_dir, 1);
	conf_take(conf, ca, "certs", &p->certs_dir, 1);
	conf_take(conf, ca, "crl_dir", &p->crl_dir, 1);
	conf_take(conf, ca, "database", &p->database, 1);
	conf_take(conf, ca, "new_certs_dir", &p->new_certs_dir, 1);
	conf_take(conf, ca, "certificate", &p->certificate, 1);
	conf_take(conf, ca, "serial", &p->serial, 1);
	conf_take(conf, ca, "crl", &p->crl, 1);
	conf_take(conf, ca, "private_key", &p->private_key, 1);
	conf_take(conf, ca, "x509_extensions", &p->x509_extensions_tag, 1);
	conf_take(conf, ca, "crl_extensions", &p->crl_extensions_tag, 1);
	conf_take(conf, ca, "default_days", &p->default_days, 1);
	conf_take(conf, ca, "default_crl_days", &p->default_crl_days, 1);
	conf_take(conf, ca, "default_md", &p->default_md, 1);
	conf_take(conf, ca, "preserve", &p->preserve, 1);
	conf_take(conf, ca, "unique_subject", &p->unique_subject, 1);
	conf_take(conf, ca, "policy", &p->policy_tag, 1);

	if(p->x509_extensions_tag != NULL && conf_find_section(conf, p->x509_extensions_tag))
	{
		parse_crt_extensions(conf, p->x509_extensions_tag, p);
	}
	/* Shares the extension fields, so overwrites them: fixed in Phase 3C */
	if(p->crl_extensions_tag != NULL && conf_find_section(conf, p->crl_extensions_tag))
	{
		parse_crt_extensions(conf, p->crl_extensions_tag, p);
	}
}

int parse_config_file(const char* conffile, int reqtype, void* void_params)
{
	clu_conf* conf;

	if(conffile == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_NOTICE,"No config file provided. Skipping.\n");
		return 0;
	}
	if((conf = clu_conf_load(conffile)) == NULL)
	{
		return -1;
	}

	if(void_params != NULL)
	{
		if(reqtype == REQ_TYPE_CSR)
		{
			parse_req_section(conf, void_params);
		}
		else if(reqtype == REQ_TYPE_CRT)
		{
			parse_ca_section(conf, void_params);
		}
		else if(reqtype == REQ_TYPE_EXTFILE)
		{
			/* As openssl: the section named by "extensions", else the default section */
			const char* section = clu_conf_get_in(conf, NULL, "extensions");
			parse_crt_extensions(conf, section, void_params);
		}
	}

	clu_conf_free(conf);
	return 0;
}

/*
 * Like memcmp, but case-insensitive and always returns -1 if different
 */
static int x509_memcasecmp(const void *s1, const void *s2, size_t len)
{
    size_t i;
    unsigned char diff;
    const unsigned char *n1 = s1, *n2 = s2;

    for (i = 0; i < len; i++) {
        diff = n1[i] ^ n2[i];

        if (diff == 0) {
            continue;
        }

        if (diff == 32 &&
            ((n1[i] >= 'a' && n1[i] <= 'z') ||
             (n1[i] >= 'A' && n1[i] <= 'Z'))) {
            continue;
        }

        return -1;
    }

    return 0;
}

/*
 * Compare two X.509 strings, case-insensitive, and allowing for some encoding
 * variations (but not all).
 *
 * Return 0 if equal, -1 otherwise.
 */
static int x509_string_cmp(const mbedtls_x509_buf *a, const mbedtls_x509_buf *b)
{
    if (a->tag == b->tag &&
        a->len == b->len &&
        memcmp(a->p, b->p, b->len) == 0) {
        return 0;
    }

    if ((a->tag == MBEDTLS_ASN1_UTF8_STRING || a->tag == MBEDTLS_ASN1_PRINTABLE_STRING) &&
        (b->tag == MBEDTLS_ASN1_UTF8_STRING || b->tag == MBEDTLS_ASN1_PRINTABLE_STRING) &&
        a->len == b->len &&
        x509_memcasecmp(a->p, b->p, b->len) == 0) {
        return 0;
    }

    return -1;
}

/*
 * Compare two X.509 Names (aka rdnSequence).
 *
 * See RFC 5280 section 7.1, though we don't implement the whole algorithm:
 * we sometimes return unequal when the full algorithm would return equal,
 * but never the other way. (In particular, we don't do Unicode normalisation
 * or space folding.)
 *
 * Return 0 if equal, -1 otherwise.
 *
 * Lifted from mbedtls/library/x509_crt.c
 */
int x509_name_cmp(const mbedtls_x509_name *a, const mbedtls_x509_name *b)
{
    /* Avoid recursion, it might not be optimised by the compiler */
    while (a != NULL || b != NULL) {
        if (a == NULL || b == NULL) {
            return -1;
        }

        /* type */
        if (a->oid.tag != b->oid.tag ||
            a->oid.len != b->oid.len ||
            memcmp(a->oid.p, b->oid.p, b->oid.len) != 0) {
            return -1;
        }

        /* value */
        if (x509_string_cmp(&a->val, &b->val) != 0) {
            return -1;
        }

        /* structure of the list of sets */
        if (a->MBEDTLS_PRIVATE(next_merged) != b->MBEDTLS_PRIVATE(next_merged)) {
            return -1;
        }

        a = a->next;
        b = b->next;
    }

    /* a == NULL == b */
    return 0;
}

#define CLU_OUTPUT_START_SIZE	4096
#define CLU_OUTPUT_MAX_SIZE		(16 * 1024 * 1024)

int clu_encode_der(clu_der_fn fn, void* obj, clu_rng* rng, unsigned char** buf, unsigned char** der, size_t* len)
{
	size_t size = CLU_OUTPUT_START_SIZE;

	*buf = NULL;
	for(;;)
	{
		unsigned char* b = xmalloc(size);
		int ret = fn(obj, b, size, rng);

		if(ret > 0)
		{
			*buf = b;
			*der = b + size - ret;
			*len = (size_t)ret;
			return 0;
		}
		free(b);
		if(ret == 0)
		{
			return MBEDTLS_ERR_ERROR_GENERIC_ERROR;
		}
		if((ret != MBEDTLS_ERR_ASN1_BUF_TOO_SMALL && ret != MBEDTLS_ERR_X509_BUFFER_TOO_SMALL) ||
			size >= CLU_OUTPUT_MAX_SIZE)
		{
			return ret;
		}
		size *= 2;
	}
}

int clu_pem_encode(const char* label, const unsigned char* der, size_t len, char** pem)
{
	char header[80];
	char footer[80];
	size_t olen = 0;
	int ret;

	*pem = NULL;
	snprintf(header, sizeof(header), "-----BEGIN %s-----\n", label);
	snprintf(footer, sizeof(footer), "-----END %s-----\n", label);

	// First call only reports the size needed (including the NUL)
	ret = mbedtls_pem_write_buffer(header, footer, der, len, NULL, 0, &olen);
	if(ret != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL)
	{
		return (ret == 0 ? MBEDTLS_ERR_ERROR_GENERIC_ERROR : ret);
	}
	*pem = xmalloc(olen);
	if((ret = mbedtls_pem_write_buffer(header, footer, der, len, (unsigned char*)*pem, olen, &olen)) != 0)
	{
		free(*pem);
		*pem = NULL;
	}
	return ret;
}

int clu_write_der_blob(const char* path, int format, const char* label, const unsigned char* der, size_t len)
{
	const unsigned char* data = der;
	size_t n = len;
	char* pem = NULL;
	FILE* f;
	int ret = 0;

	if(format == FORMAT_PEM)
	{
		if((ret = clu_pem_encode(label, der, len, &pem)) != 0)
		{
			clu_err(ret, "PEM encoding");
			return ret;
		}
		data = (const unsigned char*)pem;
		n = strlen(pem);
	}

	f = (path == NULL ? stdout : fopen(path, "wb"));
	if(f == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not open %s for writing: %s\n", path, strerror(errno));
		free(pem);
		return -1;
	}
	if(fwrite(data, 1, n, f) != n)
	{
		ret = -1;
	}
	if(path != NULL ? fclose(f) != 0 : fflush(f) != 0)
	{
		ret = -1;
	}
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not write %s: %s\n", (path == NULL ? "stdout" : path), strerror(errno));
	}
	free(pem);
	return ret;
}

int clu_write_output(const char* path, int format, const char* label, clu_der_fn fn, void* obj, clu_rng* rng)
{
	unsigned char* buf;
	unsigned char* der;
	size_t len;
	int ret;

	if((ret = clu_encode_der(fn, obj, rng, &buf, &der, &len)) != 0)
	{
		clu_err(ret, "Encoding the output");
		return ret;
	}
	ret = clu_write_der_blob(path, format, label, der, len);
	free(buf);
	return ret;
}

int clu_crt_der(void* crt, unsigned char* buf, size_t size, clu_rng* rng)
{
	return mbedtls_x509write_crt_der((mbedtls_x509write_cert*)crt, buf, size,
									 mbedtls_ctr_drbg_random, &rng->ctr_drbg);
}

static int clu_opt_error(const clu_opts* parser, const char* fmt, const char* arg)
{
	fprintf(stderr, "%s: ", parser->prog);
	fprintf(stderr, fmt, arg);
	fprintf(stderr, "\n%s: Use -help for summary.\n", parser->prog);
	return CLU_OPTS_ERROR;
}

int clu_parse_opts(int argc, char** argv, int argi, clu_opts* parser)
{
	parser->npos = 0;

	for(int i = argi; i < argc; i++)
	{
		const char* arg = argv[i];
		const clu_opt* opt = NULL;
		const char* value = NULL;

		if(arg[0] != '-' || arg[1] == '\0')
		{
			if(parser->npos >= parser->max_pos)
			{
				return clu_opt_error(parser, "Extra argument: %s", arg);
			}
			parser->pos[parser->npos++] = arg;
			continue;
		}
		if(strcmp(arg, "-help") == 0)
		{
			return CLU_OPTS_HELP;
		}

		for(const clu_opt* o = parser->opts; o->name != NULL; o++)
		{
			if(strcmp(arg, o->name) == 0)
			{
				opt = o;
				break;
			}
		}
		if(opt == NULL)
		{
			if(parser->unknown != NULL && parser->unknown(parser->unknown_ctx, arg, NULL) == 0)
			{
				continue;
			}
			return clu_opt_error(parser, "Unknown option: %s", arg);
		}

		if(opt->kind == CLU_OPT_STR || opt->kind == CLU_OPT_FORMAT || opt->kind == CLU_OPT_FN_ARG)
		{
			if(i + 1 >= argc)
			{
				return clu_opt_error(parser, "Option %s needs a value", arg);
			}
			value = argv[++i];
		}

		switch(opt->kind)
		{
			case CLU_OPT_FLAG:
				*(int*)opt->target = opt->value;
				break;
			case CLU_OPT_STR:
				*(const char**)opt->target = value;
				break;
			case CLU_OPT_FORMAT:
				if(strcasecmp(value, "PEM") == 0)
				{
					*(int*)opt->target = FORMAT_PEM;
				}
				else if(strcasecmp(value, "DER") == 0)
				{
					*(int*)opt->target = FORMAT_DER;
				}
				else
				{
					return clu_opt_error(parser, "Invalid format (expected PEM or DER): %s", value);
				}
				break;
			case CLU_OPT_FN:
			case CLU_OPT_FN_ARG:
				if(opt->fn(opt->target, arg, value) != 0)
				{
					fprintf(stderr, "%s: Use -help for summary.\n", parser->prog);
					return CLU_OPTS_ERROR;
				}
				break;
		}
	}
	return CLU_OPTS_OK;
}

void clu_usage(const char* usage, int requested)
{
	fputs(usage, requested ? stdout : stderr);
}

int clu_opt_digest(void* ctx, const char* name, const char* value)
{
	char* md = xstrdup(name + 1);
	const mbedtls_md_info_t* md_info;
	(void)value;

	// openssl accepts lower-case digest names
	clu_str_upper(md);
	md_info = mbedtls_md_info_from_string(md);
	free(md);
	if(md_info == NULL)
	{
		return -1;
	}
	*(const char**)ctx = name + 1;
	return 0;
}

void clu_passphrase_free(char* pass)
{
	if(pass != NULL)
	{
		mbedtls_platform_zeroize(pass, strlen(pass));
		free(pass);
	}
}

char* clu_passphrase_read_file(const char* path)
{
	char linebuf[1024];
	char* pass = NULL;
	FILE* f = fopen(path, "r");

	if(f == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not open pass phrase file %s: %s\n", path, strerror(errno));
		return NULL;
	}
	if(fgets(linebuf, sizeof(linebuf), f) != NULL)
	{
		linebuf[strcspn(linebuf, "\r\n")] = '\0';
		pass = xstrdup(linebuf);
	}
	else
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not read a pass phrase from %s\n", path);
	}
	mbedtls_platform_zeroize(linebuf, sizeof(linebuf));
	fclose(f);
	return pass;
}

char* clu_passphrase_read(const char* source)
{
	if(strncmp(source, "pass:", 5) == 0)
	{
		return xstrdup(source + 5);
	}
	if(strncmp(source, "file:", 5) == 0)
	{
		return clu_passphrase_read_file(source + 5);
	}
	if(strncmp(source, "env:", 4) == 0)
	{
		const char* v = getenv(source + 4);
		if(v == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Pass phrase variable %s is not set\n", source + 4);
			return NULL;
		}
		return xstrdup(v);
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Invalid pass phrase source (expected pass:, file: or env:)\n");
	return NULL;
}

int clu_opt_passphrase(void* ctx, const char* name, const char* value)
{
	char** target = ctx;
	char* pass = clu_passphrase_read(value);
	(void)name;

	if(pass == NULL)
	{
		return -1;
	}
	clu_passphrase_free(*target);
	*target = pass;
	return 0;
}
