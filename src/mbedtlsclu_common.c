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

#include "mbedtls/asn1.h"
#include "mbedtls/asn1write.h"
#include "mbedtls/cipher.h"
#include "mbedtls/oid.h"
#include "mbedtls/pkcs5.h"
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

int clu_random_serial(mbedtls_mpi* serial, clu_rng* rng)
{
	int ret;

	// 159 bits, as openssl: positive and at most 20 octets encoded
	if((ret = mbedtls_mpi_fill_random(serial, 20, mbedtls_ctr_drbg_random, &rng->ctr_drbg)) == 0 &&
		(ret = mbedtls_mpi_set_bit(serial, 159, 0)) == 0 &&
		mbedtls_mpi_cmp_int(serial, 0) == 0)
	{
		ret = mbedtls_mpi_lset(serial, 1);
	}
	if(ret != 0)
	{
		clu_err(ret, "Generating a serial");
	}
	return ret;
}

const char* clu_resolve_config(const char* cli_conf)
{
	const char* conf = cli_conf;

	// An empty variable counts as unset, as in openssl
	if(conf == NULL && (conf = getenv(CLU_ENV_CONF)) != NULL && *conf == '\0')
	{
		conf = NULL;
	}
#ifdef OPENSSL_ENV_CONF_COMPAT
	if(conf == NULL && (conf = getenv(OPENSSL_ENV_CONF)) != NULL && *conf == '\0')
	{
		conf = NULL;
	}
#endif
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Final conffile: %s\n", (conf == NULL ? "(none)" : conf));
	return conf;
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

static int copy_asn1_buf(mbedtls_asn1_buf* dst, const mbedtls_asn1_buf* src)
{
	dst->tag = src->tag;
	dst->len = src->len;
	if((dst->p = mbedtls_calloc(1, src->len > 0 ? src->len : 1)) == NULL)
	{
		return MBEDTLS_ERR_X509_ALLOC_FAILED;
	}
	memcpy(dst->p, src->p, src->len);
	return 0;
}

int clu_x509_copy_name(mbedtls_asn1_named_data** dst, const mbedtls_x509_name* src)
{
	mbedtls_asn1_named_data* head = NULL;
	int warned = 0;

	/* Writers emit the list head last, so prepend to keep the order */
	for(const mbedtls_x509_name* cur = src; cur != NULL; cur = cur->next)
	{
		mbedtls_asn1_named_data* copy;

		if(cur->oid.p == NULL)
		{
			continue;
		}
		if(cur->MBEDTLS_PRIVATE(next_merged) && !warned)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Multi-valued RDN written as separate RDNs\n");
			warned = 1;
		}
		if((copy = mbedtls_calloc(1, sizeof(*copy))) == NULL ||
			copy_asn1_buf(&copy->oid, &cur->oid) != 0 ||
			copy_asn1_buf(&copy->val, &cur->val) != 0)
		{
			if(copy != NULL)
			{
				mbedtls_free(copy->oid.p);
				mbedtls_free(copy);
			}
			mbedtls_asn1_free_named_data_list(&head);
			return MBEDTLS_ERR_X509_ALLOC_FAILED;
		}
		copy->next = head;
		head = copy;
	}
	mbedtls_asn1_free_named_data_list(dst);
	*dst = head;
	return 0;
}

int clu_x509write_crt_copy_subject(mbedtls_x509write_cert* crt, const mbedtls_x509_name* src)
{
	return clu_x509_copy_name(&crt->MBEDTLS_PRIVATE(subject), src);
}

int clu_x509write_crt_copy_issuer(mbedtls_x509write_cert* crt, const mbedtls_x509_name* src)
{
	return clu_x509_copy_name(&crt->MBEDTLS_PRIVATE(issuer), src);
}

int clu_x509_string_to_names(mbedtls_asn1_named_data** head, const char* name)
{
	mbedtls_asn1_named_data* list = NULL;
	const char* s = name;

	/* Split as mbedtls does, then parse each attribute alone so none is merged */
	while(*s != '\0')
	{
		const char* c = s;
		int in_type = 1;
		mbedtls_asn1_named_data* one = NULL;
		char* piece;
		int ret;

		while(*c != '\0')
		{
			if(in_type && *c == '=')
			{
				in_type = 0;
			}
			else if(!in_type && *c == ',' && c[-1] != '\\')
			{
				break;
			}
			c++;
		}
		piece = xmalloc((size_t)(c - s) + 1);
		memcpy(piece, s, (size_t)(c - s));
		piece[c - s] = '\0';
		ret = mbedtls_x509_string_to_names(&one, piece);
		free(piece);
		if(ret != 0)
		{
			mbedtls_asn1_free_named_data_list(&list);
			return ret;
		}
		/* Writers emit the list head last, so prepend */
		one->next = list;
		list = one;

		if(*c == ',')
		{
			c++;
			while(*c == ' ')
			{
				c++;
			}
		}
		s = c;
	}
	if(list == NULL)
	{
		return MBEDTLS_ERR_X509_INVALID_NAME;
	}
	mbedtls_asn1_free_named_data_list(head);
	*head = list;
	return 0;
}

int clu_x509write_csr_set_subject_name(mbedtls_x509write_csr* csr, const char* name)
{
	return clu_x509_string_to_names(&csr->MBEDTLS_PRIVATE(subject), name);
}

int clu_x509write_crt_set_subject_name(mbedtls_x509write_cert* crt, const char* name)
{
	return clu_x509_string_to_names(&crt->MBEDTLS_PRIVATE(subject), name);
}

int clu_x509write_crt_set_serial(mbedtls_x509write_cert* crt, const mbedtls_mpi* serial)
{
	unsigned char zero = 0;

	if(mbedtls_mpi_cmp_int(serial, 0) == 0)
	{
		return mbedtls_x509write_crt_set_serial_raw(crt, &zero, 1);
	}
	return mbedtls_x509write_crt_set_serial(crt, serial);
}

int clu_x509write_crt_set_issuer_name(mbedtls_x509write_cert* crt, const char* name)
{
	return clu_x509_string_to_names(&crt->MBEDTLS_PRIVATE(issuer), name);
}

int clu_pk_write_pkcs8_der(const mbedtls_pk_context* key, unsigned char* buf, size_t size)
{
	unsigned char* scratch = xmalloc(size);
	unsigned char* c = buf + size;
	unsigned char* p;
	const unsigned char* end;
	unsigned char* alg;
	size_t alg_len;
	size_t len = 0;
	size_t l;
	int ret;

	/* The AlgorithmIdentifier is the public key's */
	if((ret = mbedtls_pk_write_pubkey_der(key, scratch, size)) < 0)
	{
		goto exit;
	}
	p = scratch + size - ret;
	end = scratch + size;
	if(mbedtls_asn1_get_tag(&p, end, &l, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
	{
		ret = MBEDTLS_ERR_ASN1_INVALID_DATA;
		goto exit;
	}
	alg = p;
	if(mbedtls_asn1_get_tag(&p, end, &l, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
	{
		ret = MBEDTLS_ERR_ASN1_INVALID_DATA;
		goto exit;
	}
	alg_len = (size_t)(p + l - alg);
	if(alg_len > size)
	{
		ret = MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
		goto exit;
	}
	memmove(scratch, alg, alg_len);
	alg = scratch;

	/* The traditional key goes in the OCTET STRING; for EC, less its [0] parameters */
	if((ret = mbedtls_pk_write_key_der(key, scratch + alg_len, size - alg_len)) < 0)
	{
		goto exit;
	}
	p = scratch + size - ret;
	end = scratch + size;
	if(mbedtls_pk_get_type(key) == MBEDTLS_PK_ECKEY)
	{
		unsigned char* fields[4];
		size_t field_len[4];
		int n = 0;
		if(mbedtls_asn1_get_tag(&p, end, &l, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
		{
			ret = MBEDTLS_ERR_ASN1_INVALID_DATA;
			goto exit;
		}
		while(p < end && n < 4)
		{
			unsigned char* start = p;
			p++;
			if(mbedtls_asn1_get_len(&p, end, &l) != 0)
			{
				ret = MBEDTLS_ERR_ASN1_INVALID_DATA;
				goto exit;
			}
			p += l;
			if(*start != (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0))
			{
				fields[n] = start;
				field_len[n++] = (size_t)(p - start);
			}
		}
		while(n > 0)
		{
			n--;
			MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_raw_buffer(&c, buf, fields[n], field_len[n]));
		}
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	}
	else
	{
		MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_raw_buffer(&c, buf, p, (size_t)(end - p)));
	}
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_OCTET_STRING));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_raw_buffer(&c, buf, alg, alg_len));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_int(&c, buf, 0));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_len(&c, buf, len));
	MBEDTLS_ASN1_CHK_CLEANUP_ADD(len, mbedtls_asn1_write_tag(&c, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	ret = (int)len;

cleanup:
exit:
	mbedtls_platform_zeroize(scratch, size);
	free(scratch);
	return ret;
}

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

FILE* clu_fopen_out(const char* path, int private)
{
	int fd;
	FILE* f;

	if(!private)
	{
		return fopen(path, "wb");
	}
	/* As openssl: a new file is owner-only; an existing one keeps its mode */
	if((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) < 0)
	{
		return NULL;
	}
	if((f = fdopen(fd, "wb")) == NULL)
	{
		int err = errno;
		close(fd);
		errno = err;
	}
	return f;
}

static FILE* open_output(const char* path, int private)
{
	FILE* f = (path == NULL ? stdout : clu_fopen_out(path, private));

	if(f == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Could not open %s for writing: %s\n", path, strerror(errno));
	}
	return f;
}

FILE* clu_open_output(const char* path)
{
	return open_output(path, 0);
}

FILE* clu_open_output_private(const char* path)
{
	return open_output(path, 1);
}

int clu_write_der_to(FILE* f, const char* path, int format, const char* label, const unsigned char* der, size_t len)
{
	const unsigned char* data = der;
	size_t n = len;
	char* pem = NULL;
	int ret = 0;

	if(format == FORMAT_PEM)
	{
		if((ret = clu_pem_encode(label, der, len, &pem)) != 0)
		{
			clu_err(ret, "PEM encoding");
			if(path != NULL)
			{
				fclose(f);
			}
			return ret;
		}
		data = (const unsigned char*)pem;
		n = strlen(pem);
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

int clu_write_der_blob(const char* path, int format, const char* label, const unsigned char* der, size_t len)
{
	FILE* f = clu_open_output(path);

	if(f == NULL)
	{
		return -1;
	}
	return clu_write_der_to(f, path, format, label, der, len);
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
			int r = (parser->unknown != NULL ? parser->unknown(parser->unknown_ctx, arg, NULL) : -1);
			if(r == 0)
			{
				continue;
			}
			if(r > 0)
			{
				fprintf(stderr, "%s: Use -help for summary.\n", parser->prog);
				return CLU_OPTS_ERROR;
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

/* The ciphers a private key can be written with (mbedtls's PKCS#8 reader knows them too) */
static const struct { const char* name; const char* alias; mbedtls_cipher_type_t type; const char* oid; size_t oid_len; } key_ciphers[] = {
	{ "aes-128-cbc",  "aes128", MBEDTLS_CIPHER_AES_128_CBC,  MBEDTLS_OID_AES_128_CBC,  MBEDTLS_OID_SIZE(MBEDTLS_OID_AES_128_CBC) },
	{ "aes-192-cbc",  "aes192", MBEDTLS_CIPHER_AES_192_CBC,  MBEDTLS_OID_AES_192_CBC,  MBEDTLS_OID_SIZE(MBEDTLS_OID_AES_192_CBC) },
	{ "aes-256-cbc",  "aes256", MBEDTLS_CIPHER_AES_256_CBC,  MBEDTLS_OID_AES_256_CBC,  MBEDTLS_OID_SIZE(MBEDTLS_OID_AES_256_CBC) },
	{ "des-ede3-cbc", "des3",   MBEDTLS_CIPHER_DES_EDE3_CBC, MBEDTLS_OID_DES_EDE3_CBC, MBEDTLS_OID_SIZE(MBEDTLS_OID_DES_EDE3_CBC) },
};
#define N_KEY_CIPHERS (sizeof(key_ciphers) / sizeof(key_ciphers[0]))

/* openssl cipher names that mbedtls's cipher table doesn't spell the same way */
static const char* const other_ciphers[] = {
	"des", "des-cbc", "des-ede", "des-ede-cbc", "des-ede3", "desx", "desx-cbc", "bf", "bf-cbc", "cast", "cast5-cbc",
	"idea", "idea-cbc", "rc2", "rc2-cbc", "rc4", "seed", "seed-cbc", "sm4", "sm4-cbc",
	"camellia128", "camellia192", "camellia256", "aria128", "aria192", "aria256", NULL
};

int clu_opt_key_cipher(void* ctx, const char* name, const char* value)
{
	clu_key_cipher* c = ctx;
	const char* n = name + 1;
	char upper[64];
	const mbedtls_cipher_info_t* info = NULL;
	(void)value;

	if(c->opt != NULL)
	{
		fprintf(stderr, "%s: Multiple cipher or unknown options: %s and %s\n", c->prog, c->opt, name);
		return 1;
	}
	for(size_t i = 0; i < N_KEY_CIPHERS; i++)
	{
		if(strcasecmp(n, key_ciphers[i].name) == 0 || strcasecmp(n, key_ciphers[i].alias) == 0)
		{
			c->opt = name;
			c->type = key_ciphers[i].type;
			return 0;
		}
	}
	/* too long to be any cipher's name: refused as unknown below */
	upper[0] = '\0';
	if(strlen(n) < sizeof(upper))
	{
		snprintf(upper, sizeof(upper), "%s", n);
		clu_str_upper(upper);
		info = mbedtls_cipher_info_from_string(upper);
	}
	/* strstr on the uppercased copy: musl has no strcasestr without _GNU_SOURCE */
	if((info != NULL && (mbedtls_cipher_info_get_mode(info) == MBEDTLS_MODE_GCM ||
		mbedtls_cipher_info_get_mode(info) == MBEDTLS_MODE_CCM || mbedtls_cipher_info_get_mode(info) == MBEDTLS_MODE_CHACHAPOLY)) ||
		strstr(upper, "-GCM") != NULL || strstr(upper, "-CCM") != NULL || strstr(upper, "-OCB") != NULL ||
		strstr(upper, "-SIV") != NULL || strstr(upper, "POLY1305") != NULL)
	{
		fprintf(stderr, "%s: AEAD ciphers not supported\n", c->prog);
		return 1;
	}
	int known = (info != NULL);
	for(size_t i = 0; !known && other_ciphers[i] != NULL; i++)
	{
		known = (strcasecmp(n, other_ciphers[i]) == 0);
	}
	if(known)
	{
		fprintf(stderr, "%s: Cipher %s is not supported for a private key: use aes128, aes192, aes256 or des3\n", c->prog, n);
		return 1;
	}
	fprintf(stderr, "%s: Unknown option or cipher: %s\n", c->prog, n);
	return 1;
}

#define CLU_PBKDF2_ITER	2048
#define CLU_PBKDF2_SALT	16

#define CLU_ASN1_CHK(f) do { if((ret = (f)) < 0) goto exit; len += (size_t)ret; } while(0)

int clu_pk_write_pkcs8_enc_der(const mbedtls_pk_context* key, mbedtls_cipher_type_t cipher, const char* pass,
	clu_rng* rng, unsigned char* buf, size_t size)
{
	const mbedtls_cipher_info_t* info = mbedtls_cipher_info_from_type(cipher);
	unsigned char* plain_buf = xmalloc(size);
	unsigned char* enc = xmalloc(size);
	unsigned char salt[CLU_PBKDF2_SALT];
	unsigned char iv[16];
	unsigned char dk[32];
	mbedtls_cipher_context_t ctx;
	unsigned char* p = buf + size;
	size_t key_len, iv_len, enc_len = 0, len = 0, kdf_len, enc_alg_len;
	const char* oid = NULL;
	size_t oid_len = 0;
	int plain_len = 0;
	int ret;

	mbedtls_cipher_init(&ctx);
	for(size_t i = 0; i < N_KEY_CIPHERS; i++)
	{
		if(key_ciphers[i].type == cipher)
		{
			oid = key_ciphers[i].oid;
			oid_len = key_ciphers[i].oid_len;
		}
	}
	if(info == NULL || oid == NULL)
	{
		ret = MBEDTLS_ERR_CIPHER_FEATURE_UNAVAILABLE;
		goto exit;
	}
	key_len = mbedtls_cipher_info_get_key_bitlen(info) / 8;
	iv_len = mbedtls_cipher_info_get_iv_size(info);
	if(key_len > sizeof(dk) || iv_len > sizeof(iv) || size < 64)
	{
		ret = MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA;
		goto exit;
	}

	/* The plain PKCS#8, encrypted as openssl 3: PBES2, PBKDF2 with hmacWithSHA256 */
	if((plain_len = clu_pk_write_pkcs8_der(key, plain_buf, size - 32)) < 0)
	{
		ret = plain_len;
		goto exit;
	}
	if((ret = mbedtls_ctr_drbg_random(&rng->ctr_drbg, salt, sizeof(salt))) != 0 ||
		(ret = mbedtls_ctr_drbg_random(&rng->ctr_drbg, iv, iv_len)) != 0 ||
		(ret = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char*)pass, strlen(pass),
			salt, sizeof(salt), CLU_PBKDF2_ITER, (uint32_t)key_len, dk)) != 0 ||
		(ret = mbedtls_cipher_setup(&ctx, info)) != 0 ||
		(ret = mbedtls_cipher_setkey(&ctx, dk, (int)(key_len * 8), MBEDTLS_ENCRYPT)) != 0 ||
		(ret = mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_PKCS7)) != 0 ||
		(ret = mbedtls_cipher_crypt(&ctx, iv, iv_len, plain_buf + (size - 32) - plain_len, (size_t)plain_len, enc, &enc_len)) != 0)
	{
		goto exit;
	}

	/* EncryptedPrivateKeyInfo, written backwards */
	CLU_ASN1_CHK(mbedtls_asn1_write_octet_string(&p, buf, enc, enc_len));
	/* encryptionScheme */
	enc_alg_len = len;
	CLU_ASN1_CHK(mbedtls_asn1_write_octet_string(&p, buf, iv, iv_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_oid(&p, buf, oid, oid_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len - enc_alg_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	/* keyDerivationFunc */
	kdf_len = len;
	CLU_ASN1_CHK(mbedtls_asn1_write_algorithm_identifier(&p, buf, MBEDTLS_OID_HMAC_SHA256, MBEDTLS_OID_SIZE(MBEDTLS_OID_HMAC_SHA256), 0));
	CLU_ASN1_CHK(mbedtls_asn1_write_int(&p, buf, CLU_PBKDF2_ITER));
	CLU_ASN1_CHK(mbedtls_asn1_write_octet_string(&p, buf, salt, sizeof(salt)));
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len - kdf_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	CLU_ASN1_CHK(mbedtls_asn1_write_oid(&p, buf, MBEDTLS_OID_PKCS5_PBKDF2, MBEDTLS_OID_SIZE(MBEDTLS_OID_PKCS5_PBKDF2)));
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len - kdf_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	/* PBES2-params, then the algorithm */
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len - enc_alg_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	CLU_ASN1_CHK(mbedtls_asn1_write_oid(&p, buf, MBEDTLS_OID_PKCS5_PBES2, MBEDTLS_OID_SIZE(MBEDTLS_OID_PKCS5_PBES2)));
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len - enc_alg_len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	CLU_ASN1_CHK(mbedtls_asn1_write_len(&p, buf, len));
	CLU_ASN1_CHK(mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
	ret = (int)len;

exit:
	mbedtls_platform_zeroize(plain_buf, size);
	mbedtls_platform_zeroize(dk, sizeof(dk));
	mbedtls_cipher_free(&ctx);
	free(plain_buf);
	free(enc);
	return ret;
}

int clu_der_pkcs8_enc(void* obj, unsigned char* buf, size_t size, clu_rng* rng)
{
	const clu_pk_enc* e = obj;
	return clu_pk_write_pkcs8_enc_der(e->key, e->cipher, e->pass, rng, buf, size);
}
