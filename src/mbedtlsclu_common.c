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

int read_config_file(const char* conffile, char*** contents, unsigned long* lines)
{
	int ret = 0;
	char** filecontents = NULL;
	unsigned long lines_read = 0;
	
	filecontents = clu_read_lines(conffile, &lines_read);
	
	if(filecontents == NULL)
	{
		ret = -1;
		return ret;
	}
	
	*contents = filecontents;
	*lines = lines_read;
	
	return ret;
}

int locate_tag(char** haystack, unsigned long haystack_size, char* needle, int* needleLoc, int* endNeedleLoc)
{
	int ret = -1;
	int local_needleLoc = -1;
	int local_endNeedleLoc = -1;
	
	for(unsigned long i = 0; i < haystack_size; i++)
	{
		char* line = haystack[i];
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"locate_tag: line: %s\n", line);
		if(line[0] == '[' && local_needleLoc == -1)
		{
			// We have a tag, interrogate
			mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"locate_tag: potential tag found\n");
			unsigned long num_line_pieces;
			char* separators = "[]#";
			char** line_pieces = clu_split(line, separators, 1, &num_line_pieces);
			
			if(num_line_pieces == 1)
			{
				// cleanup potential tag
				mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"locate_tag: potential tag: %s\n", line_pieces[0]);
				char* trimmed = clu_trim(line_pieces[0]);
				mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"locate_tag: trimmed potential tag: %s\n", trimmed);
				if(strcmp(trimmed,needle) == 0)
				{
					// Found our needle
					local_needleLoc = i;
					//return local_needleLoc;
					*needleLoc = local_needleLoc;
				}
			}
			
			clu_strv_free(line_pieces);
		}
		else if(line[0] == '[')
		{
			local_endNeedleLoc = i;
			//return local_needleLoc;
			*endNeedleLoc = local_endNeedleLoc;
			return 0;
		}
	}
	if(local_needleLoc > -1)
	{
		// We reached the end of the file without finding another tag
		// Set the last line as the end
		local_endNeedleLoc = haystack_size - 1;
		//return local_needleLoc;
		*endNeedleLoc = local_endNeedleLoc;
		return 0;
	}
	
	return ret;
}

/*
 * When parsing the config file, sometimes options may be specified twice. Setting the last input to TRUE 
 * continues searching the file and takes the last value if it appears more than once.
 * FALSE returns immediately after locating the first instance.
 */
int locate_value(char** haystack, int startline, int endline, char* needle, char** value, int keepsearching)
{
	int ret = -1;
	
	for(int i = startline; i <= endline; i++)
	{
		char* line = haystack[i];
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"locate_value: line: %s\n", line);
		unsigned long num_line_pieces;
		char* separators = "=#";
		char** line_pieces = clu_split(line, separators, 2, &num_line_pieces);
		
		if(num_line_pieces == 2)
		{
			char* trimmed = clu_trim(line_pieces[0]);
			if(strcmp(trimmed,needle) == 0)
			{
				// Found our tag, copy out the value
				char* trimmed = clu_trim(line_pieces[1]);
				// Strip quotes which may be added by easyrsa expand_ssl_config()
				char* stripped = clu_replace(trimmed,"\"","");
				if(*value != NULL)
				{
					// We already found a previous value, free it first
					free(*value);
				}
				*value = xstrdup(stripped);
				ret = 0;
				if(!keepsearching)
				{
					clu_strv_free(line_pieces);
					return ret;
				}
			}
		}
		
		clu_strv_free(line_pieces);
	}
	
	return ret;
}

int parse_x509_extensions(char** contents, int start_line, int end_line, int reqtype, void* void_params)
{
	int ret = 0;
	
	if(reqtype == REQ_TYPE_CSR)
	{
		conf_req_csr_parameters* req_params = void_params;
		
		ret = locate_value(contents, start_line, end_line, "subjectKeyIdentifier", &(req_params->subject_key_identifier),1);
		ret = locate_value(contents, start_line, end_line, "authorityKeyIdentifier", &(req_params->authority_key_identifier),1);
		ret = locate_value(contents, start_line, end_line, "basicConstraints", &(req_params->basic_contraints),1);
		ret = locate_value(contents, start_line, end_line, "keyUsage", &(req_params->key_usage),1);
		ret = locate_value(contents, start_line, end_line, "extendedKeyUsage", &(req_params->extended_key_usage),1);
		ret = locate_value(contents, start_line, end_line, "nsCertType", &(req_params->ns_cert_type),1);
	}
	else if(reqtype == REQ_TYPE_CRT || reqtype == REQ_TYPE_EXTFILE)
	{
		conf_req_crt_parameters* ca_params = void_params;
		
		ret = locate_value(contents, start_line, end_line, "subjectKeyIdentifier", &(ca_params->subject_key_identifier),1);
		ret = locate_value(contents, start_line, end_line, "authorityKeyIdentifier", &(ca_params->authority_key_identifier),1);
		ret = locate_value(contents, start_line, end_line, "basicConstraints", &(ca_params->basic_contraints),1);
		ret = locate_value(contents, start_line, end_line, "keyUsage", &(ca_params->key_usage),1);
		ret = locate_value(contents, start_line, end_line, "extendedKeyUsage", &(ca_params->extended_key_usage),1);
		ret = locate_value(contents, start_line, end_line, "nsCertType", &(ca_params->ns_cert_type),1);
	}
	
	return ret;
}

int parse_config_file(const char* conffile, int reqtype, void* void_params)
{
	int ret = 0;
	char** contents = NULL;
	unsigned long lines = 0;
	
	if(conffile == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_NOTICE,"No config file provided. Skipping.\n");
		return ret;
	}
	
	if((ret = read_config_file(conffile, &contents, &lines)) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"Failed to read config file\n");
		return ret;
	}
	
#ifdef DEBUG
	// print the config file
	for(unsigned long i = 0; i < lines; i++)
	{
		char* line = contents[i];
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"config_line %lu: %s\n",i, line);
	}
#endif
	
	if(reqtype == REQ_TYPE_CSR && void_params != NULL)
	{
		conf_req_csr_parameters* req_params = void_params;
		// We need to hunt the "[ req ]" tag
		int req_start_line = 0;
		int req_end_line = 0;
		if((ret = locate_tag(contents, lines, "req", &req_start_line, &req_end_line)) < 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ req ] not found in config file\n");
			clu_strv_free(contents);
			ret = 0;
			return ret;
		}

		ret = locate_value(contents, req_start_line, req_end_line, "default_keyfile", &(req_params->default_keyfile),1);
		ret = locate_value(contents, req_start_line, req_end_line, "default_md", &(req_params->default_md),1);
		ret = locate_value(contents, req_start_line, req_end_line, "distinguished_name", &(req_params->distinguished_name_tag),1);
		ret = locate_value(contents, req_start_line, req_end_line, "x509_extensions", &(req_params->x509_extensions_tag),1);
		
		ret = 0;
		if(req_params->distinguished_name_tag != NULL)
		{
			// We found a distinguished name tag to try and hunt
			int dnt_start_line = 0;
			int dnt_end_line = 0;
			if((ret = locate_tag(contents, lines, req_params->distinguished_name_tag, &dnt_start_line, &dnt_end_line)) < 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n",req_params->distinguished_name_tag);
				ret = 0;
			}
			else
			{
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "countryName_default", &(req_params->default_country),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "stateOrProvinceName_default", &(req_params->default_state),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "localityName_default", &(req_params->default_locality),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "0.organizationName_default", &(req_params->default_org),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "organizationalUnitName_default", &(req_params->default_orgunit),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "commonName_default", &(req_params->default_commonname),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "emailAddress_default", &(req_params->default_email),1);
				ret = locate_value(contents, dnt_start_line, dnt_end_line, "serialNumber_default", &(req_params->default_serial),1);
				
				ret = 0;
			}
		}
		if(req_params->x509_extensions_tag != NULL)
		{
			// We found a x509 extensions tag to try and hunt
			int xet_start_line = 0;
			int xet_end_line = 0;
			if((ret = locate_tag(contents, lines, req_params->x509_extensions_tag, &xet_start_line, &xet_end_line)) < 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n",req_params->x509_extensions_tag);
				ret = 0;
			}
			else
			{
				ret = parse_x509_extensions(contents, xet_start_line, xet_end_line, reqtype, (void*)req_params);
				
				ret = 0;
			}
		}
	}
	else if(reqtype == REQ_TYPE_CRT && void_params != NULL)
	{
		conf_req_crt_parameters* ca_params = void_params;
		// We need to hunt the "[ ca ]" tag
		int ca_start_line = 0;
		int ca_end_line = 0;
		
		if((ret = locate_tag(contents, lines, "ca", &ca_start_line, &ca_end_line)) < 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ ca ] not found in config file\n");
			clu_strv_free(contents);
			ret = 0;
			return ret;
		}
		
		ret = locate_value(contents, ca_start_line, ca_end_line, "default_ca", &(ca_params->default_ca_tag),1);
		
		ret = 0;
		if(ca_params->default_ca_tag != NULL)
		{
			// We found a default ca tag to try and hunt
			int dca_start_line = 0;
			int dca_end_line = 0;
			if((ret = locate_tag(contents, lines, ca_params->default_ca_tag, &dca_start_line, &dca_end_line)) < 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n",ca_params->default_ca_tag);
				ret = 0;
			}
			else
			{
				ret = locate_value(contents, dca_start_line, dca_end_line, "dir", &(ca_params->pki_dir),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "certs", &(ca_params->certs_dir),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "crl_dir", &(ca_params->crl_dir),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "database", &(ca_params->database),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "new_certs_dir", &(ca_params->new_certs_dir),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "certificate", &(ca_params->certificate),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "serial", &(ca_params->serial),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "crl", &(ca_params->crl),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "private_key", &(ca_params->private_key),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "x509_extensions", &(ca_params->x509_extensions_tag),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "crl_extensions", &(ca_params->crl_extensions_tag),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "default_days", &(ca_params->default_days),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "default_crl_days", &(ca_params->default_crl_days),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "default_md", &(ca_params->default_md),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "preserve", &(ca_params->preserve),1);
				ret = locate_value(contents, dca_start_line, dca_end_line, "unique_subject", &(ca_params->unique_subject),1);
				
				ret = locate_value(contents, dca_start_line, dca_end_line, "policy", &(ca_params->policy_tag),1); // Don't chase
				
				ret = 0;
				
				if(ca_params->x509_extensions_tag != NULL)
				{
					// We found a x509 extensions tag to try and hunt
					int xet_start_line = 0;
					int xet_end_line = 0;
					if((ret = locate_tag(contents, lines, ca_params->x509_extensions_tag, &xet_start_line, &xet_end_line)) < 0)
					{
						mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n",ca_params->x509_extensions_tag);
						ret = 0;
					}
					else
					{
						ret = parse_x509_extensions(contents, xet_start_line, xet_end_line, reqtype, (void*)ca_params);
						
						ret = 0;
					}
				}
				
				if(ca_params->crl_extensions_tag != NULL)
				{
					// We found a CRL extensions tag to try and hunt
					int cet_start_line = 0;
					int cet_end_line = 0;
					if((ret = locate_tag(contents, lines, ca_params->crl_extensions_tag, &cet_start_line, &cet_end_line)) < 0)
					{
						mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ %s ] not found in config file\n",ca_params->crl_extensions_tag);
						ret = 0;
					}
					else
					{
						ret = parse_x509_extensions(contents, cet_start_line, cet_end_line, reqtype, (void*)ca_params);
						
						ret = 0;
					}
				}
			}
		}
	}
	else if(reqtype == REQ_TYPE_EXTFILE && void_params != NULL)
	{
		// The extension file should not contain any tags, just key=value pairs
		// So search the entire file 0..length
		conf_req_crt_parameters* ca_params = void_params;
		ret = parse_x509_extensions(contents, 0, lines, reqtype, (void*)ca_params);
		
		ret = 0;
	}
	
	clu_strv_free(contents);
	return ret;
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
