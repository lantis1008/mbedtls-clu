/* clu_x509_ext -	X.509v3 certificate extensions from config sections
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

#ifndef MBEDTLSCLU_X509_EXT
#define MBEDTLSCLU_X509_EXT

#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "mbedtls/x509_crl.h"
#include "clu_conf.h"
#include "x509write_crl.h"

/* copy_extensions: none, copy (those the certificate lacks) or copyall (replacing its own) */
#define CLU_EXT_COPY_NONE	0
#define CLU_EXT_COPY_ADD	1
#define CLU_EXT_COPY_ALL	2

/* Where extensions come from; zero the fields not used */
typedef struct clu_ext_source {
	const clu_conf* conf;
	const char* section;
	const clu_conf* override;			/* e.g. -extfile: replaces section of conf */
	const char* override_section;
	const mbedtls_x509_crt* issuer_crt;	/* the issuing CA's certificate, or NULL when self-signed */
	const clu_conf* addext;				/* req -addext, its default section: after the section */
	const mbedtls_x509_csr* request;	/* ca: the request to copy extensions from */
	int copy;							/* CLU_EXT_COPY_* */
	int no_default_key_ids;				/* req -x509v1: no default SKI/AKI */
} clu_ext_source;

/*
 * Load a request, PEM or DER, accepting critical extensions that mbedtls can't
 * parse in a request (such as basicConstraints), as openssl does. Returns an
 * mbedtls error code
 */
int clu_csr_parse_file(mbedtls_x509_csr* csr, const char* path);
int clu_csr_parse_der(mbedtls_x509_csr* csr, const unsigned char* der, size_t len);

/* 0 if the request's signature verifies with its own key, else an mbedtls error code */
int clu_csr_verify(const mbedtls_x509_csr* csr);

/* 0 if the CRL's signature verifies with key, else an mbedtls error code */
int clu_crl_verify(const mbedtls_x509_crl* crl, const mbedtls_pk_context* key);

/* copy_extensions value to CLU_EXT_COPY_* (NULL is none). Logs and returns -1 if invalid */
int clu_ext_copy_parse(const char* value, int* copy);

/* Non-zero if any supported extension is configured, or given with -addext */
int clu_x509_has_extensions(const clu_ext_source* src);

/*
 * Add the configured extensions to crt, in the section's order, then -addext's,
 * the request's (copy), and openssl's default subjectKeyIdentifier and (unless
 * self-signed) authorityKeyIdentifier if none of those name them. The keys,
 * issuer name and serial must already be set. Logs and returns an mbedtls
 * error code on failure.
 */
int clu_x509_add_extensions(mbedtls_x509write_cert* crt, const clu_ext_source* src);

/* A request's extensions: the section's, then -addext's; no defaults. The key must be set */
int clu_x509_add_csr_extensions(mbedtls_x509write_csr* csr, const clu_ext_source* src);

/* A CRL's extensions (ca crl_extensions): the section's; no defaults. issuer_crt must be set */
int clu_x509_add_crl_extensions(clu_x509write_crl* crl, const clu_ext_source* src);

#endif
