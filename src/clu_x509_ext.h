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
#include "clu_conf.h"

/* Where extension values come from: override (e.g. -extfile) first, then section of conf */
typedef struct clu_ext_source {
	const clu_conf* conf;
	const char* section;
	const clu_conf* override;
	const char* override_section;
	const mbedtls_x509_crt* issuer_crt;	/* the issuing CA's certificate, or NULL when self-signed */
} clu_ext_source;

/* Non-zero if any supported extension is configured */
int clu_x509_has_extensions(const clu_ext_source* src);

/*
 * Add the configured extensions to crt, in the section's order, then openssl's
 * default subjectKeyIdentifier and (unless self-signed) authorityKeyIdentifier
 * if the section doesn't name them. The keys, issuer name and serial must
 * already be set. Logs and returns an mbedtls error code on failure.
 */
int clu_x509_add_extensions(mbedtls_x509write_cert* crt, const clu_ext_source* src);

#endif
