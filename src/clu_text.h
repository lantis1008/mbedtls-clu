/* clu_text -	certificates printed in openssl's -text layout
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

#ifndef MBEDTLSCLU_TEXT
#define MBEDTLSCLU_TEXT

#include <stdio.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "mbedtls/x509_crl.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecp.h"
#include "clu_name.h"

/* -certopt flags, openssl's X509_FLAG_* and X509V3_EXT_* values */
#define CLU_CERTOPT_NO_HEADER		0x0001UL
#define CLU_CERTOPT_NO_VERSION		0x0002UL
#define CLU_CERTOPT_NO_SERIAL		0x0004UL
#define CLU_CERTOPT_NO_SIGNAME		0x0008UL
#define CLU_CERTOPT_NO_ISSUER		0x0010UL
#define CLU_CERTOPT_NO_VALIDITY		0x0020UL
#define CLU_CERTOPT_NO_SUBJECT		0x0040UL
#define CLU_CERTOPT_NO_PUBKEY		0x0080UL
#define CLU_CERTOPT_NO_EXTENSIONS	0x0100UL
#define CLU_CERTOPT_NO_SIGDUMP		0x0200UL
#define CLU_CERTOPT_NO_AUX			0x0400UL
#define CLU_CERTOPT_NO_ATTRIBUTES	0x0800UL
#define CLU_CERTOPT_EXT_MASK		0xF0000UL
#define CLU_CERTOPT_EXT_ERROR		0x10000UL
#define CLU_CERTOPT_EXT_PARSE		0x20000UL
#define CLU_CERTOPT_EXT_DUMP		0x30000UL

/* CLU_OPT_FN_ARG handler for -certopt; target is an unsigned long of CLU_CERTOPT_* flags */
int clu_opt_certopt(void* ctx, const char* name, const char* value);

/* Print crt as openssl's X509_print_ex, names per opt, sections per certopt flags. Returns 0, or -1 if out failed */
int clu_crt_print_text(FILE* out, const mbedtls_x509_crt* crt, const clu_nameopt* opt, unsigned long certopt);

/* Print a request as openssl's X509_REQ_print_ex, with the same flags (-reqopt). Returns 0, or -1 if out failed */
int clu_csr_print_text(FILE* out, const mbedtls_x509_csr* csr, const clu_nameopt* opt, unsigned long reqopt);

/* CLU_OPT_FN_ARG handler for -dateopt: target is an int, set for iso_8601 */
int clu_opt_dateopt(void* ctx, const char* name, const char* value);

/*
 * "<digest> Fingerprint=AA:BB..." of der (SHA1 if digest is NULL), the digest named as given, or
 * if canonical as openssl's EVP_MD_get0_name (SHA2-256), as crl prints it. 0, or -1 (logged)
 */
int clu_print_fingerprint(FILE* out, const char* prog, const unsigned char* der, size_t len, const char* digest, int canonical);

/* Print a key as openssl's pkey -text (priv) or -text_pub. Returns 0, or -1 if it can't be printed */
int clu_pk_print_text(FILE* out, const mbedtls_pk_context* key, int priv);

/* Print a named curve's parameters as openssl's ecparam -text */
int clu_ec_params_print_text(FILE* out, mbedtls_ecp_group_id id);

/* Print a CRL as openssl's X509_CRL_print_ex. Returns 0, or -1 if out failed */
int clu_crl_print_text(FILE* out, const mbedtls_x509_crl* crl, const clu_nameopt* opt);

/* A time as openssl's ASN1_TIME_print_ex: "Jan  2 03:04:05 2027 GMT", or "2027-01-02 03:04:05Z" if iso */
void clu_time_text(char* buf, size_t size, const mbedtls_x509_time* t, int iso);

/* A serial as openssl's i2a_ASN1_INTEGER (uppercase hex, "-" if negative); free it */
char* clu_serial_hex(const mbedtls_x509_buf* serial);

#endif
