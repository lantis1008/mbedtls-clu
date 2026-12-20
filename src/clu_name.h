/* clu_name -	X.509 names printed as openssl does (-nameopt, X509_NAME_oneline)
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

#ifndef MBEDTLSCLU_NAME
#define MBEDTLSCLU_NAME

#include <stdio.h>
#include "mbedtls/x509.h"

/* -nameopt state for an option table: flags accumulate over repeated options, as in openssl */
typedef struct clu_nameopt {
	unsigned long flags;
	int set;
} clu_nameopt;

/* CLU_OPT_FN_ARG handler for -nameopt; target is a clu_nameopt, zero-initialised */
int clu_opt_nameopt(void* ctx, const char* name, const char* value);

/* Print "<title><name>\n" as openssl's print_name, with the -nameopt given (or openssl's default) */
int clu_name_print(FILE* out, const char* title, const mbedtls_x509_name* name, const clu_nameopt* opt);

/*
 * The name as openssl's X509_NAME_print_ex, for text dumps (Issuer:, Subject:): no newline,
 * indent after each line break of a multi-line form (newly allocated)
 */
char* clu_name_text(const mbedtls_x509_name* name, int indent, const clu_nameopt* opt);

/* Non-zero if opt prints a name over several lines */
int clu_nameopt_multiline(const clu_nameopt* opt);

/* Non-zero if opt is openssl's compat form */
int clu_nameopt_compat(const clu_nameopt* opt);

/* An attribute by openssl's short or long name (case-sensitive): its DER OID and the string type openssl writes. 0, or -1 if unknown */
int clu_name_attr_find(const char* name, const unsigned char** oid, size_t* oid_len, int* tag);

/* Checks a value against openssl's limits for the attribute: its character set and size. 0, or -1 with a reason in err */
int clu_name_attr_check(const char* name, const char* value, char* err, size_t err_size);

/* The name as openssl's X509_NAME_oneline: /C=GB/O=Org/CN=a+UID=b (newly allocated) */
char* clu_name_oneline(const mbedtls_x509_name* name);

#endif
