/* x509_create -	Writers copied from mbedtls library/x509_create.c
 *
 *  X.509 base functions for creating certificates / CSRs
 *
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 *
 * Repurposed for mbedtls-clu by Michael Gray <support@lantisproject.com>
 *
 */

#ifndef MBEDTLSCLU_X509_CREATE
#define MBEDTLSCLU_X509_CREATE

#include "mbedtls/x509.h"
#include "mbedtls/asn1.h"
#include "mbedtls/pk.h"

/* Store an extension; the first value byte holds the critical flag */
int clu_x509_set_extension(mbedtls_asn1_named_data **head, const char *oid, size_t oid_len,
                           int critical, const unsigned char *val, size_t val_len);
int clu_x509_write_extensions(unsigned char **p, unsigned char *start,
                              mbedtls_asn1_named_data *first);
int clu_x509_write_names(unsigned char **p, unsigned char *start,
                         mbedtls_asn1_named_data *first);
int clu_x509_write_sig(unsigned char **p, unsigned char *start,
                       const char *oid, size_t oid_len,
                       unsigned char *sig, size_t size,
                       mbedtls_pk_type_t pk_alg);

#endif
