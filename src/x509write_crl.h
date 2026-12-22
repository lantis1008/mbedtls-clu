/* x509write_crl -	CRL Writing Functions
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

#ifndef MBEDTLSCLU_X509WRITE_CRL_H
#define MBEDTLSCLU_X509WRITE_CRL_H

#include <mbedtls/build_info.h>

#include "mbedtls/platform.h"

#include "mbedtls/bignum.h"
#include "mbedtls/error.h"
#include "mbedtls/oid.h"
#include "mbedtls/pem.h"
#include "mbedtls/sha1.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_crl.h"
#include "mbedtls/asn1write.h"

#include "x509_create.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <unistd.h>

#include "util.h"

#define CLU_X509_CRL_VERSION_1	0
#define CLU_X509_CRL_VERSION_2	1

/* id-ce-cRLReasons, 2.5.29.21 */
#define CLU_OID_CRL_REASON		"\x55\x1D\x15"

#define PEM_BEGIN_CRL           "-----BEGIN X509 CRL-----\n"
#define PEM_END_CRL             "-----END X509 CRL-----\n"


typedef struct clu_x509write_crl_revoked_cert {
	/*unsigned char serial[MBEDTLS_X509_RFC5280_MAX_SERIAL_LEN];*/
	mbedtls_mpi serial;
	char revocation_time[MBEDTLS_X509_RFC5280_UTC_TIME_LEN + 1];
	int reason;	/* CRLReason code, or -1 for none */
	
	struct clu_x509write_crl_revoked_cert* next;
}
clu_x509write_crl_revoked_cert;
/**
 * Container for writing a certificate revocation list (CRL)
 */
typedef struct clu_x509write_crl {
    int version;
	mbedtls_md_type_t md_alg;
	mbedtls_asn1_named_data *issuer;
	mbedtls_pk_context *issuer_key;
	char this_update[MBEDTLS_X509_RFC5280_UTC_TIME_LEN + 1];
    char next_update[MBEDTLS_X509_RFC5280_UTC_TIME_LEN + 1];
	clu_x509write_crl_revoked_cert *revoked_certificates;
    mbedtls_asn1_named_data *extensions;
}
clu_x509write_crl;

void clu_x509write_crl_init(clu_x509write_crl *ctx);
void clu_asn1_free_crl_revoked_cert_list(clu_x509write_crl_revoked_cert **head);
void clu_x509write_crl_free(clu_x509write_crl *ctx);
void clu_x509write_crl_set_version(clu_x509write_crl *ctx,
                                       int version);
int clu_x509write_crl_set_validity(clu_x509write_crl *ctx,
                                       const char *this_update,
                                       const char *next_update);
void clu_x509write_crl_set_issuer_key(clu_x509write_crl *ctx,
                                          mbedtls_pk_context *key);
void clu_x509write_crl_set_md_alg(clu_x509write_crl *ctx,
                                      mbedtls_md_type_t md_alg);
int clu_x509write_crl_set_extension(clu_x509write_crl *ctx,
                                        const char *oid, size_t oid_len,
                                        int critical,
                                        const unsigned char *val, size_t val_len);

/*
   CertificateList  ::=  SEQUENCE  {
        tbsCertList          TBSCertList,
        signatureAlgorithm   AlgorithmIdentifier,
        signatureValue       BIT STRING  }

   TBSCertList  ::=  SEQUENCE  {
        version                 Version OPTIONAL,
                                     -- if present, MUST be v2
        signature               AlgorithmIdentifier,
        issuer                  Name,
        thisUpdate              Time,
        nextUpdate              Time OPTIONAL,
        revokedCertificates     SEQUENCE OF SEQUENCE  {
             userCertificate         CertificateSerialNumber,
             revocationDate          Time,
             crlEntryExtensions      Extensions OPTIONAL
                                      -- if present, version MUST be v2
                                  }  OPTIONAL,
        crlExtensions           [0]  EXPLICIT Extensions OPTIONAL
                                      -- if present, version MUST be v2
                                  }
*/
int clu_x509write_crl_der(clu_x509write_crl *ctx,
                              unsigned char *buf, size_t size,
                              int (*f_rng)(void *, unsigned char *, size_t),
                              void *p_rng);
int clu_x509write_crl_pem(clu_x509write_crl *crl,
                              unsigned char *buf, size_t size,
                              int (*f_rng)(void *, unsigned char *, size_t),
                              void *p_rng);

int clu_x509write_crl_add_revoked_cert(clu_x509write_crl *ctx, const char* serial, const char* revocation_time, int reason);

#endif /* MBEDTLSCLU_X509WRITE_CRL_H */
