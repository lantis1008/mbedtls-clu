/* clu_mbedtls_check -	the Mbed TLS version and options mbedtls-clu needs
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


/*
 * Checked before anything else is compiled (src/Makefile), and by every
 * file through mbedtlsclu_common.h. See docs/building.md
 */
#ifndef CLU_MBEDTLS_CHECK_H
#define CLU_MBEDTLS_CHECK_H

#if defined(__has_include)
#if !__has_include(<mbedtls/version.h>)
#define CLU_NO_MBEDTLS
#endif
#endif

#if defined(CLU_NO_MBEDTLS)
#error "Mbed TLS headers not found: point CPPFLAGS at them, e.g. CPPFLAGS=-I/opt/mbedtls/include"
#else
/* version.h exists in 2.x, 3.x and 4.x, so this runs before anything else breaks */
#include <mbedtls/version.h>

#if !defined(MBEDTLS_VERSION_NUMBER) || MBEDTLS_VERSION_NUMBER < 0x03060000 || MBEDTLS_VERSION_NUMBER >= 0x04000000
#error "mbedtls-clu needs Mbed TLS 3.6.x (the 3.6 LTS branch); these headers are another version"
#else

#include <mbedtls/build_info.h>

#if !defined(MBEDTLS_X509_CRT_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_X509_CRT_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_X509_CRL_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_X509_CRL_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_X509_CSR_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_X509_CSR_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_X509_CRT_WRITE_C)
#error "mbedtls-clu needs MBEDTLS_X509_CRT_WRITE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_X509_CSR_WRITE_C)
#error "mbedtls-clu needs MBEDTLS_X509_CSR_WRITE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PK_C)
#error "mbedtls-clu needs MBEDTLS_PK_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PK_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_PK_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PK_WRITE_C)
#error "mbedtls-clu needs MBEDTLS_PK_WRITE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PEM_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_PEM_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PEM_WRITE_C)
#error "mbedtls-clu needs MBEDTLS_PEM_WRITE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_BASE64_C)
#error "mbedtls-clu needs MBEDTLS_BASE64_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_ASN1_PARSE_C)
#error "mbedtls-clu needs MBEDTLS_ASN1_PARSE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_ASN1_WRITE_C)
#error "mbedtls-clu needs MBEDTLS_ASN1_WRITE_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_OID_C)
#error "mbedtls-clu needs MBEDTLS_OID_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_BIGNUM_C)
#error "mbedtls-clu needs MBEDTLS_BIGNUM_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_GENPRIME)
#error "mbedtls-clu needs MBEDTLS_GENPRIME enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_RSA_C)
#error "mbedtls-clu needs MBEDTLS_RSA_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_ECP_C)
#error "mbedtls-clu needs MBEDTLS_ECP_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_DHM_C)
#error "mbedtls-clu needs MBEDTLS_DHM_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_MD_C)
#error "mbedtls-clu needs MBEDTLS_MD_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_SHA256_C)
#error "mbedtls-clu needs MBEDTLS_SHA256_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_CIPHER_C)
#error "mbedtls-clu needs MBEDTLS_CIPHER_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_CIPHER_MODE_CBC)
#error "mbedtls-clu needs MBEDTLS_CIPHER_MODE_CBC enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PKCS5_C)
#error "mbedtls-clu needs MBEDTLS_PKCS5_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_ENTROPY_C)
#error "mbedtls-clu needs MBEDTLS_ENTROPY_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_CTR_DRBG_C)
#error "mbedtls-clu needs MBEDTLS_CTR_DRBG_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_PSA_CRYPTO_C)
#error "mbedtls-clu needs MBEDTLS_PSA_CRYPTO_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_ERROR_C)
#error "mbedtls-clu needs MBEDTLS_ERROR_C enabled in the Mbed TLS config"
#endif
#if !defined(MBEDTLS_FS_IO)
#error "mbedtls-clu needs MBEDTLS_FS_IO enabled in the Mbed TLS config"
#endif

#endif /* 3.6 */
#endif /* CLU_NO_MBEDTLS */
#endif /* CLU_MBEDTLS_CHECK_H */
