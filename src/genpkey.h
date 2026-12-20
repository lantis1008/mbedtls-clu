/* genpkey -	genpkey Utility header file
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

#include "mbedtls/error.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/rsa.h"
#include "mbedtls/pem.h"
#include "mbedtls/oid.h"
#include "mbedtls/asn1.h"

int genpkey_main(int argc, char** argv, int argi);

/* Generate an RSA (rsa_bits) or EC (curve) key into an initialised key. Logs errors */
int genpkey_generate(mbedtls_pk_context* key, mbedtls_pk_type_t algo, int rsa_bits,
                     mbedtls_ecp_group_id curve, clu_rng* rng);
/* Write a private key as openssl 3 (PEM PKCS#8, encrypted with cipher and pass unless MBEDTLS_CIPHER_NONE, or
 * traditional DER, then any text) to output_file, or stdout if NULL. rng must be seeded to encrypt */
int genpkey_write_key(mbedtls_pk_context* key, int textout, int format, const char* output_file,
                      mbedtls_cipher_type_t cipher, const char* pass, clu_rng* rng);
/* Write the public key in format to path ("-" for stdout). Logs openssl's errors */
int genpkey_write_pubkey(mbedtls_pk_context* key, int format, const char* path);

int dev_random_entropy_poll(void *data, unsigned char *output,
                            size_t len, size_t *olen);
