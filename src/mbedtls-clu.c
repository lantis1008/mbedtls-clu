/* mbedtls-clu -	Single call binary for interacting with various utilities
 *					This utility attempts to be syntax compatible with the equivalent
 *					openssl utlility: openssl XYZ
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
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

#include "mbedtlsclu.h"
#include "version.h"
#include "mbedtls/error.h"
#include "mbedtls/version.h"
#if defined(MBEDTLS_USE_PSA_CRYPTO)
#include "psa/crypto.h"
#endif

#define USAGE \
    "\n usage: mbedtls [utility] [utility options]\n"											\
    "\n\n Utility:\n"																			\
    "    help					Display this summary\n"											\
    "    version				Display the version\n\n"										\
    "    ca						Mini Certificate Authority\n"									\
    "    dhparam				Generate Diffie-Hellman Parameters\n"							\
    "    ecparam				EC parameter and key generation\n"								\
    "    genpkey				Generate Private Keys\n"											\
    "    pkey					Public and private key processing\n"											\
    "    rand					Generate random bytes\n"										\
    "    req					Generate Certificates and Certificate Signing Requests\n"		\
    "    x509					Certificate display\n"											\
    "    crl					CRL display and verification\n"								\
    "    enc					Symmetric encryption/decryption\n"								\
    "    verify					Certificate chain verification\n"								\
	"\n\n Utility options:\n"																	\
	"    -help					See the help/usage summary for each utility\n"


int main(int argc, char** argv)
{
    int exit_code = MBEDTLS_EXIT_FAILURE;

#if defined(MBEDTLS_USE_PSA_CRYPTO)
	// Once for the whole process; utilities must not init or free PSA themselves
	psa_status_t status = psa_crypto_init();
	if(status != PSA_SUCCESS)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"Failed to initialize PSA Crypto implementation: %d\n", (int)status);
		mbedtls_exit(MBEDTLS_EXIT_FAILURE);
	}
#endif
	
	static const struct {
		const char* name;
		int (*main)(int argc, char** argv, int argi);
	} utilities[] = {
		{ "ca",      ca_main },
		{ "crl",     crl_main },
		{ "dhparam", dhparam_main },
		{ "ecparam", ecparam_main },
		{ "enc",     enc_main },
		{ "genpkey", genpkey_main },
		{ "pkey",    pkey_main },
		{ "rand",    rand_main },
		{ "req",     req_main },
		{ "verify",  verify_main },
		{ "x509",    x509_main },
	};
	const char* cmd = (argc > 1 ? argv[1] : NULL);

	if(cmd == NULL)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	if(strcmp(cmd, "help") == 0 || strcmp(cmd, "-help") == 0)
	{
		clu_usage(USAGE, 1);
		exit_code = MBEDTLS_EXIT_SUCCESS;
		goto exit;
	}
	if(strcmp(cmd, "version") == 0)
	{
		mbedtls_printf("MbedTLS-CLU %s (Library: %s)\n", MBEDTLSCLU_VERSION_TEXT, MBEDTLS_VERSION_STRING_FULL);
		exit_code = MBEDTLS_EXIT_SUCCESS;
		goto exit;
	}
	for(size_t u = 0; u < sizeof(utilities) / sizeof(utilities[0]); u++)
	{
		if(strcmp(cmd, utilities[u].name) == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG, "Calling %s...\n", cmd);
			exit_code = utilities[u].main(argc, argv, 2);
			goto exit;
		}
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Invalid command '%s'; type \"help\" for a list.\n", cmd);

exit:
	// Each utility reports its own errors
#if defined(MBEDTLS_USE_PSA_CRYPTO)
	mbedtls_psa_crypto_free();
#endif
	mbedtls_exit(exit_code);
}
