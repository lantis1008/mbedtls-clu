/* rand -	Generate random bites
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl rand -hex -out [numbytes] etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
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

#include "rand.h"

#define OUTPUT_FORMAT_HEX	16
#define OUTPUT_FORMAT_DEC	10
#define OUTPUT_FORMAT_OCT	8
#define OUTPUT_FORMAT_BIN	2

#define USAGE \
    "\n usage: rand [options] [numbytes]\n"																	\
    "\n\n General options:\n"																				\
    "    -help					Display this summary\n"														\
    "    -hex					Print random bytes as hex (DEFAULT)\n"										\
	"\n\n Parameters:\n"																					\
    "    [numbytes]				How many bytes of random data should be generated\n"

#if !defined(MBEDTLS_ENTROPY_C) || !defined(MBEDTLS_CTR_DRBG_C) || \
    !defined(MBEDTLS_ERROR_C)
int req_main(void)
{
    mbedtls_printf("MBEDTLS_ENTROPY_C and/or MBEDTLS_CTR_DRBG_C and/or"
				   "MBEDTLS_ERROR_C "
                   "not defined.\n");
    mbedtls_exit(0);
}
#else

int rand_main(int argc, char** argv, int argi)
{
    int ret = 1;
    int exit_code = MBEDTLS_EXIT_FAILURE;
    clu_rng rng;
    const char* pers = "rand";
	
	int output_format = OUTPUT_FORMAT_HEX;
	int numbytes = 0;
	mbedtls_mpi randval;
	
    /*
     * Set to sane values
     */
    clu_rng_init(&rng);
	mbedtls_mpi_init(&randval);
	
	
	const char* numbytes_arg = NULL;
	char* endp;
	long n;
	const clu_opt opts[] = {
		{ "-hex", CLU_OPT_FLAG, &output_format, OUTPUT_FORMAT_HEX, NULL },
		{ NULL }
	};
	clu_opts parser = { "rand", opts, NULL, NULL, &numbytes_arg, 1, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(numbytes_arg == NULL)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	n = strtol(numbytes_arg, &endp, 10);
	if(*endp != '\0' || n < 0 || n > INT_MAX)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "rand: Invalid number of bytes: %s\n", numbytes_arg);
		goto exit;
	}
	numbytes = (int)n;
	
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: output_format: %s\n", (output_format == OUTPUT_FORMAT_HEX ? "HEX" : "??"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: numbytes: %d\n", numbytes);
	
	/*
     * 0. Seed the PRNG
     */
    if ((ret = clu_rng_seed(&rng, pers)) != 0) {
    	goto exit;
    }
	
	/*
     * 1. Generate random bytes
     */
	mbedtls_mpi_fill_random(&randval, numbytes, mbedtls_ctr_drbg_random, &rng.ctr_drbg);
	mbedtls_mpi_write_file("", &randval, output_format, NULL);

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:

	mbedtls_mpi_free(&randval);
    clu_rng_free(&rng);

    return exit_code;
}
#endif /* MBEDTLS_ENTROPY_C && MBEDTLS_CTR_DRBG_C */
