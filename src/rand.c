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
#define OUTPUT_RAW		0
#define OUTPUT_HEX		1
#define OUTPUT_BASE64	2

/* Bytes per base64 line (64 characters, as openssl), and per DRBG request */
#define B64_LINE		48
#define CHUNK			(B64_LINE * 16)

#define USAGE \
    "\n usage: rand [options] num\n"																		\
    "\n\n General options:\n"																				\
    "    -help					Display this summary\n"														\
    "    -out outfile			Output file (default: stdout)\n"											\
    "    -hex					Print the bytes as hex\n"													\
    "    -base64				Print the bytes as base64\n"												\
	"\n\n Parameters:\n"																					\
    "    num					How many random bytes to write (raw unless -hex or -base64)\n"

#if !defined(MBEDTLS_ENTROPY_C) || !defined(MBEDTLS_CTR_DRBG_C) || \
    !defined(MBEDTLS_ERROR_C) || !defined(MBEDTLS_BASE64_C)
int rand_main(int argc, char** argv, int argi)
{
    (void)argc; (void)argv; (void)argi;
    mbedtls_printf("MBEDTLS_ENTROPY_C and/or MBEDTLS_CTR_DRBG_C and/or "
				   "MBEDTLS_ERROR_C and/or MBEDTLS_BASE64_C "
                   "not defined.\n");
    mbedtls_exit(0);
}
#else

/* Write len bytes as format. Returns 0, or -1 on a write error */
static int write_chunk(FILE* f, int format, const unsigned char* data, size_t len)
{
	if(format == OUTPUT_RAW)
	{
		return fwrite(data, 1, len, f) == len ? 0 : -1;
	}
	if(format == OUTPUT_HEX)
	{
		for(size_t i = 0; i < len; i++)
		{
			if(fprintf(f, "%02x", data[i]) < 0)
			{
				return -1;
			}
		}
		return 0;
	}
	for(size_t i = 0; i < len; i += B64_LINE)
	{
		unsigned char line[B64_LINE / 3 * 4 + 1];
		size_t olen = 0;
		size_t n = (len - i < B64_LINE ? len - i : B64_LINE);
		if(mbedtls_base64_encode(line, sizeof(line), &olen, data + i, n) != 0 ||
			fwrite(line, 1, olen, f) != olen || fputc('\n', f) == EOF)
		{
			return -1;
		}
	}
	return 0;
}

int rand_main(int argc, char** argv, int argi)
{
	int exit_code = MBEDTLS_EXIT_FAILURE;
	clu_rng rng;
	int format = OUTPUT_RAW;
	const char* outfile = NULL;
	const char* num_arg = NULL;
	unsigned char chunk[CHUNK];
	FILE* f = NULL;
	char* endp;
	long long left;
	int ret = 0;

	clu_rng_init(&rng);

	const clu_opt opts[] = {
		{ "-hex",    CLU_OPT_FLAG, &format,  OUTPUT_HEX,    NULL },
		{ "-base64", CLU_OPT_FLAG, &format,  OUTPUT_BASE64, NULL },
		{ "-out",    CLU_OPT_STR,  &outfile, 0,             NULL },
		{ NULL }
	};
	clu_opts parser = { "rand", opts, NULL, NULL, &num_arg, 1, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	if(num_arg == NULL)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	left = strtoll(num_arg, &endp, 10);
	if(*num_arg == '\0' || *endp != '\0' || left < 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "rand: Invalid number of bytes: %s\n", num_arg);
		goto exit;
	}

	if(clu_rng_seed(&rng, "rand") != 0 || (f = clu_open_output(outfile)) == NULL)
	{
		goto exit;
	}
	while(left > 0 && ret == 0)
	{
		size_t n = (left < CHUNK ? (size_t)left : CHUNK);
		if((ret = mbedtls_ctr_drbg_random(&rng.ctr_drbg, chunk, n)) != 0)
		{
			clu_err(ret, "Generating random bytes");
			if(outfile != NULL)
			{
				fclose(f);
			}
			goto exit;
		}
		ret = write_chunk(f, format, chunk, n);
		left -= (long long)n;
	}
	if(ret == 0 && format == OUTPUT_HEX && fputc('\n', f) == EOF)
	{
		ret = -1;
	}
	if((outfile != NULL ? fclose(f) : fflush(f)) != 0)
	{
		ret = -1;
	}
	f = NULL;
	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "rand: Could not write %s: %s\n", (outfile ? outfile : "stdout"), strerror(errno));
		goto exit;
	}
	exit_code = MBEDTLS_EXIT_SUCCESS;

exit:
	mbedtls_platform_zeroize(chunk, sizeof(chunk));
	clu_rng_free(&rng);
	return exit_code;
}
#endif /* MBEDTLS_ENTROPY_C && MBEDTLS_CTR_DRBG_C */
