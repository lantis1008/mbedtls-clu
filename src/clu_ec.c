/* clu_ec - EC curve names and parameter files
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

#include "clu_ec.h"
#include "util.h"

#include <errno.h>
#include <strings.h>

#include "mbedtls/asn1write.h"
#include "mbedtls/oid.h"
#include "mbedtls/pem.h"

/* In openssl's -list_curves order */
static const clu_curve curves[] = {
	{ MBEDTLS_ECP_DP_SECP192K1, "secp192k1",       NULL,    "SECG curve over a 192 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP224K1, "secp224k1",       NULL,    "SECG curve over a 224 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP224R1, "secp224r1",       "P-224", "NIST/SECG curve over a 224 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP256K1, "secp256k1",       NULL,    "SECG curve over a 256 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP384R1, "secp384r1",       "P-384", "NIST/SECG curve over a 384 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP521R1, "secp521r1",       "P-521", "NIST/SECG curve over a 521 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP192R1, "prime192v1",      "P-192", "NIST/X9.62/SECG curve over a 192 bit prime field" },
	{ MBEDTLS_ECP_DP_SECP256R1, "prime256v1",      "P-256", "X9.62/SECG curve over a 256 bit prime field" },
	{ MBEDTLS_ECP_DP_BP256R1,   "brainpoolP256r1", NULL,    "RFC 5639 curve over a 256 bit prime field" },
	{ MBEDTLS_ECP_DP_BP384R1,   "brainpoolP384r1", NULL,    "RFC 5639 curve over a 384 bit prime field" },
	{ MBEDTLS_ECP_DP_BP512R1,   "brainpoolP512r1", NULL,    "RFC 5639 curve over a 512 bit prime field" },
};
#define NCURVES (sizeof(curves) / sizeof(curves[0]))

static int built_in(const clu_curve* c)
{
	return mbedtls_ecp_curve_info_from_grp_id(c->id) != NULL;
}

const clu_curve* clu_curve_next(const clu_curve* c)
{
	size_t i = (c == NULL ? 0 : (size_t)(c - curves) + 1);

	for(; i < NCURVES; i++)
	{
		if(built_in(&curves[i]))
		{
			return &curves[i];
		}
	}
	return NULL;
}

const clu_curve* clu_curve_by_id(mbedtls_ecp_group_id id)
{
	for(size_t i = 0; i < NCURVES; i++)
	{
		if(curves[i].id == id)
		{
			return (built_in(&curves[i]) ? &curves[i] : NULL);
		}
	}
	return NULL;
}

const clu_curve* clu_curve_by_name(const char* name)
{
	const mbedtls_ecp_curve_info* info;

	for(size_t i = 0; i < NCURVES; i++)
	{
		if(strcasecmp(name, curves[i].sn) == 0 || (curves[i].nist != NULL && strcasecmp(name, curves[i].nist) == 0))
		{
			return (built_in(&curves[i]) ? &curves[i] : NULL);
		}
	}
	/* mbedtls's own names, such as secp256r1 */
	for(info = mbedtls_ecp_curve_list(); info->grp_id != MBEDTLS_ECP_DP_NONE; info++)
	{
		if(strcasecmp(name, info->name) == 0)
		{
			return clu_curve_by_id(info->grp_id);
		}
	}
	return NULL;
}

int clu_ec_params_read(const char* path, int format, mbedtls_ecp_group_id* id)
{
	size_t len;
	unsigned char* data = (unsigned char*)clu_read_file(path, &len);
	mbedtls_pem_context pem;
	const unsigned char* der = data;
	size_t der_len = len;
	size_t used;
	unsigned char* p;
	size_t oid_len;
	mbedtls_asn1_buf oid;
	int ret = CLU_EC_EFORMAT;

	if(data == NULL)
	{
		return CLU_EC_ENOFILE;
	}
	mbedtls_pem_init(&pem);
	if(format == FORMAT_PEM)
	{
		der_len = 0;
		if(mbedtls_pem_read_buffer(&pem, "-----BEGIN EC PARAMETERS-----", "-----END EC PARAMETERS-----",
			data, NULL, 0, &used) == 0)
		{
			der = mbedtls_pem_get_buffer(&pem, &der_len);
		}
	}

	/* A named curve is just its OID; explicit parameters are a SEQUENCE */
	p = (unsigned char*)der;
	if(der_len > 0 && *p == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE))
	{
		ret = CLU_EC_EEXPLICIT;
	}
	else if(der_len > 0 && mbedtls_asn1_get_tag(&p, der + der_len, &oid_len, MBEDTLS_ASN1_OID) == 0 &&
		p + oid_len == der + der_len)
	{
		oid.tag = MBEDTLS_ASN1_OID;
		oid.p = p;
		oid.len = oid_len;
		ret = (mbedtls_oid_get_ec_grp(&oid, id) == 0 && clu_curve_by_id(*id) != NULL ? 0 : CLU_EC_ECURVE);
	}
	mbedtls_pem_free(&pem);
	free(data);
	return ret;
}

void clu_ec_params_hint(int err)
{
	if(err == CLU_EC_EEXPLICIT)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Explicit EC parameters are not supported, only named curves\n");
	}
	else if(err == CLU_EC_ECURVE)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "The curve is not supported (ecparam -list_curves lists those that are)\n");
	}
}

int clu_ec_params_der(void* obj, unsigned char* buf, size_t size, clu_rng* rng)
{
	const clu_curve* c = obj;
	const char* oid;
	size_t oid_len;
	unsigned char* p = buf + size;
	int ret;
	(void)rng;

	if((ret = mbedtls_oid_get_oid_by_ec_grp(c->id, &oid, &oid_len)) != 0)
	{
		return ret;
	}
	return mbedtls_asn1_write_oid(&p, buf, oid, oid_len);
}
