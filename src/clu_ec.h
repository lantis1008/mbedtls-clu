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

#ifndef CLU_EC_H
#define CLU_EC_H

#include "mbedtlsclu_common.h"

#include "mbedtls/ecp.h"

/* A named curve: openssl's short name, NIST name (or NULL) and -list_curves comment */
typedef struct clu_curve {
	mbedtls_ecp_group_id id;
	const char* sn;
	const char* nist;
	const char* comment;
} clu_curve;

/* The curves built into mbedtls, in openssl's -list_curves order; c NULL for the first. NULL at the end */
const clu_curve* clu_curve_next(const clu_curve* c);
/* By group id; NULL if unknown or not built in */
const clu_curve* clu_curve_by_id(mbedtls_ecp_group_id id);
/* By openssl's short or NIST name, or mbedtls's (secp256r1), any case; NULL if unknown or not built in */
const clu_curve* clu_curve_by_name(const char* name);

/* clu_ec_params_read results */
#define CLU_EC_ENOFILE		-1	/* can't read the file (errno set) */
#define CLU_EC_EFORMAT		-2	/* not EC parameters in that format */
#define CLU_EC_EEXPLICIT	-3	/* explicit parameters, which mbedtls can't use */
#define CLU_EC_ECURVE		-4	/* a curve that isn't built in */

/* Read "EC PARAMETERS" (format FORMAT_PEM or FORMAT_DER) from path, or stdin if NULL. Doesn't log */
int clu_ec_params_read(const char* path, int format, mbedtls_ecp_group_id* id);
/* After a failed clu_ec_params_read: log why, where the reason is mbedtls's limits */
void clu_ec_params_hint(int err);
/* Write a named curve's parameters (its OID) at the end of buf, as a clu_der_fn; obj is a clu_curve* */
int clu_ec_params_der(void* obj, unsigned char* buf, size_t size, clu_rng* rng);

#endif /* CLU_EC_H */
