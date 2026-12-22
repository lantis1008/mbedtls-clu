/* verify -	verify Utility header file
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

#ifndef MBEDTLSCLU_VERIFY_H
#define MBEDTLSCLU_VERIFY_H

#include "mbedtlsclu_common.h"

#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_crl.h"

int verify_main(int argc, char** argv, int argi);

#endif /* MBEDTLSCLU_VERIFY_H */
