/* clu_text -	certificates printed in openssl's -text layout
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

#ifndef MBEDTLSCLU_TEXT
#define MBEDTLSCLU_TEXT

#include <stdio.h>
#include "mbedtls/x509_crt.h"
#include "clu_name.h"

/* Print crt as openssl's X509_print_ex, names per opt. Returns 0, or -1 if out failed */
int clu_crt_print_text(FILE* out, const mbedtls_x509_crt* crt, const clu_nameopt* opt);

#endif
