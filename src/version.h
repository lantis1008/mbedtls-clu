/* version -	mbedtls-clu's version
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


#ifndef MBEDTLSCLU_VERSION_H
#define MBEDTLSCLU_VERSION_H

/* Bump in the commit that is tagged v<version>; see docs/building.md */
#define MBEDTLSCLU_VERSION	"1.2.0"

/* src/Makefile adds the commit to a build from a git checkout */
#if defined(MBEDTLSCLU_GIT_REV)
#define MBEDTLSCLU_VERSION_TEXT	MBEDTLSCLU_VERSION " (git " MBEDTLSCLU_GIT_REV ")"
#else
#define MBEDTLSCLU_VERSION_TEXT	MBEDTLSCLU_VERSION
#endif

#endif /* MBEDTLSCLU_VERSION_H */
