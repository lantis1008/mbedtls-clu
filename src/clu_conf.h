/* clu_conf -	OpenSSL-style config file parser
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

#ifndef MBEDTLSCLU_CONF
#define MBEDTLSCLU_CONF

#include <stddef.h>

/* Keys before the first [section] header live in this section */
#define CLU_CONF_DEFAULT_SECTION	"default"

typedef struct clu_conf clu_conf;

/* Load and parse a config file. Logs and returns NULL on error */
clu_conf* clu_conf_load(const char* path);
/* Parse config text; name is used in error messages. Logs and returns NULL on error */
clu_conf* clu_conf_parse(const char* text, const char* name);
void clu_conf_free(clu_conf* conf);

/* Value of key in section (NULL means default), else in the default section */
const char* clu_conf_get(const clu_conf* conf, const char* section, const char* key);
/* As clu_conf_get, but without the default section fallback */
const char* clu_conf_get_in(const clu_conf* conf, const char* section, const char* key);
/* Non-zero if the file has a [section] header (or keys) for section */
int clu_conf_has_section(const clu_conf* conf, const char* section);
/* clu_conf_get for a key naming another section. Warns and returns NULL if that section is missing */
const char* clu_conf_get_section(const clu_conf* conf, const char* section, const char* key);
/*
 * Walk section's keys in file order, starting with *pos = 0; returns 0 at the end.
 * A repeated key is seen once, at its last definition, as in openssl
 */
int clu_conf_next(const clu_conf* conf, const char* section, size_t* pos, const char** key, const char** value);

#endif
