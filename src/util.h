/* util -	Memory, string and file helpers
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

#ifndef MBEDTLSCLU_UTIL
#define MBEDTLSCLU_UTIL

#include <stddef.h>

/* Allocate or exit(1) on failure */
void* xmalloc(size_t size);

/* Duplicate a string or exit(1) on failure. NULL in, NULL out */
char* xstrdup(const char* s);

/* Concatenate num_strs strings into a new string. NULL arguments are skipped */
char* clu_strcat(int num_strs, ...);

/* Replace *dst with *dst + a + b, freeing the old *dst */
void clu_strappend(char** dst, const char* a, const char* b);

/* New string with every occurrence of old (non-empty) replaced by rep */
char* clu_replace(const char* s, const char* old, const char* rep);

/* Strip leading/trailing whitespace in place. Returns s */
char* clu_trim(char* s);

/* Change case in place */
void clu_str_lower(char* s);
void clu_str_upper(char* s);

/*
 * Split s on any character in seps. Runs of separators count as one, so
 * empty pieces are never returned. At most max_pieces are returned (no limit
 * if negative); anything after is dropped. Returns a NULL-terminated array
 * (free with clu_strv_free), never NULL.
 */
char** clu_split(const char* s, const char* seps, int max_pieces, unsigned long* count);

/* Free a NULL-terminated string array */
void clu_strv_free(char** v);

/*
 * Read a whole file (stdin if path is NULL) into a NUL-terminated string.
 * Returns NULL if it can't be read or is a directory. length may be NULL.
 */
char* clu_read_file(const char* path, size_t* length);

/*
 * Read a file as non-empty lines (CR and LF both end a line). Returns NULL
 * if the file can't be read or is a directory.
 */
char** clu_read_lines(const char* path, unsigned long* count);

#endif
