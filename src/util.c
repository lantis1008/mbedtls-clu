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

#include "util.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define TRIM_CHARS " \t\r\n"

void* xmalloc(size_t size)
{
	void* p = malloc(size == 0 ? 1 : size);
	if(p == NULL)
	{
		fprintf(stderr, "ERROR: MALLOC FAILURE!\n");
		exit(1);
	}
	return p;
}

char* xstrdup(const char* s)
{
	size_t len;
	char* d;

	if(s == NULL)
	{
		return NULL;
	}
	len = strlen(s) + 1;
	d = xmalloc(len);
	memcpy(d, s, len);
	return d;
}

char* clu_strcat(int num_strs, ...)
{
	va_list ap;
	size_t total = 0;
	size_t pos = 0;
	char* out;

	va_start(ap, num_strs);
	for(int i = 0; i < num_strs; i++)
	{
		const char* s = va_arg(ap, const char*);
		if(s != NULL)
		{
			total += strlen(s);
		}
	}
	va_end(ap);

	out = xmalloc(total + 1);

	va_start(ap, num_strs);
	for(int i = 0; i < num_strs; i++)
	{
		const char* s = va_arg(ap, const char*);
		if(s != NULL)
		{
			size_t len = strlen(s);
			memcpy(out + pos, s, len);
			pos += len;
		}
	}
	va_end(ap);

	out[pos] = '\0';
	return out;
}

void clu_strappend(char** dst, const char* a, const char* b)
{
	char* joined = clu_strcat(3, *dst, a, b);
	free(*dst);
	*dst = joined;
}

char* clu_replace(const char* s, const char* old, const char* rep)
{
	size_t oldlen = strlen(old);
	size_t replen = strlen(rep);
	size_t count = 0;
	const char* p;
	char* out;
	char* o;

	for(p = strstr(s, old); p != NULL; p = strstr(p + oldlen, old))
	{
		count++;
	}

	out = xmalloc(strlen(s) - count * oldlen + count * replen + 1);
	o = out;
	while(*s != '\0')
	{
		if(strncmp(s, old, oldlen) == 0)
		{
			memcpy(o, rep, replen);
			o += replen;
			s += oldlen;
		}
		else
		{
			*o++ = *s++;
		}
	}
	*o = '\0';
	return out;
}

char* clu_trim(char* s)
{
	size_t start = 0;
	size_t end = strlen(s);

	while(s[start] != '\0' && strchr(TRIM_CHARS, s[start]) != NULL)
	{
		start++;
	}
	while(end > start && strchr(TRIM_CHARS, s[end - 1]) != NULL)
	{
		end--;
	}
	memmove(s, s + start, end - start);
	s[end - start] = '\0';
	return s;
}

void clu_str_lower(char* s)
{
	for(; *s != '\0'; s++)
	{
		*s = (char)tolower((unsigned char)*s);
	}
}

void clu_str_upper(char* s)
{
	for(; *s != '\0'; s++)
	{
		*s = (char)toupper((unsigned char)*s);
	}
}

char** clu_split(const char* s, const char* seps, int max_pieces, unsigned long* count)
{
	size_t limit;
	size_t n = 0;
	char** v;

	*count = 0;
	if(s == NULL)
	{
		v = xmalloc(sizeof(char*));
		v[0] = NULL;
		return v;
	}

	// Pieces can't outnumber separators + 1
	limit = 1;
	for(const char* p = s; *p != '\0'; p++)
	{
		if(strchr(seps, *p) != NULL)
		{
			limit++;
		}
	}
	if(max_pieces >= 0 && (size_t)max_pieces < limit)
	{
		limit = max_pieces;
	}

	v = xmalloc((limit + 1) * sizeof(char*));
	while(n < limit)
	{
		size_t len;

		s += strspn(s, seps);
		if(*s == '\0')
		{
			break;
		}
		len = strcspn(s, seps);
		v[n] = xmalloc(len + 1);
		memcpy(v[n], s, len);
		v[n][len] = '\0';
		n++;
		s += len;
	}
	v[n] = NULL;
	*count = n;
	return v;
}

void clu_strv_free(char** v)
{
	if(v == NULL)
	{
		return;
	}
	for(size_t i = 0; v[i] != NULL; i++)
	{
		free(v[i]);
	}
	free(v);
}

char* clu_read_file(const char* path, size_t* length)
{
	struct stat st;
	FILE* f;
	char* data;
	size_t cap = 1024;
	size_t len = 0;
	size_t got;

	if(path == NULL)
	{
		f = stdin;
	}
	else if(stat(path, &st) != 0 || S_ISDIR(st.st_mode) || (f = fopen(path, "r")) == NULL)
	{
		return NULL;
	}

	data = xmalloc(cap + 1);
	while((got = fread(data + len, 1, cap - len, f)) > 0)
	{
		len += got;
		if(len == cap)
		{
			char* bigger = xmalloc(cap * 2 + 1);
			memcpy(bigger, data, len);
			free(data);
			data = bigger;
			cap *= 2;
		}
	}
	if(f != stdin)
	{
		fclose(f);
	}
	data[len] = '\0';
	if(length != NULL)
	{
		*length = len;
	}
	return data;
}

char** clu_read_lines(const char* path, unsigned long* count)
{
	char* data;
	char** lines;

	*count = 0;
	if((data = clu_read_file(path, NULL)) == NULL)
	{
		return NULL;
	}
	lines = clu_split(data, "\r\n", -1, count);
	free(data);
	return lines;
}
