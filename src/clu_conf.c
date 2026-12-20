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

#include "clu_conf.h"
#include "mbedtlsclu_common.h"

#include <ctype.h>

/* A NULL key only records that the section exists */
typedef struct clu_conf_entry {
	char* section;
	char* key;
	char* value;
} clu_conf_entry;

struct clu_conf {
	clu_conf_entry* entries;
	size_t count;
	size_t cap;
};

typedef struct sbuf {
	char* s;
	size_t len;
	size_t cap;
} sbuf;

static void sb_putc(sbuf* b, char c)
{
	if(b->len + 1 >= b->cap)
	{
		size_t cap = (b->cap == 0 ? 64 : b->cap * 2);
		char* bigger = xmalloc(cap);
		if(b->s != NULL)
		{
			memcpy(bigger, b->s, b->len);
			free(b->s);
		}
		b->s = bigger;
		b->cap = cap;
	}
	b->s[b->len++] = c;
	b->s[b->len] = '\0';
}

/* Always leaves b->s allocated, even for "" */
static void sb_puts(sbuf* b, const char* s)
{
	if(b->s == NULL)
	{
		b->s = xmalloc(64);
		b->s[0] = '\0';
		b->cap = 64;
	}
	while(*s != '\0')
	{
		sb_putc(b, *s++);
	}
}

static void conf_add(clu_conf* conf, const char* section, const char* key, const char* value)
{
	clu_conf_entry* e;

	if(conf->count == conf->cap)
	{
		size_t cap = (conf->cap == 0 ? 32 : conf->cap * 2);
		clu_conf_entry* bigger = xmalloc(cap * sizeof(*bigger));
		if(conf->entries != NULL)
		{
			memcpy(bigger, conf->entries, conf->count * sizeof(*bigger));
			free(conf->entries);
		}
		conf->entries = bigger;
		conf->cap = cap;
	}
	e = &conf->entries[conf->count++];
	e->section = xstrdup(section);
	e->key = xstrdup(key);
	e->value = xstrdup(value);
}

void clu_conf_free(clu_conf* conf)
{
	if(conf == NULL)
	{
		return;
	}
	for(size_t i = 0; i < conf->count; i++)
	{
		free(conf->entries[i].section);
		free(conf->entries[i].key);
		free(conf->entries[i].value);
	}
	free(conf->entries);
	free(conf);
}

const char* clu_conf_get_in(const clu_conf* conf, const char* section, const char* key)
{
	if(conf == NULL || key == NULL)
	{
		return NULL;
	}
	if(section == NULL)
	{
		section = CLU_CONF_DEFAULT_SECTION;
	}
	/* Last definition wins */
	for(size_t i = conf->count; i > 0; i--)
	{
		const clu_conf_entry* e = &conf->entries[i - 1];
		if(e->key != NULL && strcmp(e->key, key) == 0 && strcmp(e->section, section) == 0)
		{
			return e->value;
		}
	}
	return NULL;
}

const char* clu_conf_get(const clu_conf* conf, const char* section, const char* key)
{
	const char* value = clu_conf_get_in(conf, section, key);

	if(value == NULL && section != NULL)
	{
		value = clu_conf_get_in(conf, NULL, key);
	}
	return value;
}

int clu_conf_has_section(const clu_conf* conf, const char* section)
{
	if(conf == NULL || section == NULL)
	{
		return 0;
	}
	for(size_t i = 0; i < conf->count; i++)
	{
		if(strcmp(conf->entries[i].section, section) == 0)
		{
			return 1;
		}
	}
	return 0;
}

const char* clu_conf_get_section(const clu_conf* conf, const char* section, const char* key)
{
	const char* name = clu_conf_get(conf, section, key);

	if(name != NULL && !clu_conf_has_section(conf, name))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "[ %s ] not found in config file\n", name);
		return NULL;
	}
	return name;
}

int clu_conf_next(const clu_conf* conf, const char* section, size_t* pos, const char** key, const char** value)
{
	if(conf == NULL)
	{
		return 0;
	}
	if(section == NULL)
	{
		section = CLU_CONF_DEFAULT_SECTION;
	}
	while(*pos < conf->count)
	{
		const clu_conf_entry* e = &conf->entries[(*pos)++];
		if(e->key == NULL || strcmp(e->section, section) != 0 ||
			clu_conf_get_in(conf, section, e->key) != e->value)
		{
			continue;
		}
		*key = e->key;
		*value = e->value;
		return 1;
	}
	return 0;
}

static int is_name_char(char c)
{
	return isalnum((unsigned char)c) || c == '_';
}

/* Resolve "name" or "section::name"; ENV:: reads the environment */
static const char* conf_lookup_var(const clu_conf* conf, const char* section, const char* ref)
{
	const char* sep = strstr(ref, "::");
	const char* value;
	char* sect;

	if(sep == NULL)
	{
		return clu_conf_get(conf, section, ref);
	}
	sect = xmalloc(sep - ref + 1);
	memcpy(sect, ref, sep - ref);
	sect[sep - ref] = '\0';
	if(strcmp(sect, "ENV") == 0)
	{
		value = getenv(sep + 2);
	}
	else
	{
		value = clu_conf_get(conf, sect, sep + 2);
	}
	free(sect);
	return value;
}

/*
 * Expand a $variable at *p (just past the '$') into out.
 * Returns 0, or -1 if the variable has no value.
 */
static int conf_expand_var(const clu_conf* conf, const char* section, const char** p, sbuf* out)
{
	const char* s = *p;
	sbuf ref = {0};
	const char* value;

	if(*s == '{' || *s == '(')
	{
		char close = (*s == '{' ? '}' : ')');
		const char* end = strchr(s + 1, close);
		if(end == NULL)
		{
			return -1;
		}
		for(const char* c = s + 1; c < end; c++)
		{
			sb_putc(&ref, *c);
		}
		s = end + 1;
	}
	else
	{
		while(is_name_char(*s))
		{
			sb_putc(&ref, *s++);
		}
		if(s[0] == ':' && s[1] == ':' && is_name_char(s[2]))
		{
			sb_puts(&ref, "::");
			s += 2;
			while(is_name_char(*s))
			{
				sb_putc(&ref, *s++);
			}
		}
	}

	if(ref.len == 0)
	{
		/* A lone '$' is literal */
		free(ref.s);
		sb_putc(out, '$');
		return 0;
	}
	value = conf_lookup_var(conf, section, ref.s);
	free(ref.s);
	if(value == NULL)
	{
		return -1;
	}
	sb_puts(out, value);
	*p = s;
	return 0;
}

/*
 * Parse a value: quotes, backslash escapes, $variables, '#' comments, and
 * trailing whitespace (outside quotes) trimmed. Returns 0, or -1 if a
 * variable has no value.
 */
static int conf_parse_value(const clu_conf* conf, const char* section, const char* p, char** value)
{
	sbuf out = {0};
	size_t keep = 0;

	sb_puts(&out, "");
	while(*p == ' ' || *p == '\t')
	{
		p++;
	}
	while(*p != '\0' && *p != '#')
	{
		if(*p == '"' || *p == '\'')
		{
			/* Inside quotes a backslash takes the next character literally */
			char q = *p++;
			while(*p != '\0' && *p != q)
			{
				if(*p == '\\' && *++p == '\0')
				{
					break;
				}
				sb_putc(&out, *p++);
			}
			if(*p == q)
			{
				p++;
			}
			keep = out.len;
		}
		else if(*p == '\\')
		{
			p++;
			if(*p == '\0')
			{
				break;
			}
			switch(*p)
			{
				case 'n': sb_putc(&out, '\n'); break;
				case 'r': sb_putc(&out, '\r'); break;
				case 'b': sb_putc(&out, '\b'); break;
				case 't': sb_putc(&out, '\t'); break;
				default: sb_putc(&out, *p); break;
			}
			p++;
			keep = out.len;
		}
		else if(*p == '$')
		{
			p++;
			if(conf_expand_var(conf, section, &p, &out) != 0)
			{
				free(out.s);
				return -1;
			}
			keep = out.len;
		}
		else
		{
			sb_putc(&out, *p++);
		}
	}
	while(out.len > keep && (out.s[out.len - 1] == ' ' || out.s[out.len - 1] == '\t'))
	{
		out.s[--out.len] = '\0';
	}
	*value = out.s;
	return 0;
}

static void conf_error(const char* path, unsigned long line, const char* what)
{
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error on line %lu of config file \"%s\": %s\n", line, path, what);
}

/* Parse one logical line (continuations already joined). Returns 0 or -1 */
static int conf_parse_line(clu_conf* conf, char** section, char* line, const char* path, unsigned long lineno)
{
	char* p = line;
	char* eq;
	char* key;
	char* value = NULL;
	const char* key_section;
	char* sep;

	while(*p == ' ' || *p == '\t')
	{
		p++;
	}
	if(*p == '\0' || *p == '#')
	{
		return 0;
	}

	if(*p == '[')
	{
		char* end = strchr(p, ']');
		if(end == NULL)
		{
			conf_error(path, lineno, "missing close square bracket");
			return -1;
		}
		*end = '\0';
		free(*section);
		*section = xstrdup(clu_trim(p + 1));
		conf_add(conf, *section, NULL, NULL);
		return 0;
	}

	if(strncmp(p, ".include", 8) == 0 || strncmp(p, ".pragma", 7) == 0)
	{
		if(p[1] == 'i')
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING, "Line %lu of config file \"%s\": .include is not supported, ignoring\n", lineno, path);
		}
		return 0;
	}

	eq = strchr(p, '=');
	if(eq == NULL || (strchr(p, '#') != NULL && strchr(p, '#') < eq))
	{
		conf_error(path, lineno, "missing equal sign");
		return -1;
	}
	*eq = '\0';
	key = clu_trim(p);
	if(*key == '\0')
	{
		conf_error(path, lineno, "missing key");
		return -1;
	}

	/* "section::key = value" sets a key in another section */
	key_section = *section;
	if((sep = strstr(key, "::")) != NULL)
	{
		*sep = '\0';
		key_section = key;
		key = sep + 2;
	}

	if(conf_parse_value(conf, key_section, eq + 1, &value) != 0)
	{
		conf_error(path, lineno, "variable has no value");
		return -1;
	}
	conf_add(conf, key_section, key, value);
	free(value);
	return 0;
}

clu_conf* clu_conf_load(const char* path)
{
	char* data;
	clu_conf* conf;

	if((data = clu_read_file(path, NULL)) == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Can't open config file \"%s\": %s\n", path, strerror(errno));
		return NULL;
	}
	conf = clu_conf_parse(data, path);
	free(data);
	return conf;
}

clu_conf* clu_conf_parse(const char* text, const char* name)
{
	const char* p;
	char* section;
	clu_conf* conf;
	unsigned long lineno = 0;
	int ret = 0;

	conf = xmalloc(sizeof(*conf));
	memset(conf, 0, sizeof(*conf));
	section = xstrdup(CLU_CONF_DEFAULT_SECTION);

	p = text;
	while(*p != '\0' && ret == 0)
	{
		sbuf logical = {0};
		unsigned long start = lineno + 1;
		int more;

		sb_puts(&logical, "");
		do
		{
			const char* nl = strchr(p, '\n');
			size_t len = (nl == NULL ? strlen(p) : (size_t)(nl - p));
			size_t slashes = 0;

			lineno++;
			if(len > 0 && p[len - 1] == '\r')
			{
				len--;
			}
			while(slashes < len && p[len - 1 - slashes] == '\\')
			{
				slashes++;
			}
			/* An odd run of trailing backslashes continues the line */
			more = (slashes % 2 == 1);
			if(more)
			{
				len--;
			}
			for(size_t i = 0; i < len; i++)
			{
				sb_putc(&logical, p[i]);
			}
			p = (nl == NULL ? p + strlen(p) : nl + 1);
		}
		while(more && *p != '\0');

		ret = conf_parse_line(conf, &section, logical.s, name, start);
		free(logical.s);
	}

	free(section);
	if(ret != 0)
	{
		clu_conf_free(conf);
		return NULL;
	}
	return conf;
}
