/* ca_db -	OpenSSL-compatible CA database (index.txt, .attr, serial)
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

#include "ca_db.h"
#include "mbedtlsclu_common.h"

#include "mbedtls/oid.h"

#define CA_DB_FIELDS	6

void ca_db_init(ca_db* db)
{
	memset(db, 0, sizeof(*db));
}

static void entry_free(ca_db_entry* e)
{
	free(e->status);
	free(e->expiration_date);
	free(e->revocation_date);
	free(e->serial);
	free(e->filename);
	free(e->dn);
}

void ca_db_free(ca_db* db)
{
	for(size_t i = 0; i < db->count; i++)
	{
		entry_free(&db->entries[i]);
	}
	free(db->entries);
	free(db->path);
	free(db->unique_subject);
	ca_db_init(db);
}

static ca_db_entry* entry_append(ca_db* db)
{
	if(db->count == db->cap)
	{
		size_t cap = (db->cap == 0 ? 16 : db->cap * 2);
		ca_db_entry* bigger = xmalloc(cap * sizeof(*bigger));
		if(db->entries != NULL)
		{
			memcpy(bigger, db->entries, db->count * sizeof(*bigger));
			free(db->entries);
		}
		db->entries = bigger;
		db->cap = cap;
	}
	return &db->entries[db->count++];
}

/* Split on tabs, keeping empty fields. Returns the field count */
static int split_fields(char* line, char* fields[CA_DB_FIELDS])
{
	int n = 0;
	char* p = line;

	while(1)
	{
		char* tab = strchr(p, '\t');
		if(n == CA_DB_FIELDS)
		{
			return n + 1;
		}
		fields[n++] = p;
		if(tab == NULL)
		{
			return n;
		}
		*tab = '\0';
		p = tab + 1;
	}
}

static int load_attr(ca_db* db)
{
	char* attr = clu_strcat(2, db->path, ".attr");
	char* data = clu_read_file(attr, NULL);
	char* line;

	if(data == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't read %s: %s\n", attr, strerror(errno));
		free(attr);
		return -1;
	}
	free(attr);

	for(line = strtok(data, "\r\n"); line != NULL; line = strtok(NULL, "\r\n"))
	{
		char* eq = strchr(line, '=');
		if(eq == NULL)
		{
			continue;
		}
		*eq = '\0';
		if(strcmp(clu_trim(line), "unique_subject") == 0)
		{
			char* value = clu_trim(eq + 1);
			clu_str_lower(value);
			free(db->unique_subject);
			db->unique_subject = xstrdup(value);
		}
	}
	free(data);
	return 0;
}

int ca_db_load(ca_db* db, const char* path)
{
	char* data;
	char* line;
	char* next;
	unsigned long lineno = 0;

	ca_db_free(db);
	db->path = xstrdup(path);
	if((data = clu_read_file(path, NULL)) == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't read database %s: %s\n", path, strerror(errno));
		return -1;
	}

	for(line = data; line != NULL; line = next)
	{
		char* fields[CA_DB_FIELDS];
		size_t len;
		ca_db_entry* e;

		lineno++;
		if((next = strchr(line, '\n')) != NULL)
		{
			*next++ = '\0';
		}
		len = strlen(line);
		if(len > 0 && line[len - 1] == '\r')
		{
			line[--len] = '\0';
		}
		if(len == 0)
		{
			continue;
		}
		if(split_fields(line, fields) != CA_DB_FIELDS || fields[0][0] == '\0' || fields[3][0] == '\0')
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Database %s line %lu is malformed "
				"(expected 6 tab-separated fields)\n", path, lineno);
			free(data);
			return -1;
		}
		e = entry_append(db);
		e->status = xstrdup(fields[0]);
		e->expiration_date = xstrdup(fields[1]);
		e->revocation_date = xstrdup(fields[2]);
		e->serial = xstrdup(fields[3]);
		e->filename = xstrdup(fields[4]);
		e->dn = xstrdup(fields[5]);
	}
	free(data);

	return load_attr(db);
}

ca_db_entry* ca_db_find_serial(ca_db* db, const char* serial)
{
	for(size_t i = 0; i < db->count; i++)
	{
		if(strcasecmp(db->entries[i].serial, serial) == 0)
		{
			return &db->entries[i];
		}
	}
	return NULL;
}

int ca_db_subject_in_use(const ca_db* db, const char* dn)
{
	for(size_t i = 0; i < db->count; i++)
	{
		if(db->entries[i].status[0] == 'V' && strcmp(db->entries[i].dn, dn) == 0)
		{
			return 1;
		}
	}
	return 0;
}

void ca_db_add(ca_db* db, const char* expiration_date, const char* serial, const char* dn)
{
	ca_db_entry* e = entry_append(db);

	e->status = xstrdup("V");
	e->expiration_date = xstrdup(expiration_date);
	e->revocation_date = xstrdup("");
	e->serial = xstrdup(serial);
	/* openssl writes the same */
	e->filename = xstrdup("unknown");
	e->dn = xstrdup(dn);
}

int ca_time_expand(const char* t, char out[15])
{
	size_t len = (t == NULL ? 0 : strlen(t));
	size_t digits = len - 1;

	if((len != 13 && len != 15) || t[digits] != 'Z')
	{
		return -1;
	}
	for(size_t i = 0; i < digits; i++)
	{
		if(t[i] < '0' || t[i] > '9')
		{
			return -1;
		}
	}
	if(len == 13)
	{
		/* UTCTime: 50-99 are 19xx, as RFC 5280 */
		snprintf(out, 15, "%s%.12s", (t[0] >= '5' ? "19" : "20"), t);
	}
	else
	{
		snprintf(out, 15, "%.14s", t);
	}
	return 0;
}

void ca_time_format(const char* full, char out[16])
{
	/* UTCTime for 1950-2049, GeneralizedTime otherwise, as in the certificate */
	if(strncmp(full, "1950", 4) >= 0 && strncmp(full, "2050", 4) < 0)
	{
		snprintf(out, 16, "%.12sZ", full + 2);
	}
	else
	{
		snprintf(out, 16, "%.14sZ", full);
	}
}

void ca_time_now(char out[16])
{
	char full[15];
	time_t now = time(NULL);
	struct tm utc = *gmtime(&now);

	strftime(full, sizeof(full), "%Y%m%d%H%M%S", &utc);
	ca_time_format(full, out);
}

static const struct { const char* name; int code; } crl_reasons[] = {
	{ "unspecified", 0 },
	{ "keyCompromise", 1 },
	{ "CACompromise", 2 },
	{ "affiliationChanged", 3 },
	{ "superseded", 4 },
	{ "cessationOfOperation", 5 },
	{ "certificateHold", 6 },
	{ "removeFromCRL", 8 },
	{ NULL, -1 }
};

const char* ca_crl_reason_name(const char* name)
{
	for(int i = 0; crl_reasons[i].name != NULL; i++)
	{
		if(strcasecmp(crl_reasons[i].name, name) == 0)
		{
			return crl_reasons[i].name;
		}
	}
	return NULL;
}

int ca_crl_reason_code(const char* name)
{
	for(int i = 0; crl_reasons[i].name != NULL; i++)
	{
		if(strcasecmp(crl_reasons[i].name, name) == 0)
		{
			return crl_reasons[i].code;
		}
	}
	return -1;
}

int ca_revocation_parse(const char* field, char time[15], int* reason)
{
	const char* comma = strchr(field, ',');
	char date[16];
	size_t len = (comma == NULL ? strlen(field) : (size_t)(comma - field));

	*reason = -1;
	if(len >= sizeof(date))
	{
		return -1;
	}
	memcpy(date, field, len);
	date[len] = '\0';
	if(ca_time_expand(date, time) != 0)
	{
		return -1;
	}
	if(comma != NULL && (*reason = ca_crl_reason_code(comma + 1)) < 0)
	{
		return -1;
	}
	return 0;
}

static int db_date_expired(const char* date)
{
	char full[15];
	char now[15];
	time_t timenow;
	struct tm utc;

	if(ca_time_expand(date, full) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"Unrecognised database date: %s\n", (date == NULL ? "(null)" : date));
		return 0;
	}

	timenow = time(NULL);
	utc = *gmtime(&timenow);
	strftime(now, sizeof(now), "%Y%m%d%H%M%S", &utc);

	// Fixed-width digit strings compare chronologically
	return strcmp(now, full) > 0;
}

/* Write content to path.new. Returns 0, or -1 (logged, nothing left behind) */
static int write_new(const char* path, const char* content)
{
	char* tmp = clu_strcat(2, path, ".new");
	FILE* f = fopen(tmp, "w");
	int ok = (f != NULL);

	if(ok)
	{
		ok = (fputs(content, f) >= 0);
		ok = (fclose(f) == 0) && ok;
	}
	if(!ok)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't write %s: %s\n", tmp, strerror(errno));
		remove(tmp);
	}
	free(tmp);
	return ok ? 0 : -1;
}

/* Copy path to path.old, if path exists */
static int keep_old(const char* path)
{
	char* old = clu_strcat(2, path, ".old");
	size_t len;
	char* data = clu_read_file(path, &len);
	int ok = 1;

	if(data != NULL)
	{
		FILE* f = fopen(old, "w");
		ok = (f != NULL);
		if(ok)
		{
			ok = (fwrite(data, 1, len, f) == len);
			ok = (fclose(f) == 0) && ok;
		}
		if(!ok)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't write %s: %s\n", old, strerror(errno));
		}
		free(data);
	}
	free(old);
	return ok ? 0 : -1;
}

/* Rename path.new over path */
static int commit_new(const char* path)
{
	char* tmp = clu_strcat(2, path, ".new");
	int ret = rename(tmp, path);

	if(ret != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't rename %s to %s: %s\n", tmp, path, strerror(errno));
		remove(tmp);
	}
	free(tmp);
	return ret;
}

static void discard_new(const char* path)
{
	char* tmp = clu_strcat(2, path, ".new");
	remove(tmp);
	free(tmp);
}

/* Write each file to .new, then keep .old copies, then rename every .new into place */
static int commit_files(int n, const char* const paths[], const char* const contents[])
{
	int ret = -1;
	int i;

	for(i = 0; i < n && write_new(paths[i], contents[i]) == 0; i++);
	if(i == n)
	{
		for(i = 0; i < n && keep_old(paths[i]) == 0; i++);
	}
	if(i == n)
	{
		for(i = 0; i < n && commit_new(paths[i]) == 0; i++);
		ret = (i == n ? 0 : -1);
	}
	for(int j = 0; j < n; j++)
	{
		discard_new(paths[j]);
	}
	return ret;
}

static char* serial_content(const mbedtls_mpi* serial)
{
	char buf[1024];
	size_t olen = 0;
	int ret;

	if((ret = mbedtls_mpi_write_string(serial, 16, buf, sizeof(buf), &olen)) != 0)
	{
		clu_err(ret, "Formatting the serial");
		return NULL;
	}
	return clu_strcat(2, buf, "\n");
}

int ca_db_save(ca_db* db, int write_attr, const char* serial_path, const mbedtls_mpi* next_serial)
{
	const char* paths[3];
	const char* contents[3];
	int n = 0;
	char* content;
	size_t total = 1;
	size_t used = 0;
	char* attr = clu_strcat(2, db->path, ".attr");
	char* attr_content = clu_strcat(3, "unique_subject = ", (db->unique_subject ? db->unique_subject : "yes"), "\n");
	char* serial = NULL;
	int ret = -1;

	for(size_t i = 0; i < db->count; i++)
	{
		ca_db_entry* e = &db->entries[i];

		if(e->status[0] == 'V' && db_date_expired(e->expiration_date))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Certificate expired with serial: %s\n", e->serial);
			e->status[0] = 'E';
		}
		total += strlen(e->status) + strlen(e->expiration_date) + strlen(e->revocation_date) +
			strlen(e->serial) + strlen(e->filename) + strlen(e->dn) + CA_DB_FIELDS;
	}
	content = xmalloc(total);
	content[0] = '\0';
	for(size_t i = 0; i < db->count; i++)
	{
		ca_db_entry* e = &db->entries[i];
		used += (size_t)snprintf(content + used, total - used, "%s\t%s\t%s\t%s\t%s\t%s\n", e->status,
			e->expiration_date, e->revocation_date, e->serial, e->filename, e->dn);
	}

	if(serial_path == NULL || (serial = serial_content(next_serial)) != NULL)
	{
		if(serial != NULL)
		{
			paths[n] = serial_path;
			contents[n++] = serial;
		}
		paths[n] = db->path;
		contents[n++] = content;
		if(write_attr)
		{
			paths[n] = attr;
			contents[n++] = attr_content;
		}
		ret = commit_files(n, paths, contents);
	}
	free(serial);
	free(content);
	free(attr);
	free(attr_content);
	return ret;
}

char* ca_db_dn(const mbedtls_x509_name* name)
{
	char* out = xstrdup("");
	int merged = 0;

	for(const mbedtls_x509_name* cur = name; cur != NULL; cur = cur->next)
	{
		const char* sn = NULL;
		char numeric[128];
		char* value;
		size_t vlen = 0;

		if(cur->oid.p == NULL)
		{
			continue;
		}
		if(mbedtls_oid_get_attr_short_name(&cur->oid, &sn) != 0)
		{
			if(mbedtls_oid_get_numeric_string(numeric, sizeof(numeric), &cur->oid) < 0)
			{
				snprintf(numeric, sizeof(numeric), "UNKNOWN");
			}
			sn = numeric;
		}

		/* As openssl's X509_NAME_oneline: escape / and +, hex-escape other bytes */
		value = xmalloc(cur->val.len * 4 + 1);
		for(size_t i = 0; i < cur->val.len; i++)
		{
			unsigned char c = cur->val.p[i];
			if(c < 0x20 || c > 0x7E)
			{
				vlen += (size_t)sprintf(value + vlen, "\\x%02X", c);
			}
			else
			{
				if(c == '/' || c == '+')
				{
					value[vlen++] = '\\';
				}
				value[vlen++] = (char)c;
			}
		}
		value[vlen] = '\0';

		{
			/* Members of a multi-valued RDN are joined with + */
			char* part = clu_strcat(4, (merged ? "+" : "/"), sn, "=", value);
			clu_strappend(&out, part, NULL);
			free(part);
		}
		free(value);
		merged = cur->MBEDTLS_PRIVATE(next_merged);
	}
	return out;
}

int ca_serial_read(const char* path, mbedtls_mpi* serial)
{
	char* data = clu_read_file(path, NULL);
	int ret;

	if(data == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Can't read serial file %s: %s\n", path, strerror(errno));
		return -1;
	}
	data[strcspn(data, "\r\n")] = '\0';
	if((ret = mbedtls_mpi_read_string(serial, 16, clu_trim(data))) != 0)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Serial file %s doesn't hold a hex number\n", path);
	}
	free(data);
	return ret;
}

int ca_serial_write(const char* path, const mbedtls_mpi* next)
{
	char* content = serial_content(next);
	int ret = -1;

	if(content != NULL)
	{
		ret = commit_files(1, &path, (const char* const*)&content);
	}
	free(content);
	return ret;
}
