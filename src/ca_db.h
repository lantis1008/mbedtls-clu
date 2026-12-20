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

#ifndef MBEDTLSCLU_CA_DB
#define MBEDTLSCLU_CA_DB

#include <stddef.h>

#include "mbedtls/bignum.h"
#include "mbedtls/x509.h"

/* One index.txt line. revocation_date is "" when not revoked */
typedef struct ca_db_entry {
	char* status;
	char* expiration_date;
	char* revocation_date;
	char* serial;
	char* filename;
	char* dn;
} ca_db_entry;

typedef struct ca_db {
	char* path;
	ca_db_entry* entries;
	size_t count;
	size_t cap;
	int unique_subject;		/* from .attr: 1 or 0, -1 if not given */
} ca_db;

void ca_db_init(ca_db* db);
void ca_db_free(ca_db* db);

/* Read path and path.attr (which may be missing). Every line must have 6 fields. Logs and returns -1 on error */
int ca_db_load(ca_db* db, const char* path);

/* openssl's parse_yes_or_no: y/t/1/on is 1, n/f/0/off is 0, else (or NULL) def */
int ca_yes_no(const char* s, int def);

/* Mark valid entries past their expiry E, logging "<serial>=Expired" as openssl. Returns how many */
size_t ca_db_update(ca_db* db);

/* Entry with this hex serial (any case), or NULL */
ca_db_entry* ca_db_find_serial(ca_db* db, const char* serial);
/* Non-zero if a valid (V) entry has this DN, as openssl's unique_subject check */
int ca_db_subject_in_use(const ca_db* db, const char* dn);
/* Append a valid entry */
void ca_db_add(ca_db* db, const char* expiration_date, const char* serial, const char* dn);

/*
 * Write the database, .attr if write_attr, and
 * next_serial to serial_path if given. Every file is written to .new before
 * any is replaced; each current file is copied to .old and .new renamed over
 * it, so a complete file always exists. Returns 0 or -1.
 */
int ca_db_save(ca_db* db, int write_attr, const char* serial_path, const mbedtls_mpi* next_serial);

/* YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ to YYYYMMDDHHMMSS (YY >= 50 is 19YY). 0 or -1 */
int ca_time_expand(const char* t, char out[15]);
/* YYYYMMDDHHMMSS as openssl stores it: YYMMDDHHMMSSZ for 1950-2049, else YYYYMMDDHHMMSSZ */
void ca_time_format(const char* full, char out[16]);
/* The current UTC time, as ca_time_format */
void ca_time_now(char out[16]);

/* The CRLReason code for an openssl -crl_reason name (any case), or -1 */
int ca_crl_reason_code(const char* name);
/* The canonical spelling of a reason name, as openssl stores it, or NULL */
const char* ca_crl_reason_name(const char* name);
/*
 * Split a revocation column ("date" or "date,reason") into the full
 * YYYYMMDDHHMMSS time and a reason code (-1 if none). 0 or -1
 */
int ca_revocation_parse(const char* field, char time[15], int* reason);

/* Read the hex serial file */
int ca_serial_read(const char* path, mbedtls_mpi* serial);
/* Write next to the serial file the same way, keeping the old one as .old */
int ca_serial_write(const char* path, const mbedtls_mpi* next);

#endif
