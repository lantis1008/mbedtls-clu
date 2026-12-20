/* ca -		Certificate Authority
 *				This utility attempts to be syntax compatible with the equivalent
 *				openssl utlility: openssl ca etc...
 * 			Originally created for the Gargoyle Web Interface
 *
 * 			Created By Michael Gray
 * 			http://www.lantisproject.com
 *
 *			Based on example mbedtls/programs/x509/cert_write.c
 *			Copyright The Mbed TLS Contributors
 *			Licensed under the Apache License, Version 2.0
 *			http://www.apache.org/licenses/LICENSE-2.0
 *
 * Copyright © 2024 by Michael Gray <support@lantisproject.com>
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

#include "ca.h"

#include <sys/stat.h>

#define DFL_FILENAME            "keyfile.key"
#define DFL_PASSWORD            NULL
#define DFL_DEBUG_LEVEL         0
#define DFL_OUTPUT_FILENAME     "cert.req"
#define DFL_SUBJECT_NAME        "CN=Cert,O=mbed TLS,C=UK"
#define DFL_KEY_USAGE           0
#define DFL_EXT_KEY_USAGE       0
#define DFL_FORCE_KEY_USAGE     0
#define DFL_NS_CERT_TYPE        0
#define DFL_FORCE_NS_CERT_TYPE  0
#define DFL_MD_ALG              MBEDTLS_MD_SHA256

#define DFL_SERIAL				"1"
#define DFL_DAYS				365
#define DFL_CRL_DAYS            180
#define DFL_VERSION				MBEDTLS_X509_CRT_VERSION_3

#define USAGE \
    "\n usage: ca [options] [certreq]\n"																	\
    "\n\n General options:\n"																				\
    "    -help					Display this summary\n"														\
    "    -in infile				The input cert request\n"													\
    "    -inform PEM|DER		CSR input format (DER or PEM); default PEM\n"								\
    "    -out outfile			Output file (default: stdout)\n"								\
	"\n\n Configuration options:\n"																			\
    "    -config infile			Filepath to config file\n"													\
    "							NOTE: Command line parameters will override any config file equivalents\n"	\
    "							If omitted, MBEDTLS_CONF (or OPENSSL_CONF) is used\n"				\
	"\n\n Certificate options:\n"																			\
    "    -startdate val			Cert notBefore, YYMMDDHHMMSSZ\n"											\
    "    -enddate val			Cert notAfter, YYMMDDHHMMSSZ\n"												\
    "    -days +int				Number of days the cert is valid for\n"										\
    "    -extfile infile			Config file with the extensions to add\n"							\
    "    -extensions val			Extension section (override value in config file)\n"					\
    "    -policy val			The policy section (override value in config file)\n"					\
    "    -preserveDN			Keep the request's subject as it is\n"									\
    "    -noemailDN			Leave emailAddress out of the subject\n"								\
    "    -notext				Don't write the cert's text ahead of it\n"										\
    "    -outdir dir			Where to keep a copy of the cert (default: new_certs_dir)\n"				\
    "    -dateopt val			Accepted (rfc_822 or iso_8601): only openssl's progress messages use it\n"	\
	"\n\n Signing options:\n"																				\
    "    -md val				Digest to use, such as sha256\n"											\
    "    -keyfile val			The CA private key\n"														\
    "    -passin val			CA key pass phrase source (pass:, file: or env:)\n"								\
    "    -cert infile			The CA cert\n"																\
	"\n\n Revocation options:\n"																			\
	"    -gencrl				Generate a new CRL\n"														\
	"    -crl_reason val		Revocation reason, such as keyCompromise\n"														\
	"    -crldays +int			Days until the next CRL is due\n"											\
	"    -crlhours +int			Hours until the next CRL is due\n"											\
	"    -crlsec +int			Seconds until the next CRL is due\n"											\
	"    -crlexts val			CRL extension section (override value in config file)\n"					\
	"    -revoke infile			Revoke a cert (given in file)\n"											\
	"    -updatedb				Mark expired database entries\n"										\
	"    -status val			Shows the certificate status given the serial number\n"				\
	"\n\n Parameters:\n"																					\
	"    certreq				Certificate request to be signed (optional)\n"

#if !defined(MBEDTLS_X509_CRL_PARSE_C) || !defined(MBEDTLS_X509_CRT_WRITE_C) || \
    !defined(MBEDTLS_X509_CRT_PARSE_C) || !defined(MBEDTLS_FS_IO) || \
    !defined(MBEDTLS_ENTROPY_C) || !defined(MBEDTLS_CTR_DRBG_C) || \
    !defined(MBEDTLS_ERROR_C) || !defined(MBEDTLS_SHA256_C) || \
    !defined(MBEDTLS_PEM_WRITE_C)
int ca_main(void)
{
    mbedtls_printf("MBEDTLS_X509_CRL_PARSE_C and/or MBEDTLS_X509_CRT_WRITE_C and/or MBEDTLS_X509_CRT_PARSE_C and/or "
                   "MBEDTLS_FS_IO and/or MBEDTLS_SHA256_C and/or "
                   "MBEDTLS_ENTROPY_C and/or MBEDTLS_CTR_DRBG_C and/or "
                   "MBEDTLS_ERROR_C not defined.\n");
    mbedtls_exit(0);
}
#else


/*
 * Returns 1 if a database date (UTCTime YYMMDDHHMMSSZ or GeneralizedTime
 * YYYYMMDDHHMMSSZ) is in the past, 0 otherwise or if unparseable.
 * Two-digit years follow strptime's %y rule (00-68 -> 20xx).
 */
static int crl_der(void* crl, unsigned char* buf, size_t size, clu_rng* rng)
{
	return clu_x509write_crl_der((clu_x509write_crl*)crl, buf, size,
									 mbedtls_ctr_drbg_random, &rng->ctr_drbg);
}

//int main(int argc, char** argv)
/* Options openssl has that we deliberately don't: the config file covers them */
static int opt_unsupported(void* ctx, const char* name, const char* value)
{
	(void)ctx;
	(void)value;
	mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: %s is not supported; set it in the config file\n", name);
	return -1;
}

static void name_list_free(mbedtls_x509_name* n)
{
	while(n != NULL)
	{
		mbedtls_x509_name* next = n->next;
		free(n);
		n = next;
	}
}

/* Append a shallow copy of one name entry */
static void name_push(mbedtls_x509_name*** tail, const mbedtls_x509_name* from, int keep_merged)
{
	mbedtls_x509_name* n = xmalloc(sizeof(*n));

	memset(n, 0, sizeof(*n));
	n->oid = from->oid;
	n->val = from->val;
	n->MBEDTLS_PRIVATE(next_merged) = keep_merged ? from->MBEDTLS_PRIVATE(next_merged) : 0;
	**tail = n;
	*tail = &n->next;
}

static int name_is(const mbedtls_x509_name* n, const unsigned char* oid, size_t len)
{
	return n->oid.p != NULL && n->oid.len == len && memcmp(n->oid.p, oid, len) == 0;
}

/*
 * As openssl's do_body: the subject built from the request by the policy section, in its order,
 * each entry its own RDN and unlisted fields dropped; or with preserve the request's own. A "match"
 * field takes the CA's entry. emailAddress is then dropped unless email_dn. The entries point into
 * req and ca. Logs and returns -1 on error
 */
static int ca_policy_subject(const clu_conf* conf, const char* policy, const mbedtls_x509_name* req,
	const mbedtls_x509_name* ca, int preserve, int email_dn, mbedtls_x509_name** out)
{
	mbedtls_x509_name* head = NULL;
	mbedtls_x509_name** tail = &head;
	size_t pos = 0;
	const char* key;
	const char* rule;

	while(clu_conf_next(conf, policy, &pos, &key, &rule))
	{
		const unsigned char* oid;
		size_t oid_len;
		int tag;
		int found = 0;
		int match = (strcmp(rule, "match") == 0);

		if(clu_name_attr_find(key, &oid, &oid_len, &tag) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s:unknown object type in 'policy' configuration\n", key);
			goto fail;
		}
		if(!match && strcmp(rule, "optional") != 0 && strcmp(rule, "supplied") != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s:invalid type in 'policy' configuration\n", rule);
			goto fail;
		}
		for(const mbedtls_x509_name* r = req; r != NULL; r = r->next)
		{
			const mbedtls_x509_name* c;
			const mbedtls_x509_name* last = NULL;

			if(!name_is(r, oid, oid_len))
			{
				continue;
			}
			found = 1;
			if(!match)
			{
				name_push(&tail, r, 0);
				continue;
			}
			for(c = ca; c != NULL; c = c->next)
			{
				if(name_is(c, oid, oid_len))
				{
					last = c;
					if(c->val.tag == r->val.tag && c->val.len == r->val.len &&
						memcmp(c->val.p, r->val.p, r->val.len) == 0)
					{
						break;
					}
				}
			}
			if(last == NULL)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "The %s field does not exist in the CA certificate,\n"
					"the 'policy' is misconfigured\n", key);
				goto fail;
			}
			if(c == NULL)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "The %s field is different between\n"
					"CA certificate (%.*s) and the request (%.*s)\n", key, (int)last->val.len, last->val.p,
					(int)r->val.len, r->val.p);
				goto fail;
			}
			name_push(&tail, c, 0);
		}
		if(!found && match)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "The mandatory %s field was missing\n", key);
			goto fail;
		}
		if(!found && strcmp(rule, "supplied") == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "The %s field needed to be supplied and was missing\n", key);
			goto fail;
		}
	}
	if(preserve)
	{
		name_list_free(head);
		head = NULL;
		tail = &head;
		for(const mbedtls_x509_name* r = req; r != NULL; r = r->next)
		{
			if(r->oid.p != NULL)
			{
				name_push(&tail, r, 1);
			}
		}
	}
	if(!email_dn)
	{
		for(mbedtls_x509_name** n = &head; *n != NULL; )
		{
			if(name_is(*n, (const unsigned char*)MBEDTLS_OID_PKCS9_EMAIL, MBEDTLS_OID_SIZE(MBEDTLS_OID_PKCS9_EMAIL)))
			{
				mbedtls_x509_name* gone = *n;
				*n = gone->next;
				free(gone);
			}
			else
			{
				n = &(*n)->next;
			}
		}
	}
	*out = head;
	return 0;

fail:
	name_list_free(head);
	return -1;
}

static int accept_any_ext(void* ctx, mbedtls_x509_crt const* crt, mbedtls_x509_buf const* oid, int critical,
	const unsigned char* p, const unsigned char* end)
{
	(void)ctx; (void)crt; (void)oid; (void)critical; (void)p; (void)end;
	return 0;
}

/* -status, as openssl's get_certificate_status: stderr only; openssl then exits 1 whatever the answer */
static void ca_status(const char* database, const char* serial_in)
{
	static const struct { char type; const char* name; } types[] = {
		{ 'V', "Valid" }, { 'R', "Revoked" }, { 'E', "Expired" }, { 'S', "Suspended" },
	};
	size_t n = strlen(serial_in);
	char* serial = xmalloc(n + 2);
	const ca_db_entry* e;
	ca_db db;
	int ok = 0;

	ca_db_init(&db);
	if(database == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: -status needs a database in the config\n");
		free(serial);
		return;
	}
	if(ca_db_load(&db, database) != 0)
	{
		free(serial);
		ca_db_free(&db);
		return;
	}
	/* An odd number of digits gets a leading zero */
	snprintf(serial, n + 2, "%s%s", (n % 2 ? "0" : ""), serial_in);
	clu_str_upper(serial);
	if((e = ca_db_find_serial(&db, serial)) == NULL)
	{
		fprintf(stderr, "Serial %s not present in db.\n", serial);
	}
	else
	{
		size_t i;
		for(i = 0; i < sizeof(types) / sizeof(types[0]) && types[i].type != e->status[0]; i++)
		{
		}
		if(i < sizeof(types) / sizeof(types[0]))
		{
			fprintf(stderr, "%s=%s (%c)\n", serial, types[i].name, e->status[0]);
			ok = 1;
		}
		else
		{
			fprintf(stderr, "%s=Unknown (%c).\n", serial, e->status[0]);
		}
	}
	if(!ok)
	{
		fprintf(stderr, "Error verifying serial %s!\n", serial_in);
	}
	free(serial);
	ca_db_free(&db);
}

/* As openssl's write_new_certificate: X509_print's text (unless -notext), then the PEM; closes f */
static int write_issued(FILE* f, const char* path, const mbedtls_x509_crt* crt, int notext)
{
	clu_nameopt compat = { 0, 0 };

	clu_opt_nameopt(&compat, "-nameopt", "compat");
	if(!notext && clu_crt_print_text(f, crt, &compat, 0) != 0)
	{
		if(path != NULL)
		{
			fclose(f);
		}
		return -1;
	}
	return clu_write_der_to(f, path, FORMAT_PEM, "CERTIFICATE", crt->raw.p, crt->raw.len);
}

int ca_main(int argc, char** argv, int argi)
{
    int ret = 1;
    int exit_code = MBEDTLS_EXIT_FAILURE;
    mbedtls_x509_crt issuer_crt, revoke_crt;
    mbedtls_pk_context loaded_issuer_key, loaded_subject_key;
    mbedtls_pk_context *issuer_key = &loaded_issuer_key,
                       *subject_key = &loaded_subject_key;
    char buf[1024];
#if defined(MBEDTLS_X509_CSR_PARSE_C)
    mbedtls_x509_csr csr;
#endif
    mbedtls_x509write_cert crt;
    mbedtls_mpi serial;
    mbedtls_mpi crlnumber;
    clu_x509write_crl crl;
    clu_rng rng;
    const char *pers = "ca";
	
	const char* csr_infile = NULL;
	int input_csr_format = FORMAT_PEM;
	const char* outfile = NULL;
	const char* conffile = NULL;
	const char* conffilein = NULL;
	const char* startdate_in = NULL;
	const char* enddate_in = NULL;
	const char* daysin = NULL;
	const char* md_alg_in = NULL;
	mbedtls_md_type_t md_alg;
	const char* md_alg_name = NULL;
	const char* key_filein = NULL;
	char* key_passin = NULL;
	const char* cacrt_filein = NULL;
	const char* crtrevoke_in = NULL;
	int gencrl = 0;
	const char* crldays_in = NULL;
	const char* crlhours_in = NULL;
	const char* crlsec_in = NULL;
	const char* crlexts_in = NULL;
	const char* crl_reason_in = NULL;
	const char* crl_reason = NULL;
	const char* extfile_in = NULL;
	const char* extensions_in = NULL;
	
	int version = DFL_VERSION;
	int days = 0;
	char time_notbefore[256];
	char time_notafter[256];
	
	clu_conf* conf = NULL;
	clu_conf* extconf = NULL;
	const char* ca_section = NULL;
	const char* ext_section = NULL;
	const char* extfile_section = NULL;
	clu_ext_source ext_src;
	const char* conf_private_key = NULL;
	const char* conf_certificate = NULL;
	const char* conf_default_md = NULL;
	const char* conf_database = NULL;
	const char* conf_serial = NULL;
	const char* conf_default_days = NULL;
	const char* conf_default_crl_days = NULL;
	const char* conf_default_crl_hours = NULL;
	const char* conf_crl_extensions = NULL;
	const char* conf_crlnumber = NULL;
	const char* conf_new_certs_dir = NULL;
	const char* new_certs_dir = NULL;
	const char* conf_unique_subject = NULL;
	const char* conf_policy = NULL;
	const char* conf_email_in_dn = NULL;
	mbedtls_x509_name* subject = NULL;
	
	ca_db db;
	char* db_dn = NULL;
	FILE* crt_out = NULL;
	FILE* new_out = NULL;
	char* new_path = NULL;
	mbedtls_x509_crt issued;
	unsigned char* crt_buf = NULL;
	unsigned char* crt_der = NULL;
	size_t crt_len = 0;

    /*
     * Set to sane values
     */
    mbedtls_x509write_crt_init(&crt);
    mbedtls_pk_init(&loaded_issuer_key);
    mbedtls_pk_init(&loaded_subject_key);
    mbedtls_mpi_init(&serial);
    mbedtls_mpi_init(&crlnumber);
    clu_x509write_crl_init(&crl);
    clu_rng_init(&rng);
    ca_db_init(&db);
#if defined(MBEDTLS_X509_CSR_PARSE_C)
    mbedtls_x509_csr_init(&csr);
#endif
    mbedtls_x509_crt_init(&issuer_crt);
    mbedtls_x509_crt_init(&revoke_crt);
    mbedtls_x509_crt_init(&issued);
    memset(buf, 0, 1024);

	
	// Accepted for openssl compatibility: -batch (the only mode), -utf8 (not
	// supported), and -verbose, -quiet and -dateopt, which only change messages we don't print
	int ignored = 0;
	int notext = 0;
	int updatedb = 0;
	const char* status_serial = NULL;
	const char* policy_in = NULL;
	int preserve = 0;
	int noemail = 0;
	const char* outdir_in = NULL;
	const char* certreq = NULL;
	const clu_opt opts[] = {
		{ "-batch",      CLU_OPT_FLAG,   &ignored,          1, NULL },
		{ "-utf8",       CLU_OPT_FLAG,   &ignored,          1, NULL },
		{ "-verbose",    CLU_OPT_FLAG,   &ignored,          1, NULL },
		{ "-quiet",      CLU_OPT_FLAG,   &ignored,          1, NULL },
		{ "-dateopt",    CLU_OPT_FN_ARG, &ignored,          0, clu_opt_dateopt },
		{ "-notext",     CLU_OPT_FLAG,   &notext,           1, NULL },
		{ "-updatedb",   CLU_OPT_FLAG,   &updatedb,         1, NULL },
		{ "-status",     CLU_OPT_STR,    &status_serial,    0, NULL },
		{ "-outdir",     CLU_OPT_STR,    &outdir_in,        0, NULL },
		{ "-in",         CLU_OPT_STR,    &csr_infile,       0, NULL },
		{ "-inform",     CLU_OPT_FORMAT, &input_csr_format, 0, NULL },
		{ "-out",        CLU_OPT_STR,    &outfile,          0, NULL },
		{ "-config",     CLU_OPT_STR,    &conffilein,       0, NULL },
		{ "-name",       CLU_OPT_FN_ARG, NULL,              0, opt_unsupported },
		{ "-section",    CLU_OPT_FN_ARG, NULL,              0, opt_unsupported },
		{ "-policy",     CLU_OPT_STR,    &policy_in,        0, NULL },
		{ "-preserveDN", CLU_OPT_FLAG,   &preserve,         1, NULL },
		{ "-noemailDN",  CLU_OPT_FLAG,   &noemail,          1, NULL },
		{ "-crl_reason", CLU_OPT_STR,    &crl_reason_in,    0, NULL },
		{ "-startdate",  CLU_OPT_STR,    &startdate_in,     0, NULL },
		{ "-enddate",    CLU_OPT_STR,    &enddate_in,       0, NULL },
		{ "-days",       CLU_OPT_STR,    &daysin,           0, NULL },
		{ "-md",         CLU_OPT_STR,    &md_alg_in,        0, NULL },
		{ "-keyfile",    CLU_OPT_STR,    &key_filein,       0, NULL },
		{ "-passin",     CLU_OPT_FN_ARG, &key_passin,       0, clu_opt_passphrase },
		{ "-cert",       CLU_OPT_STR,    &cacrt_filein,     0, NULL },
		{ "-revoke",     CLU_OPT_STR,    &crtrevoke_in,     0, NULL },
		{ "-gencrl",     CLU_OPT_FLAG,   &gencrl,           1, NULL },
		{ "-crldays",    CLU_OPT_STR,    &crldays_in,       0, NULL },
		{ "-crl_days",   CLU_OPT_STR,    &crldays_in,       0, NULL },
		{ "-crlhours",   CLU_OPT_STR,    &crlhours_in,      0, NULL },
		{ "-crlsec",     CLU_OPT_STR,    &crlsec_in,        0, NULL },
		{ "-crlexts",    CLU_OPT_STR,    &crlexts_in,       0, NULL },
		{ "-extfile",    CLU_OPT_STR,    &extfile_in,       0, NULL },
		{ "-extensions", CLU_OPT_STR,    &extensions_in,    0, NULL },
		{ NULL }
	};
	clu_opts parser = { "ca", opts, NULL, NULL, &certreq, 1, 0 };

	switch(clu_parse_opts(argc, argv, argi, &parser))
	{
		case CLU_OPTS_HELP:
			clu_usage(USAGE, 1);
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		case CLU_OPTS_ERROR:
			goto exit;
	}
	(void)ignored;
	if(crl_reason_in != NULL && (crl_reason = ca_crl_reason_name(crl_reason_in)) == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Unknown CRL reason %s\n", crl_reason_in);
		goto exit;
	}
	if(certreq != NULL)
	{
		if(csr_infile != NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Give the certificate request with -in or as an argument, not both\n");
			goto exit;
		}
		csr_infile = certreq;
	}
	if(gencrl && crtrevoke_in != NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: -gencrl and -revoke cannot be used together\n");
		goto exit;
	}
	if(daysin != NULL && (startdate_in != NULL || enddate_in != NULL))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Use -days or -startdate/-enddate, not both\n");
		goto exit;
	}
	// Without -out the certificate or CRL goes to stdout, as with openssl
	if(csr_infile == NULL && crtrevoke_in == NULL && !gencrl && !updatedb && status_serial == NULL)
	{
		clu_usage(USAGE, 0);
		goto exit;
	}
	
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: csr_infile: %s\n", csr_infile);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: input_csr_format: %s\n", (input_csr_format == FORMAT_PEM ? "PEM" : "DER"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: outfile: %s\n", outfile);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: conffilein: %s\n", conffilein);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: startdate_in: %s\n", startdate_in);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: enddate_in: %s\n", enddate_in);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: daysin: %s\n", daysin);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: md_alg_in: %s\n", md_alg_in);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: key_filein: %s\n", key_filein);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: key_passin: %s\n", (key_passin ? "(set)" : "(null)"));
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: cacrt_filein: %s\n", cacrt_filein);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: crtrevoke_in: %s\n", crtrevoke_in);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"cl: gencrl: %d\n", gencrl);
	
	conffile = clu_resolve_config(conffilein);
	
	if(conffile != NULL && (conf = clu_conf_load(conffile)) == NULL)
	{
		goto exit;
	}
	if(extfile_in != NULL && (extconf = clu_conf_load(extfile_in)) == NULL)
	{
		goto exit;
	}
	if(conf != NULL && !clu_conf_has_section(conf, "ca"))
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_WARNING,"[ ca ] not found in config file\n");
	}
	ca_section = clu_conf_get_section(conf, "ca", "default_ca");
	if(ca_section != NULL)
	{
		conf_private_key = clu_conf_get(conf, ca_section, "private_key");
		conf_certificate = clu_conf_get(conf, ca_section, "certificate");
		conf_default_md = clu_conf_get(conf, ca_section, "default_md");
		conf_new_certs_dir = clu_conf_get(conf, ca_section, "new_certs_dir");
		conf_unique_subject = clu_conf_get(conf, ca_section, "unique_subject");
		conf_policy = clu_conf_get(conf, ca_section, "policy");
		conf_email_in_dn = clu_conf_get(conf, ca_section, "email_in_dn");
		conf_database = clu_conf_get(conf, ca_section, "database");
		conf_serial = clu_conf_get(conf, ca_section, "serial");
		conf_default_days = clu_conf_get(conf, ca_section, "default_days");
		conf_default_crl_days = clu_conf_get(conf, ca_section, "default_crl_days");
		conf_default_crl_hours = clu_conf_get(conf, ca_section, "default_crl_hours");
		conf_crl_extensions = clu_conf_get(conf, ca_section, "crl_extensions");
		conf_crlnumber = clu_conf_get(conf, ca_section, "crlnumber");
		ext_section = clu_conf_get(conf, ca_section, "x509_extensions");
	}
	/* As openssl: -extensions names the section, in -extfile if given; else -extfile's "extensions" key, or its default section */
	memset(&ext_src, 0, sizeof(ext_src));
	if(extconf != NULL)
	{
		extfile_section = (extensions_in != NULL ? extensions_in : clu_conf_get_in(extconf, NULL, "extensions"));
		if(csr_infile != NULL && extfile_section != NULL && !clu_conf_has_section(extconf, extfile_section))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error checking certificate extensions from extfile section %s\n", extfile_section);
			goto exit;
		}
	}
	else
	{
		ext_section = (extensions_in != NULL ? extensions_in : ext_section);
		if(csr_infile != NULL && ext_section != NULL && !clu_conf_has_section(conf, ext_section))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error checking certificate extension config section %s\n", ext_section);
			goto exit;
		}
	}
	if(clu_ext_copy_parse(clu_conf_get(conf, ca_section, "copy_extensions"), &ext_src.copy) != 0)
	{
		goto exit;
	}
	ext_src.conf = conf;
	ext_src.section = ext_section;
	ext_src.override = extconf;
	ext_src.override_section = extfile_section;
	ext_src.issuer_crt = &issuer_crt;
	ext_src.request = &csr;

	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: default_ca %s\n", ca_section);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: x509_extensions %s\n", ext_section);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: database %s\n", conf_database);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: serial %s\n", conf_serial);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: certificate %s\n", conf_certificate);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: private_key %s\n", conf_private_key);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: default_days %s\n", conf_default_days);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: default_crl_days %s\n", conf_default_crl_days);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"conf: default_md %s\n", conf_default_md);
	
	
	/* -status needs only the database, and does nothing else */
	if(status_serial != NULL)
	{
		ca_status(conf_database, status_serial);
		goto exit;
	}

	// Set the CA keyfile
	if(key_filein == NULL && conf_private_key == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: No CA key: use -keyfile, or set private_key in the config\n");
		goto exit;
	}
	else if(key_filein == NULL && conf_private_key != NULL)
	{
		// Config file had a value, use it
		key_filein = conf_private_key;
	}
	
	// Set the CA certfile
	if(cacrt_filein == NULL && conf_certificate == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: No CA certificate: use -cert, or set certificate in the config\n");
		goto exit;
	}
	else if(cacrt_filein == NULL && conf_certificate != NULL)
	{
		// Config file had a value, use it
		cacrt_filein = conf_certificate;
	}
	
	// Set the md
	if(md_alg_in == NULL && conf_default_md == NULL)
	{
		mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: No digest: use -md, or set default_md in the config\n");
		goto exit;
	}
	else if(md_alg_in == NULL && conf_default_md != NULL)
	{
		// Config file had a value, use it
		md_alg_in = conf_default_md;
	}
	// Now check md is valid
	if(md_alg_in != NULL)
	{
		char* md = xstrdup(md_alg_in);
		const mbedtls_md_info_t* md_info;
		// Compatibility with openssl-util lowercase digests
		clu_str_upper(md);
		
		md_info = mbedtls_md_info_from_string(md);
		free(md);
		if (md_info == NULL) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Invalid digest: %s\n", md_alg_in);
			goto exit;
		}
		md_alg = mbedtls_md_get_type(md_info);
		md_alg_name = mbedtls_md_get_name(md_info);
	}
	
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Final digest: %s\n", md_alg_name);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Final cakeyfile: %s\n", key_filein);
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"Final cacrt: %s\n", cacrt_filein);
	
	/*
     * -1. Read the database
     */
	if(conf_database != NULL && ca_db_load(&db, conf_database) != 0)
	{
		goto exit;
	}
	mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"CA DB Size: %lu\n", (unsigned long)db.count);
	/* As openssl: index.txt.attr, else the config, else yes */
	if(db.unique_subject < 0)
	{
		db.unique_subject = ca_yes_no(conf_unique_subject, 1);
	}

	/*
	 * -0.5. -updatedb: mark expired entries first, as openssl
	 */
	if(updatedb)
	{
		if(conf_database == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: -updatedb needs a database in the config\n");
			goto exit;
		}
		if(ca_db_update(&db) > 0 && ca_db_save(&db, 1, NULL, NULL) != 0)
		{
			goto exit;
		}
		if(csr_infile == NULL && crtrevoke_in == NULL && !gencrl)
		{
			exit_code = MBEDTLS_EXIT_SUCCESS;
			goto exit;
		}
	}
	
	
	/*
     * 0. Seed the PRNG
     */
    if ((ret = clu_rng_seed(&rng, pers)) != 0) {
    	goto exit;
    }
	
	if(crtrevoke_in != NULL)
	{
		// Doing a revoke
		// Parse Certificate to be revoked
		//
		/*
		 * 1.0. Load the certificates
		 */
		char serialbuf[256];
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the certificate to be revoked ...");
		fflush(stdout);

		if ((ret = mbedtls_x509_crt_parse_file(&revoke_crt, crtrevoke_in)) != 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crt_parse_file "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		ret = mbedtls_x509_serial_gets(serialbuf, 256, &revoke_crt.serial);
		if (ret < 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_serial_gets "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		char* serialbuf_stripped = clu_replace(serialbuf, ":", "");
		strncpy(serialbuf, serialbuf_stripped, sizeof(serialbuf) - 1);
		serialbuf[sizeof(serialbuf) - 1] = '\0';
		free(serialbuf_stripped);

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"Serial to be revoked: %s\n",serialbuf);
		ca_db_entry* entry = ca_db_find_serial(&db, serialbuf);
		if(entry == NULL)
		{
			ret = -1;
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR,"Could not locate serial %s in database\n", serialbuf);
			goto exit;
		}
		if(entry->status[0] == 'R')
		{
			ret = -1;
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Already revoked, serial number %s\n", entry->serial);
			goto exit;
		}
		{
			char revoke[16];
			ca_time_now(revoke);
			entry->status[0] = 'R';
			free(entry->revocation_date);
			entry->revocation_date = (crl_reason == NULL ? xstrdup(revoke) : clu_strcat(3, revoke, ",", crl_reason));
		}
		
		/*
		 * 1.1. Writing the updated database
		 */
		if((ret = ca_db_save(&db, 0, NULL, NULL)) != 0)
		{
			goto exit;
		}
	}
	else if(gencrl)
	{
		const char* crl_section = (crlexts_in != NULL ? crlexts_in : conf_crl_extensions);
		long crl_secs = 0;
		char time_thisupdate[16];
		char time_nextupdate[16];
		time_t timenow = time(NULL);
		struct tm tm;

		/* As openssl: v2 only for a crl_extensions section, a crlnumber file or a revocation reason */
		int crl_v2 = (crl_section != NULL || conf_crlnumber != NULL);
		if(crl_section != NULL && !clu_conf_has_section(conf, crl_section))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error checking CRL extension section %s\n", crl_section);
			goto exit;
		}
		if(conf_crlnumber != NULL && ca_serial_read(conf_crlnumber, &crlnumber) != 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "error while loading CRL number\n");
			goto exit;
		}
		if(crldays_in == NULL && crlhours_in == NULL && crlsec_in == NULL)
		{
			crldays_in = conf_default_crl_days;
			crlhours_in = conf_default_crl_hours;
		}
		crl_secs = (crldays_in != NULL ? atol(crldays_in) * 86400L : 0) +
			(crlhours_in != NULL ? atol(crlhours_in) * 3600L : 0) +
			(crlsec_in != NULL ? atol(crlsec_in) : 0);
		if(crl_secs == 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "cannot lookup how long until the next CRL is issued\n");
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"CRL seconds: %ld\n", crl_secs);
		tm = *gmtime(&timenow);
		strftime(time_thisupdate, sizeof(time_thisupdate), "%Y%m%d%H%M%S", &tm);
		timenow += crl_secs;
		tm = *gmtime(&timenow);
		strftime(time_nextupdate, sizeof(time_nextupdate), "%Y%m%d%H%M%S", &tm);

		clu_x509write_crl_set_validity(&crl, time_thisupdate, time_nextupdate);

		// Parse CA (issuer) certificate
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the CA (issuer) certificate ...");
		fflush(stdout);

		if ((ret = mbedtls_x509_crt_parse_file(&issuer_crt, cacrt_filein)) != 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crt_parse_file "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		if ((ret = clu_x509_copy_name(&crl.issuer, &issuer_crt.subject)) != 0) {
			clu_err(ret, "Copying the CA name");
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the issuer key ...");
		fflush(stdout);

		ret = mbedtls_pk_parse_keyfile(&loaded_issuer_key, key_filein,
									   key_passin, mbedtls_ctr_drbg_random, &rng.ctr_drbg);
		if (ret != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_INFO, " failed\n");
			clu_err(ret, "Loading the CA private key");
			goto exit;
		}

		// Check if key and issuer certificate match
		//
		if (mbedtls_pk_check_pair(&issuer_crt.pk, issuer_key,
									mbedtls_ctr_drbg_random, &rng.ctr_drbg) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  issuer_key does not match "
						   "issuer certificate\n\n");
			goto exit;
		}

		clu_x509write_crl_set_issuer_key(&crl, issuer_key);
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		clu_x509write_crl_set_md_alg(&crl, md_alg);

		/*
		 * 1.1. The section's extensions, then the CRL number
		 */
		if(crl_section != NULL)
		{
			clu_ext_source crl_src;
			memset(&crl_src, 0, sizeof(crl_src));
			crl_src.conf = conf;
			crl_src.section = crl_section;
			crl_src.issuer_crt = &issuer_crt;
			if((ret = clu_x509_add_crl_extensions(&crl, &crl_src)) != 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Error adding CRL extensions from section %s\n", crl_section);
				goto exit;
			}
		}
		if(conf_crlnumber != NULL)
		{
			unsigned char num[MBEDTLS_MPI_MAX_SIZE + 8];
			unsigned char* c = num + sizeof(num);
			int len = mbedtls_asn1_write_mpi(&c, num, &crlnumber);
			if(len < 0 || (ret = clu_x509write_crl_set_extension(&crl, MBEDTLS_OID_CRL_NUMBER,
				MBEDTLS_OID_SIZE(MBEDTLS_OID_CRL_NUMBER), 0, c, (size_t)len)) != 0)
			{
				clu_err(len < 0 ? len : ret, "Adding the CRL number");
				goto exit;
			}
		}

		/*
		 * 1.2. Write revoked certificate records
		 */
		for(size_t x = 0; x < db.count; x++)
		{
			if(db.entries[x].status[0] == 'R')
			{
				// Revoked, add an entry to CRL
				char revoked_at[15];
				int reason;
				if(ca_revocation_parse(db.entries[x].revocation_date, revoked_at, &reason) != 0)
				{
					ret = -1;
					mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Bad revocation date %s for serial %s in the database\n",
						db.entries[x].revocation_date, db.entries[x].serial);
					goto exit;
				}
				if ((ret = clu_x509write_crl_add_revoked_cert(&crl,db.entries[x].serial,revoked_at,reason)) != 0) {
					mbedtls_strerror(ret, buf, 1024);
					mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  clu_x509write_crl_add_revoked_cert "
								   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
					goto exit;
				}
				crl_v2 |= (reason >= 0);
			}
		}
		clu_x509write_crl_set_version(&crl, crl_v2 ? CLU_X509_CRL_VERSION_2 : CLU_X509_CRL_VERSION_1);

		/*
		 * 1.3. Sign in memory and open the output, then commit the next CRL number
		 */
		if ((ret = clu_encode_der(crl_der, &crl, &rng, &crt_buf, &crt_der, &crt_len)) != 0) {
			clu_err(ret, "Signing the CRL");
			goto exit;
		}
		if ((crt_out = clu_open_output(outfile)) == NULL) {
			ret = -1;
			goto exit;
		}
		if(conf_crlnumber != NULL)
		{
			if((ret = mbedtls_mpi_add_int(&crlnumber, &crlnumber, 1)) != 0)
			{
				clu_err(ret, "Incrementing the CRL number");
				goto exit;
			}
			if((ret = ca_serial_write(conf_crlnumber, &crlnumber)) != 0)
			{
				goto exit;
			}
		}

		/*
		 * 1.4. Writing the crl
		 */
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Writing the CRL...");
		ret = clu_write_der_to(crt_out, outfile, FORMAT_PEM, "X509 CRL", crt_der, crt_len);
		crt_out = NULL;
		if (ret != 0) {
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
	}
	else
	{
		// Signing a certificate
		struct stat st;
		const char* policy = (policy_in != NULL ? policy_in : conf_policy);
		if(policy == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "variable lookup failed for %s::policy\n", ca_section ? ca_section : "ca");
			goto exit;
		}
		if(!clu_conf_has_section(conf, policy))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "unable to find 'section' for %s\n", policy);
			goto exit;
		}
		new_certs_dir = (outdir_in != NULL ? outdir_in : conf_new_certs_dir);
		if(new_certs_dir == NULL)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "there needs to be defined a directory for new certificate to be placed in\n");
			goto exit;
		}
		int st_ret = stat(new_certs_dir, &st);
		if(st_ret != 0 || !S_ISDIR(st.st_mode))
		{
			int err = errno;
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: %s is not a directory\n", new_certs_dir);
			if(st_ret != 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "%s: %s\n", new_certs_dir, strerror(err));
			}
			goto exit;
		}
		// Parse serial to MPI
		//
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Reading serial number...");
		fflush(stdout);
		
		// Read the serial from the PKI or set it randomly
		if(conf_serial != NULL)
		{
			if(ca_serial_read(conf_serial, &serial) != 0)
			{
				goto exit;
			}
		}
		else if((ret = clu_random_serial(&serial, &rng)) != 0)
		{
			goto exit;
		}
		
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
		
		// Parse CA (issuer) certificate
		//
		/*
		 * 1.0.a. Load the certificates
		 */
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the CA (issuer) certificate ...");
		fflush(stdout);

		if ((ret = mbedtls_x509_crt_parse_file(&issuer_crt, cacrt_filein)) != 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_crt_parse_file "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
		
#if defined(MBEDTLS_X509_CSR_PARSE_C)
		// Parse certificate request CSR
		//
		/*
		 * 1.0.b. Load the CSR
		 */
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the certificate request ...");
		fflush(stdout);

		if ((ret = clu_csr_parse_file(&csr, csr_infile)) != 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509_csr_parse_file "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		if ((ret = clu_csr_verify(&csr)) != 0) {
			/* openssl exits 0 here, having issued nothing */
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "Signature did not match the certificate request\n");
			goto exit;
		}

		if ((ret = ca_policy_subject(conf, (policy_in != NULL ? policy_in : conf_policy), &csr.subject,
			&issuer_crt.subject, preserve,
			!noemail && !(conf_email_in_dn != NULL && strcmp(conf_email_in_dn, "no") == 0), &subject)) != 0) {
			goto exit;
		}
		db_dn = clu_name_oneline(subject);

		subject_key = &csr.pk;
		mbedtls_x509write_crt_set_subject_key(&crt, subject_key);

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
#endif /* MBEDTLS_X509_CSR_PARSE_C */

		/*
		 * 1.1. Load the keys
		 */
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Loading the issuer key ...");
		fflush(stdout);

		ret = mbedtls_pk_parse_keyfile(&loaded_issuer_key, key_filein,
									   key_passin, mbedtls_ctr_drbg_random, &rng.ctr_drbg);
		if (ret != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_INFO, " failed\n");
			clu_err(ret, "Loading the CA private key");
			goto exit;
		}

		// Check if key and issuer certificate match
		//
		if (mbedtls_pk_check_pair(&issuer_crt.pk, issuer_key,
									mbedtls_ctr_drbg_random, &rng.ctr_drbg) != 0) {
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  issuer_key does not match "
						   "issuer certificate\n\n");
			goto exit;
		}

		mbedtls_x509write_crt_set_issuer_key(&crt, issuer_key);
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		/*
		 * 1.0. Copy the names as parsed
		 */
		if ((ret = clu_x509write_crt_copy_subject(&crt, subject)) != 0 ||
			(ret = clu_x509write_crt_copy_issuer(&crt, &issuer_crt.subject)) != 0) {
			clu_err(ret, "Copying the certificate names");
			goto exit;
		}
		
		/*
		 * 1.0.1 Check if the subject_name is unique
		 */
		if(db.unique_subject && ca_db_subject_in_use(&db, db_dn))
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Subject %s already found in the database (unique_subject = yes)\n", db_dn);
			goto exit;
		}
		
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Setting certificate values ...");
		fflush(stdout);

		mbedtls_x509write_crt_set_version(&crt, version);
		mbedtls_x509write_crt_set_md_alg(&crt, md_alg);

		ret = mbedtls_x509write_crt_set_serial(&crt, &serial);
		if (ret != 0) {
			mbedtls_strerror(ret, buf, 1024);
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509write_crt_set_serial "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		// Create validity
		if(startdate_in != NULL && enddate_in != NULL)
		{
			if(ca_time_expand(startdate_in, time_notbefore) != 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Invalid -startdate (YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ): %s\n", startdate_in);
				goto exit;
			}
			if(ca_time_expand(enddate_in, time_notafter) != 0)
			{
				mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: Invalid -enddate (YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ): %s\n", enddate_in);
				goto exit;
			}
		}
		else if(daysin != NULL)
		{
			// CLI input
			days = atoi(daysin);
		}
		else if(conf_default_days != NULL)
		{
			// Conf input
			days = atoi(conf_default_days);
		}
		else
		{
			// Set a default value
			days = DFL_DAYS;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"days: %d\n",days);
		if(startdate_in == NULL && enddate_in == NULL && days <= 0)
		{
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR, "ca: -days must be greater than 0\n");
			goto exit;
		}
		else if(startdate_in == NULL && enddate_in == NULL && days > 0)
		{
			// Calculate not_before and not_after
			struct tm today, future;
			const time_t ONEDAY = 24 * 60 * 60;
			time_t timenow = time(NULL);
			today = *gmtime(&timenow);
			timenow += (days * ONEDAY);
			future = *gmtime(&timenow);
			sprintf(time_notbefore, "%04d%02d%02d%02d%02d%02d", today.tm_year + 1900, today.tm_mon + 1, today.tm_mday,
					today.tm_hour, today.tm_min, today.tm_sec);
			
			sprintf(time_notafter, "%04d%02d%02d%02d%02d%02d", future.tm_year + 1900, future.tm_mon + 1, future.tm_mday,
					future.tm_hour, future.tm_min, future.tm_sec);
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_DEBUG,"notbefore: %s, notafter: %s\n",time_notbefore, time_notafter);
		ret = mbedtls_x509write_crt_set_validity(&crt, time_notbefore, time_notafter);
		if (ret != 0) {
			mbedtls_strerror(ret, buf, sizeof(buf));
			mbedtlsclu_prio_printf(MBEDTLSCLU_ERR," failed\n  !  mbedtls_x509write_crt_set_validity "
						   "returned -0x%04x - %s\n\n", (unsigned int) -ret, buf);
			goto exit;
		}

		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");

		if(version == MBEDTLS_X509_CRT_VERSION_3 && (ret = clu_x509_add_extensions(&crt, &ext_src)) != 0)
		{
			goto exit;
		}

		/*
		 * 1.2. Sign in memory and open the output, before any state changes
		 */
		if ((ret = clu_encode_der(clu_crt_der, &crt, &rng, &crt_buf, &crt_der, &crt_len)) != 0) {
			clu_err(ret, "Signing the certificate");
			goto exit;
		}
		if ((ret = mbedtls_x509_crt_parse_der_with_ext_cb(&issued, crt_der, crt_len, 1, accept_any_ext, NULL)) != 0) {
			clu_err(ret, "Reading back the certificate");
			goto exit;
		}
		{
			char* hex = clu_serial_hex(&issued.serial);
			new_path = clu_strcat(4, new_certs_dir, "/", hex, ".pem");
			free(hex);
		}
		if ((new_out = clu_open_output(new_path)) == NULL || (crt_out = clu_open_output(outfile)) == NULL) {
			ret = -1;
			goto exit;
		}
		
		/*
		 * 1.3. Commit the serial and database together
		 */
		{
			mbedtls_mpi next;
			mbedtls_mpi_init(&next);
			if((ret = mbedtls_mpi_add_int(&next, &serial, 1)) != 0)
			{
				clu_err(ret, "Incrementing the serial");
			}
			else if(conf_database != NULL)
			{
				char serial_hex[1024];
				size_t serial_len = 0;
				char expiry[16];
				ca_time_format(time_notafter, expiry);

				if((ret = mbedtls_mpi_write_string(&serial, 16, serial_hex, sizeof(serial_hex), &serial_len)) != 0)
				{
					clu_err(ret, "Formatting the serial");
				}
				else
				{
					ca_db_add(&db, expiry, serial_hex, db_dn);
					ret = ca_db_save(&db, 1, conf_serial, &next);
				}
			}
			else if(conf_serial != NULL)
			{
				ret = ca_serial_write(conf_serial, &next);
			}
			mbedtls_mpi_free(&next);
			if(ret != 0)
			{
				goto exit;
			}
		}
		
		/*
		 * 1.4. Writing the certificate
		 */
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO,"  . Writing the certificate...");
		ret = write_issued(new_out, new_path, &issued, notext);
		new_out = NULL;
		if (ret == 0) {
			ret = write_issued(crt_out, outfile, &issued, notext);
		}
		crt_out = NULL;
		if (ret != 0) {
			goto exit;
		}
		mbedtlsclu_prio_printf(MBEDTLSCLU_INFO," ok\n");
	}

    exit_code = MBEDTLS_EXIT_SUCCESS;

exit:

    if (crt_out != NULL && outfile != NULL) {
        // Nothing was committed, so drop the empty output
        fclose(crt_out);
        remove(outfile);
    }
    if (new_out != NULL) {
        fclose(new_out);
        remove(new_path);
    }
    free(crt_buf);
#if defined(MBEDTLS_X509_CSR_PARSE_C)
    mbedtls_x509_csr_free(&csr);
#endif /* MBEDTLS_X509_CSR_PARSE_C */
    mbedtls_x509_crt_free(&issuer_crt);
    mbedtls_x509_crt_free(&revoke_crt);
    mbedtls_x509_crt_free(&issued);
    free(new_path);
    name_list_free(subject);
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&loaded_subject_key);
    mbedtls_pk_free(&loaded_issuer_key);
    mbedtls_mpi_free(&serial);
    mbedtls_mpi_free(&crlnumber);
    clu_x509write_crl_free(&crl);
    clu_rng_free(&rng);
    clu_passphrase_free(key_passin);
    free(db_dn);
    ca_db_free(&db);
    clu_conf_free(conf);
    clu_conf_free(extconf);

    return exit_code;
}
#endif /* MBEDTLS_X509_CSR_WRITE_C && MBEDTLS_PK_PARSE_C && MBEDTLS_FS_IO &&
          MBEDTLS_ENTROPY_C && MBEDTLS_CTR_DRBG_C && MBEDTLS_PEM_WRITE_C */
