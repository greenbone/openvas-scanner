/* SPDX-FileCopyrightText: 2023 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file credentials.h
 * @brief Module for handling credentials.
 */

#ifndef MISC_CREDENTIALS_H
#define MISC_CREDENTIALS_H

#include "base/hosts.h"
#include "scanneraux.h"

#include <glib.h>
#include <gnutls/gnutls.h>
#include <gvm/base/prefs.h> /* for prefs_get */

typedef struct ssh_credential_type ssh_credential_t;
typedef struct smb_credential_type smb_credential_t;
typedef struct krb5_credential_type krb5_credential_t;
typedef struct snmp_credential_type snmp_credential_t;
typedef struct esxi_credential_type esxi_credential_t;

enum credential_type
{
  SSH,
  SMB,
  KRB5,
  SNMP,
  ESXi,
};

typedef enum credential_type credential_type_t;

struct cred_host
{
  char *hosts;
  enum host_type type;
  int index;
};
typedef struct cred_host cred_host_t;

struct credential
{
  credential_type_t type;
  union
  {
    ssh_credential_t *ssh_credential;
    smb_credential_t *smb_credential;
    esxi_credential_t *esxi_credential;
    snmp_credential_t *snmp_credential;
    krb5_credential_t *krb5_credential;
  };
  cred_host_t *host_list;
};
typedef struct credential credential_t;

int
process_credentials_json (const char *, struct scan_globals **, char **);

void
destroy_credentials (GSList **);

struct scan_globals;

/* Select and publish one type credential in the per-host scanner process per
 * service. */
void
override_host_credentials (struct scan_globals *, const char *);

#endif // MISC_CREDENTIALS_H
