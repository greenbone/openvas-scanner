/* SPDX-FileCopyrightText: 2026 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file credentials.c
 * @brief Functions to set and get the credentials.
 */

#include "credentials.h"

#include "base/hosts.h"
#include "base/networking.h"
#include "scanneraux.h"

#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <ctype.h>
#include <glib.h>
#include <gnutls/gnutls.h>
#include <gvm/base/prefs.h> /* for prefs_get */
#include <gvm/util/json.h>
#include <gvm/util/uuidutils.h> /* gvm_uuid_make */
#include <libssh/libssh.h>
#include <stdint.h>
#include <string.h>

/* ip matching prototypes*/
static int
ip_in_range (const char *ip_str, const char *range_str);

static int
ip_in_cidr (const char *ip_str, const char *cidr_str);

static int
compare_cidrs (const char *cidr_a, const char *cidr_b);

static int
compare_range_and_cidr (const char *range_str, const char *cidr_str);

static int
compare_ranges (const char *range_a, const char *range_b);

static int
ip_equal (const char *ip_a, const char *ip_b);

#undef G_LOG_DOMAIN
/**
 * @brief GLib logging domain.
 */
#define G_LOG_DOMAIN "lib  misc"

#define OID_SMB_AUTH_USER "1.3.6.1.4.1.25623.1.0.90023:1:entry:SMB login:"
#define OID_SMB_AUTH_PASS "1.3.6.1.4.1.25623.1.0.90023:2:password:SMB password:"
#define OID_SMB_AUTH_DOMAIN \
  "1.3.6.1.4.1.25623.1.0.90023:3:entry:SMB domain (optional):"

#define OID_SSH_AUTH_PASS \
  "1.3.6.1.4.1.25623.1.0.103591:3:password:SSH password (unsafe!):"
#define OID_SSH_AUTH_USER "1.3.6.1.4.1.25623.1.0.103591:1:entry:SSH login name:"
#define OID_SSH_AUTH_PRIV_USER \
  "1.3.6.1.4.1.25623.1.0.103591:7:entry:SSH privilege login name:"
#define OID_SSH_AUTH_PRIV_PASS \
  "1.3.6.1.4.1.25623.1.0.103591:8:password:SSH privilege password:"
#define OID_SSH_AUTH_PRIV_KEY \
  "1.3.6.1.4.1.25623.1.0.103591:4:file:SSH private key:"
#define OID_SSH_AUTH_PASSPHRASE \
  "1.3.6.1.4.1.25623.1.0.103591:2:password:SSH key passphrase:"

#define OID_KRB5_AUTH_USER "1.3.6.1.4.1.25623.1.0.102114:1:entry:KRB5 login:"
#define OID_KRB5_AUTH_PASS \
  "1.3.6.1.4.1.25623.1.0.102114:2:password:KRB5 password:"
#define OID_KRB5_AUTH_REALM "1.3.6.1.4.1.25623.1.0.102114:3:entry:KRB5 realm:"
#define OID_KRB5_AUTH_KDC "1.3.6.1.4.1.25623.1.0.102114:4:entry:KRB5 kdc:"

#define OID_ESXI_AUTH_USER \
  "1.3.6.1.4.1.25623.1.0.105058:1:entry:ESXi login name:"
#define OID_ESXI_AUTH_PASS \
  "1.3.6.1.4.1.25623.1.0.105058:2:password:ESXi login password:"

#define OID_SNMP_AUTH_USER \
  "1.3.6.1.4.1.25623.1.0.105076:2:entry:SNMPv3 Username:"
#define OID_SNMP_AUTH_PASS \
  "1.3.6.1.4.1.25623.1.0.105076:3:password:SNMPv3 Password:"
#define OID_SNMP_AUTH_COMMUNITY \
  "1.3.6.1.4.1.25623.1.0.105076:1:password:SNMP Community:"
#define OID_SNMP_AUTH_PRIV_PASS \
  "1.3.6.1.4.1.25623.1.0.105076:5:password:SNMPv3 Privacy Password:"
#define OID_SNMP_AUTH_AUTH_ALGO \
  "1.3.6.1.4.1.25623.1.0.105076:4:radio:SNMPv3 Authentication Algorithm:"
#define OID_SNMP_AUTH_PRIV_ALGO \
  "1.3.6.1.4.1.25623.1.0.105076:6:radio:SNMPv3 Privacy Algorithm:"

int ssh_credential_count = 0;
int smb_credential_count = 0;
int snmp_credential_count = 0;
int krb5_credential_count = 0;
int esxi_credential_count = 0;

struct ssh_credential_type
{
  int port;
  char *username;
  char *password;
  char *private_key;
  char *private_key_uuid;
  char *privilege_username;
  char *privilege_password;
};

struct smb_credential_type
{
  char *username;
  char *password;
};

struct krb5_credential_type
{
  char *username;
  char *password;
  char *realm;
  char *kdc;
};

struct snmp_credential_type
{
  char *username;
  char *password;
  char *community;
  char *privacy_password;
  char *auth_proto;    // snmp authorization protocol. 0 for md5, 1 for sha1.
  char *privacy_proto; // snmp private protocol. 0 for des, 1 for aes
};

struct esxi_credential_type
{
  char *username;
  char *password;
};

//////////////// Credential JSON Parser  ///////////////////////

static int
get_ssh_credential_port (credential_t *credential)
{
  return credential->ssh_credential->port;
}

static char *
get_ssh_credential_username (credential_t *credential)
{
  return credential->ssh_credential->username;
}

static char *
get_ssh_credential_password (credential_t *credential)
{
  return credential->ssh_credential->password;
}

static char *
get_ssh_credential_private_key (credential_t *credential)
{
  return credential->ssh_credential->private_key;
}

static char *
get_ssh_credential_private_key_uuid (credential_t *credential)
{
  return credential->ssh_credential->private_key_uuid;
}

static char *
get_ssh_credential_privilege_username (credential_t *credential)
{
  return credential->ssh_credential->privilege_username;
}

static char *
get_ssh_credential_privilege_password (credential_t *credential)
{
  return credential->ssh_credential->privilege_password;
}

static char *
get_smb_credential_username (credential_t *credential)
{
  return credential->smb_credential->username;
}

static char *
get_smb_credential_password (credential_t *credential)
{
  return credential->smb_credential->password;
}

static char *
get_krb5_credential_username (credential_t *credential)
{
  return credential->krb5_credential->username;
}
static char *
get_krb5_credential_password (credential_t *credential)
{
  return credential->krb5_credential->password;
}

static char *
get_krb5_credential_realm (credential_t *credential)
{
  return credential->krb5_credential->realm;
}

static char *
get_krb5_credential_kdc (credential_t *credential)
{
  return credential->krb5_credential->kdc;
}

static char *
get_snmp_credential_username (credential_t *credential)
{
  return credential->snmp_credential->username;
}

static char *
get_snmp_credential_password (credential_t *credential)
{
  return credential->snmp_credential->password;
}

static char *
get_snmp_credential_community (credential_t *credential)
{
  return credential->snmp_credential->community;
}

static char *
get_snmp_credential_privacy_password (credential_t *credential)
{
  return credential->snmp_credential->privacy_password;
}

static char *
get_snmp_credential_auth_proto (credential_t *credential)
{
  return credential->snmp_credential->auth_proto;
}

static char *
get_snmp_credential_privacy_proto (credential_t *credential)
{
  return credential->snmp_credential->privacy_proto;
}

static char *
get_esxi_credential_username (credential_t *credential)
{
  return credential->esxi_credential->username;
}

static char *
get_esxi_credential_password (credential_t *credential)
{
  return credential->esxi_credential->password;
}

static int
credential_ssh_new (cJSON *service, credential_t **credential, GSList *target)
{
  ssh_credential_t *cred = g_malloc0 (sizeof (ssh_credential_t));
  cJSON *item;

  cred->port = gvm_json_obj_int (service, "port");

  item = cJSON_GetObjectItem (service, "up");
  if (item && cJSON_IsObject (item))
    {
      cred->username = g_strdup (gvm_json_obj_str (item, "username"));
      cred->password = g_strdup (gvm_json_obj_str (item, "password"));
      cred->privilege_username =
        g_strdup (gvm_json_obj_str (item, "privilege_username"));
      cred->privilege_password =
        g_strdup (gvm_json_obj_str (item, "privilege_password"));
    }
  else
    {
      item = cJSON_GetObjectItem (service, "usk");
      if (item && cJSON_IsObject (item))
        {
          cred->username = g_strdup (gvm_json_obj_str (item, "username"));
          cred->password = g_strdup (gvm_json_obj_str (item, "password"));
          cred->private_key = g_strdup (gvm_json_obj_str (item, "private"));
          cred->privilege_username =
            g_strdup (gvm_json_obj_str (item, "privilege_username"));
          cred->privilege_password =
            g_strdup (gvm_json_obj_str (item, "privilege_password"));
        }
    }
  if (item == NULL)
    {
      g_free (cred);
      return -1;
    }

  (*credential)->targets = target;
  (*credential)->type = SSH;
  (*credential)->ssh_credential = cred;
  ssh_credential_count++;

  return 0;
}

static int
credential_smb_new (cJSON *service, credential_t **credential, GSList *target)
{
  smb_credential_t *cred = g_malloc0 (sizeof (smb_credential_t));
  cJSON *item;

  item = cJSON_GetObjectItem (service, "up");
  if (item && cJSON_IsObject (item))
    {
      cred->username = g_strdup (gvm_json_obj_str (item, "username"));
      cred->password = g_strdup (gvm_json_obj_str (item, "password"));
    }
  if (item == NULL)
    {
      g_free (cred);
      return -1;
    };

  (*credential)->targets = target;
  (*credential)->type = SMB;
  (*credential)->smb_credential = cred;
  smb_credential_count++;

  return 0;
}

static int
credential_esxi_new (cJSON *service, credential_t **credential, GSList *target)
{
  esxi_credential_t *cred = g_malloc0 (sizeof (esxi_credential_t));
  cJSON *item;

  item = cJSON_GetObjectItem (service, "up");
  if (item && cJSON_IsObject (item))
    {
      cred->username = g_strdup (gvm_json_obj_str (item, "username"));
      cred->password = g_strdup (gvm_json_obj_str (item, "password"));
    }
  if (item == NULL)
    {
      g_free (cred);
      return -1;
    }

  (*credential)->targets = target;
  (*credential)->type = ESXi;
  (*credential)->esxi_credential = cred;
  esxi_credential_count++;

  return 0;
}

static int
credential_snmp_new (cJSON *service, credential_t **credential, GSList *target)
{
  snmp_credential_t *cred = g_malloc0 (sizeof (snmp_credential_t));
  cJSON *item;

  item = cJSON_GetObjectItem (service, "snmp");
  if (item && cJSON_IsObject (item))
    {
      cred->username = g_strdup (gvm_json_obj_str (item, "username"));
      cred->password = g_strdup (gvm_json_obj_str (item, "password"));
      cred->community = g_strdup (gvm_json_obj_str (item, "community"));
      cred->privacy_password =
        g_strdup (gvm_json_obj_str (item, "privacy_password"));
      cred->auth_proto = g_strdup (gvm_json_obj_str (item, "auth_algorithm"));
      cred->privacy_proto =
        g_strdup (gvm_json_obj_str (item, "privacy_algorithm"));
    }
  if (item == NULL)
    {
      g_free (cred);
      return -1;
    }

  (*credential)->targets = target;
  (*credential)->type = SNMP;
  (*credential)->snmp_credential = cred;
  snmp_credential_count++;
  return 0;
}

static int
credential_krb5_new (cJSON *service, credential_t **credential, GSList *target)
{
  krb5_credential_t *cred = g_malloc0 (sizeof (krb5_credential_t));
  cJSON *item;

  item = cJSON_GetObjectItem (service, "krb5");
  if (item && cJSON_IsObject (item))
    {
      cred->username = g_strdup (gvm_json_obj_str (item, "username"));
      cred->password = g_strdup (gvm_json_obj_str (item, "password"));
      cred->realm = g_strdup (gvm_json_obj_str (item, "realm"));
      cred->kdc = g_strdup (gvm_json_obj_str (item, "kdc"));
    }
  if (item == NULL)
    {
      g_free (cred);
      return -1;
    }

  (*credential)->targets = target;
  (*credential)->type = KRB5;
  (*credential)->krb5_credential = cred;
  krb5_credential_count++;

  return 0;
}

static void
reset_credential_counters (void)
{
  ssh_credential_count = 0;
  smb_credential_count = 0;
  snmp_credential_count = 0;
  krb5_credential_count = 0;
  esxi_credential_count = 0;
}

static int
get_ssh_credential_count (void)
{
  return ssh_credential_count;
}

static int
get_smb_credential_count (void)
{
  return smb_credential_count;
}

static int
get_snmp_credential_count (void)
{
  return snmp_credential_count;
}

static int
get_krb5_credential_count (void)
{
  return krb5_credential_count;
}

static int
get_esxi_credential_count (void)
{
  return esxi_credential_count;
}

static int
credential_new (cJSON *service_obj, char *service, GSList *cred_targets,
                struct scan_globals **globals)
{
  credential_t *credential = g_malloc0 (sizeof (credential_t));

  int ret = 0;
  if (!g_strcmp0 (service, "ssh"))
    {
      ret = credential_ssh_new (service_obj, &credential, cred_targets);
      if (ret == 0 && credential->ssh_credential->private_key != NULL
          && credential->ssh_credential->private_key[0] != '\0')
        {
          char *file_uuid = gvm_uuid_make ();
          if (store_file (*globals, credential->ssh_credential->private_key,
                          file_uuid))
            {
              g_free (file_uuid);
              g_debug ("%s: Failed to parse file tipe private key.",

                       __func__);
            }
          else
            {
              credential->ssh_credential->private_key_uuid = file_uuid;
            }
        }
    }
  else if (!g_strcmp0 (service, "smb"))
    {
      ret = credential_smb_new (service_obj, &credential, cred_targets);
    }
  else if (!g_strcmp0 (service, "esxi"))
    {
      ret = credential_esxi_new (service_obj, &credential, cred_targets);
    }
  else if (!g_strcmp0 (service, "snmp"))
    {
      ret = credential_snmp_new (service_obj, &credential, cred_targets);
    }
  else if (!g_strcmp0 (service, "krb5"))
    {
      ret = credential_krb5_new (service_obj, &credential, cred_targets);
    }
  else
    {
      g_warning ("%s: Unknown credential service type %s", __func__, service);
      ret = 1;
    }
  if (ret == 0)
    (*globals)->credentials =
      g_slist_append ((*globals)->credentials, credential);
  else
    {
      g_free (credential);
      g_warning ("%s: not possible to parse a credential. Missing information",
                 __func__);
    }

  if (ret != 0)
    return 1;

  return ret;
}

static void
cred_host_free (cred_host_t *cred_host)
{
  if (cred_host == NULL)
    return;

  g_free (cred_host->hosts);
  g_free (cred_host);
}

/** @brief Parse a string in json format and stored the credentials
 *         Returns 0 on success, -1 on error.
 */
int
process_credentials_json (const char *json_credentials,
                          struct scan_globals **globals, char **err)
{
  cJSON *parser;
  cJSON *service_obj = NULL;
  int total_err = 0, ret = 0;

  reset_credential_counters ();

  parser = cJSON_Parse (json_credentials);
  if (parser == NULL || !cJSON_IsArray (parser))
    {
      *err = g_strdup ("Unable to parse credentials data");
      ret = -1;
      goto res_cleanup;
    }

  cJSON_ArrayForEach (service_obj, parser)
  {
    if (!cJSON_IsObject (service_obj))
      {
        *err = g_strdup ("Unable to parse credential data object");
        ret = -1;
        goto res_cleanup;
      }

    if (service_obj != NULL)
      {
        char *service = gvm_json_obj_str (service_obj, "service");
        cJSON *target = NULL;
        GSList *hosts = NULL;

        target = cJSON_GetObjectItem (service_obj, "hosts");
        if (target && cJSON_IsArray (target))
          {
            for (int i = 0; i < cJSON_GetArraySize (target); i++)
              {
                cJSON *host_item = cJSON_GetArrayItem (target, i);
                char *host_value = g_strdup (cJSON_GetStringValue (host_item));
                char *stripped = g_strstrip (host_value);

                if (stripped == NULL || stripped[0] == '\0')
                  {
                    g_free (host_value);
                    continue;
                  }
                int host_type = gvm_get_host_type (stripped);
                /* if it is a host name, it can resolve to many single ip
                 * addresses. After resolving, we create a new credential for
                 * each ip address
                 */
                if (host_type == HOST_TYPE_NAME)
                  {
                    GSList *resolved_ips = gvm_resolve_list (stripped);
                    if (resolved_ips == NULL)
                      {
                        g_warning (
                          "%s: Not possible to resolve the host name %s",
                          __func__, stripped);
                        total_err++;
                        g_free (host_value);
                        continue;
                      }
                    for (GSList *ips_aux = resolved_ips; ips_aux != NULL;
                         ips_aux = g_slist_next (ips_aux))
                      {
                        cred_host_t *ip = g_malloc0 (sizeof (cred_host_t));
                        ip->hosts = addr6_as_str (ips_aux->data);
                        ip->type = gvm_get_host_type (ip->hosts);
                        hosts = g_slist_append (hosts, ip);
                      }
                    g_slist_free_full (resolved_ips, g_free);
                  }
                /* for any other type, we store the range, the ip, the CIDR
                 * and the corresponding type */
                else if (host_type < HOST_TYPE_MAX && host_type > 0)
                  {
                    cred_host_t *ip = g_malloc0 (sizeof (cred_host_t));
                    ip->hosts = g_strdup (stripped);
                    ip->type = gvm_get_host_type (stripped);
                    hosts = g_slist_append (hosts, ip);
                  }
                else
                  {
                    g_warning ("%s: invalid credential host", __func__);
                    total_err++;
                  }
                g_free (host_value);
              }
            if (hosts != NULL)
              {
                ret = credential_new (service_obj, service, hosts, globals);
                if (ret != 0)
                  {
                    g_slist_free_full (hosts, (GDestroyNotify) cred_host_free);
                    total_err++;
                  }
              }
          }
      }
  }

res_cleanup:
  cJSON_Delete (parser);

  if (total_err > 0)
    {
      *err = g_strdup_printf ("%d errors were found during credential parsing",
                              total_err);
      ret = -1;
    }

  return ret;
}

static void
free_credential (gpointer data)
{
  credential_t *credential = (credential_t *) data;
  if (credential->type == SSH)
    {
      g_free (credential->ssh_credential->username);
      g_free (credential->ssh_credential->password);
      g_free (credential->ssh_credential->private_key);
      g_free (credential->ssh_credential->private_key_uuid);
      g_free (credential->ssh_credential->privilege_username);
      g_free (credential->ssh_credential->privilege_password);
      g_free (credential->ssh_credential);
    }
  else if (credential->type == SMB)
    {
      g_free (credential->smb_credential->username);
      g_free (credential->smb_credential->password);
      g_free (credential->smb_credential);
    }
  else if (credential->type == ESXi)
    {
      g_free (credential->esxi_credential->username);
      g_free (credential->esxi_credential->password);
      g_free (credential->esxi_credential);
    }
  else if (credential->type == KRB5)
    {
      g_free (credential->krb5_credential->username);
      g_free (credential->krb5_credential->password);
      g_free (credential->krb5_credential->realm);
      g_free (credential->krb5_credential->kdc);
      g_free (credential->krb5_credential);
    }
  else if (credential->type == SNMP)
    {
      g_free (credential->snmp_credential->username);
      g_free (credential->snmp_credential->password);
      g_free (credential->snmp_credential->community);
      g_free (credential->snmp_credential->privacy_password);
      g_free (credential->snmp_credential->auth_proto);
      g_free (credential->snmp_credential->privacy_proto);
      g_free (credential->snmp_credential);
    }

  if (credential->targets)
    {
      g_slist_free_full (credential->targets, (GDestroyNotify) cred_host_free);
    }

  g_free (credential);
}

void
destroy_credentials (GSList **credentials)
{
  g_slist_free_full (*credentials, (GDestroyNotify) free_credential);
  *credentials = NULL;
}

////////////////////////// Credential Override section
//////////////////////////////////

static void
store_smb_credential (credential_t *credential)
{
  // prefs set will replace the old values if any.
  prefs_set (OID_SMB_AUTH_USER, get_smb_credential_username (credential)
                                  ? get_smb_credential_username (credential)
                                  : NULL);
  prefs_set (OID_SMB_AUTH_PASS, get_smb_credential_password (credential)
                                  ? get_smb_credential_password (credential)
                                  : NULL);
}

static void
store_krb5_credential (credential_t *credential)
{
  // prefs set will replace the old values if any.
  prefs_set (OID_KRB5_AUTH_USER, get_krb5_credential_username (credential)
                                   ? get_krb5_credential_username (credential)
                                   : NULL);
  prefs_set (OID_KRB5_AUTH_PASS, get_krb5_credential_password (credential)
                                   ? get_krb5_credential_password (credential)
                                   : NULL);
  prefs_set (OID_KRB5_AUTH_REALM, get_krb5_credential_realm (credential)
                                    ? get_krb5_credential_realm (credential)
                                    : NULL);
  prefs_set (OID_KRB5_AUTH_KDC, get_krb5_credential_kdc (credential)
                                  ? get_krb5_credential_kdc (credential)
                                  : NULL);
}

static void
store_esxi_credential (credential_t *cred)
{
  // prefs set will replace the old values if any.
  prefs_set (OID_ESXI_AUTH_USER, get_esxi_credential_username (cred)
                                   ? get_esxi_credential_username (cred)
                                   : NULL);
  prefs_set (OID_ESXI_AUTH_PASS, get_esxi_credential_password (cred)
                                   ? get_esxi_credential_password (cred)
                                   : NULL);
}

static void
store_snmp_credential (credential_t *credential)
{
  prefs_set (OID_SNMP_AUTH_COMMUNITY,
             get_snmp_credential_community (credential)
               ? get_snmp_credential_community (credential)
               : NULL);
  prefs_set (OID_SNMP_AUTH_USER, get_snmp_credential_username (credential)
                                   ? get_snmp_credential_username (credential)
                                   : NULL);
  prefs_set (OID_SNMP_AUTH_PASS, get_snmp_credential_password (credential)
                                   ? get_snmp_credential_password (credential)
                                   : NULL);
  prefs_set (OID_SNMP_AUTH_AUTH_ALGO,
             get_snmp_credential_auth_proto (credential)
               ? get_snmp_credential_auth_proto (credential)
               : NULL);
  prefs_set (OID_SNMP_AUTH_PRIV_PASS,
             get_snmp_credential_privacy_password (credential)
               ? get_snmp_credential_privacy_password (credential)
               : NULL);
  prefs_set (OID_SNMP_AUTH_PRIV_ALGO,
             get_snmp_credential_privacy_proto (credential)
               ? get_snmp_credential_privacy_proto (credential)
               : NULL);
}

static void
store_ssh_credential (credential_t *credential)
{
  const char *private_key = get_ssh_credential_private_key (credential);
  const char *password = get_ssh_credential_password (credential);
  gboolean key_auth = private_key != NULL && private_key[0] != '\0';
  char port_string[6];
  int port = get_ssh_credential_port (credential);

  if (port)
    {
      g_snprintf (port_string, sizeof (port_string), "%d", port);
      prefs_set ("auth_port_ssh", port_string);
    }
  else
    // Let the nasl script set the default port. See kb_ssh_transport() in
    // ssh_func.inc
    prefs_set ("auth_port_ssh", NULL);

  prefs_set (OID_SSH_AUTH_USER, get_ssh_credential_username (credential)
                                  ? get_ssh_credential_username (credential)
                                  : NULL);
  prefs_set (OID_SSH_AUTH_PASS, key_auth ? "" : (password ? password : NULL));
  prefs_set (OID_SSH_AUTH_PASSPHRASE, key_auth && password ? password : NULL);
  prefs_set (OID_SSH_AUTH_PRIV_USER,
             get_ssh_credential_privilege_username (credential)
               ? get_ssh_credential_privilege_username (credential)
               : NULL);
  prefs_set (OID_SSH_AUTH_PRIV_PASS,
             get_ssh_credential_privilege_password (credential)
               ? get_ssh_credential_privilege_password (credential)
               : NULL);
  prefs_set (OID_SSH_AUTH_PRIV_KEY,
             key_auth && get_ssh_credential_private_key_uuid (credential)
               ? get_ssh_credential_private_key_uuid (credential)
               : NULL);
}

static int
ip_match (credential_t *cred, const char *ip_str, cred_host_t *pre_select_cred,
          char **pre_selected_host, int *pre_selected_type)
{
  cred_host_t *cred_h;
  cred_host_t *pre_selected_aux = NULL;
  int ret = 0;

  // Already selected an IP address matching credential.
  // Nothing to do with the new credential.
  if (pre_select_cred
      && (pre_select_cred->type == HOST_TYPE_IPV4
          || pre_select_cred->type == HOST_TYPE_IPV6))
    return ret;

  // missing data for checking
  if (!cred || !cred->targets || !ip_str)
    return ret;

  if (pre_select_cred && pre_select_cred->hosts
      && pre_select_cred->hosts[0] != '\0')
    {
      pre_selected_aux = g_malloc0 (sizeof (cred_host_t));
      pre_selected_aux->hosts = g_strdup (pre_select_cred->hosts);
      pre_selected_aux->type = pre_select_cred->type;
    }
  for (GSList *t_aux = cred->targets; t_aux != NULL;
       t_aux = g_slist_next (t_aux))
    {
      int cidr_match = 0;
      int range_match = 0;
      int pre_is_cidr = 0;
      int pre_is_range = 0;
      int new_is_cidr = 0;
      int new_is_range = 0;

      if (t_aux->data == NULL)
        continue;

      cred_h = (cred_host_t *) t_aux->data;

      if (cred_h->hosts == NULL)
        continue;

      // Direct ip match . Above we checked that preselected
      // does not stores an IP direct match, so we store this.
      if (ip_equal (cred_h->hosts, ip_str))
        {
          g_free (*pre_selected_host);
          cred_host_free (pre_selected_aux);
          *pre_selected_host = g_strdup (cred_h->hosts);
          *pre_selected_type = cred_h->type;
          ret = 1;
          return ret;
        }
      if (pre_selected_aux != NULL)
        {
          pre_is_cidr = pre_selected_aux->type == HOST_TYPE_CIDR6_BLOCK
                        || pre_selected_aux->type == HOST_TYPE_CIDR_BLOCK;
          pre_is_range = pre_selected_aux->type == HOST_TYPE_RANGE6_LONG
                         || pre_selected_aux->type == HOST_TYPE_RANGE_LONG
                         || pre_selected_aux->type == HOST_TYPE_RANGE_SHORT
                         || pre_selected_aux->type == HOST_TYPE_RANGE6_SHORT;
        }

      new_is_cidr = cred_h->type == HOST_TYPE_CIDR6_BLOCK
                    || cred_h->type == HOST_TYPE_CIDR_BLOCK;
      new_is_range = cred_h->type == HOST_TYPE_RANGE6_LONG
                     || cred_h->type == HOST_TYPE_RANGE_LONG
                     || cred_h->type == HOST_TYPE_RANGE_SHORT
                     || cred_h->type == HOST_TYPE_RANGE6_SHORT;

      // check if it is a cidr and if the ip is present
      if (new_is_cidr && ip_in_cidr (ip_str, cred_h->hosts))
        cidr_match = 1;
      else if (new_is_range && ip_in_range (ip_str, cred_h->hosts))
        range_match = 1;

      // First match for this host against CIDR or range
      if (pre_selected_aux == NULL && (cidr_match || range_match))
        {
          g_free (*pre_selected_host);
          *pre_selected_host = g_strdup (cred_h->hosts);
          *pre_selected_type = cred_h->type;
          cred_host_free (pre_selected_aux);
          pre_selected_aux = g_malloc0 (sizeof (cred_host_t));
          pre_selected_aux->hosts = g_strdup (cred_h->hosts);
          pre_selected_aux->type = cred_h->type;
          ret = 1;
          continue;
        }

      // Check if the new credential host matches better than the one stored in
      // preselected. When a range and a CIDR cover the same number of hosts
      // (the network and broadcast addresses of the CIDR are not counted), the
      // range wins, since it is the more explicit definition. This holds
      // regardless of which one was preselected first.
      int some_match_flag = 0;
      if (cidr_match && pre_is_cidr // new cidr is better than pre cidr
          && compare_cidrs (pre_selected_aux->hosts, cred_h->hosts) == 1)
        some_match_flag = 1;
      else if (cidr_match && pre_is_range // new cidr is better than pre range
               && compare_range_and_cidr (pre_selected_aux->hosts,
                                          cred_h->hosts)
                    == 1)
        some_match_flag = 1;
      else if (range_match
               && pre_is_cidr // new range is better than the pre cidr
               && compare_range_and_cidr (cred_h->hosts,
                                          pre_selected_aux->hosts)
                    == 0)
        some_match_flag = 1;
      else if (range_match
               && pre_is_range // new range is better than the pre range
               && compare_ranges (pre_selected_aux->hosts, cred_h->hosts) == 1)
        some_match_flag = 1;

      if (some_match_flag == 1)
        {
          g_free (*pre_selected_host);
          *pre_selected_host = g_strdup (cred_h->hosts);
          *pre_selected_type = cred_h->type;
          cred_host_free (pre_selected_aux);
          pre_selected_aux = g_malloc0 (sizeof (cred_host_t));
          pre_selected_aux->hosts = g_strdup (cred_h->hosts);
          pre_selected_aux->type = cred_h->type;
          ret = 1;
          continue;
        }
    }

  cred_host_free (pre_selected_aux);
  return ret;
}

struct credential_check_data
{
  const char *ip_str;
  credential_type_t type;
  uint32_t index;
  cred_host_t *pre_selected_ssh_cred;
  cred_host_t *pre_selected_smb_cred;
  cred_host_t *pre_selected_krb5_cred;
  cred_host_t *pre_selected_snmp_cred;
  cred_host_t *pre_selected_esxi_cred;
};

static void
credential_check_data_free (struct credential_check_data *data)
{
  if (data == NULL)
    return;

  cred_host_free (data->pre_selected_ssh_cred);
  cred_host_free (data->pre_selected_smb_cred);
  cred_host_free (data->pre_selected_krb5_cred);
  cred_host_free (data->pre_selected_snmp_cred);
  cred_host_free (data->pre_selected_esxi_cred);
  g_free (data);
}
/**
 * @brief Stores the first matching credential to be used for the current
 * scanned host
 */
static void
set_host_credential (gpointer credential, gpointer user_data)
{
  struct credential_check_data *data = user_data;
  credential_t *cred = credential;
  cred_host_t **slot = NULL;
  char *preselected_host = NULL;
  int preselected_type = 0;

  if (cred->type != data->type)
    {
      data->index++;
      return;
    }

  switch (cred->type)
    {
    case SSH:
      slot = &data->pre_selected_ssh_cred;
      break;
    case SNMP:
      slot = &data->pre_selected_snmp_cred;
      break;
    case SMB:
      slot = &data->pre_selected_smb_cred;
      break;
    case KRB5:
      slot = &data->pre_selected_krb5_cred;
      break;
    case ESXi:
      slot = &data->pre_selected_esxi_cred;
      break;
    default:
      break;
    }

  if (slot
      && ip_match (cred, data->ip_str, *slot, &preselected_host,
                   &preselected_type))
    {
      cred_host_free (*slot);
      *slot = g_malloc0 (sizeof (cred_host_t));
      (*slot)->hosts = preselected_host;
      (*slot)->type = preselected_type;
      (*slot)->cred_index = data->index;
    }
  data->index++;
}

static void
set_host_credentials (GSList *credentials, const char *host,
                      credential_type_t type)
{
  if (host == NULL)
    return;

  struct credential_check_data *user_data =
    g_malloc0 (sizeof (struct credential_check_data));
  user_data->ip_str = host;
  user_data->type = type;
  user_data->index = 0;

  // Find the best matching host in for each credential service
  g_slist_foreach (credentials, (GFunc) set_host_credential,
                   (gpointer) user_data);

  // And stores the better matching credential for each service for the rest of
  // the scan
  struct
  {
    cred_host_t *selected;
    void (*store) (credential_t *);
  } preselected[] = {
    {user_data->pre_selected_ssh_cred, store_ssh_credential},
    {user_data->pre_selected_smb_cred, store_smb_credential},
    {user_data->pre_selected_krb5_cred, store_krb5_credential},
    {user_data->pre_selected_snmp_cred, store_snmp_credential},
    {user_data->pre_selected_esxi_cred, store_esxi_credential},
  };

  for (size_t i = 0; i < G_N_ELEMENTS (preselected); i++)
    {
      if (preselected[i].selected == NULL)
        continue;

      credential_t *final_cred =
        g_slist_nth_data (credentials, preselected[i].selected->cred_index);
      if (final_cred)
        preselected[i].store (final_cred);
    }

  credential_check_data_free (user_data);
}

static void
select_host_ssh_credential (GSList *credentials, const char *host)
{
  if (get_ssh_credential_count () < 1)
    return;

  set_host_credentials (credentials, host, SSH);
}

static void
select_host_smb_credential (GSList *credentials, const char *host)
{
  if (get_smb_credential_count () < 1)
    return;

  set_host_credentials (credentials, host, SMB);
}

static void
select_host_snmp_credential (GSList *credentials, const char *host)
{
  if (get_snmp_credential_count () < 1)
    return;
  set_host_credentials (credentials, host, SNMP);
}

static void
select_host_krb5_credential (GSList *credentials, const char *host)
{
  if (get_krb5_credential_count () < 1)
    return;
  set_host_credentials (credentials, host, KRB5);
}

static void
select_host_esxi_credential (GSList *credentials, const char *host)
{
  if (get_esxi_credential_count () < 1)
    return;

  set_host_credentials (credentials, host, ESXi);
}

void
override_host_credentials (struct scan_globals *globals, const char *host)
{
  if (globals == NULL || globals->credentials == NULL || host == NULL)
    return;

  select_host_ssh_credential (globals->credentials, host);
  select_host_smb_credential (globals->credentials, host);
  select_host_krb5_credential (globals->credentials, host);
  select_host_snmp_credential (globals->credentials, host);
  select_host_esxi_credential (globals->credentials, host);
}

//////////////////// IP CIDR and Range helper Section ///////////////////

#define CIDR_BUF_SIZE 64
#define RANGE_BUF_SIZE 128
#define MAX_V4_OCTETS 3
#define MAX_V6_HEXTETS 7
#define V6_WORD_COUNT 8

// Portable 128-bit unsigned integer representation (high 64 bits, low 64 bits)
typedef struct
{
  uint64_t hi;
  uint64_t lo;
} uint128_custom_t;

/* ============================================================================
 * 128-Bit Arithmetic & Bitwise Helpers
 * ============================================================================
 */

static int
u128_cmp (uint128_custom_t a, uint128_custom_t b)
{
  if (a.hi != b.hi)
    return (a.hi > b.hi) ? 1 : -1;
  if (a.lo != b.lo)
    return (a.lo > b.lo) ? 1 : -1;
  return 0;
}

static uint128_custom_t
u128_sub (uint128_custom_t a, uint128_custom_t b)
{
  uint128_custom_t res;
  res.lo = a.lo - b.lo;
  res.hi = a.hi - b.hi - (a.lo < b.lo ? 1ULL : 0ULL);
  return res;
}

// Computes (2^host_bits - 1) safely without 128-bit overflow
static uint128_custom_t
max_host_offset (int host_bits)
{
  uint128_custom_t res = {0, 0};
  if (host_bits <= 0)
    return res;

  if (host_bits <= 64)
    {
      res.lo = (host_bits == 64) ? UINT64_MAX : ((1ULL << host_bits) - 1ULL);
    }
  else
    {
      int hi_bits = host_bits - 64;
      res.lo = UINT64_MAX;
      res.hi = (hi_bits == 64) ? UINT64_MAX : ((1ULL << hi_bits) - 1ULL);
    }
  return res;
}

// Builds a 128-bit subnet mask for a given prefix length
static uint128_custom_t
make_netmask (int family, int prefix)
{
  uint128_custom_t mask = {0, 0};
  if (prefix <= 0)
    return mask;

  if (family == AF_INET)
    {
      mask.lo = (prefix == 32) ? 0xFFFFFFFFULL
                               : ((~0ULL << (32 - prefix)) & 0xFFFFFFFFULL);
    }
  else
    {
      if (prefix <= 64)
        {
          mask.hi = (prefix == 64) ? UINT64_MAX : (~0ULL << (64 - prefix));
          mask.lo = 0;
        }
      else
        {
          mask.hi = UINT64_MAX;
          int lo_prefix = prefix - 64;
          mask.lo =
            (lo_prefix == 64) ? UINT64_MAX : (~0ULL << (64 - lo_prefix));
        }
    }
  return mask;
}

/* ============================================================================
 * Parsing Helpers (IP, CIDR, Long & Short Ranges)
 * ============================================================================
 */

static char *
trim_whitespace (char *str)
{
  while (isspace ((unsigned char) *str))
    str++;
  if (*str == '\0')
    return str;

  char *end = str + strlen (str) - 1;
  while (end > str && isspace ((unsigned char) *end))
    end--;
  *(end + 1) = '\0';
  return str;
}

static int
parse_ip (const char *ip_str, int *out_family, uint128_custom_t *out_val)
{
  if (!ip_str)
    return 0;

  struct in_addr v4;
  struct in6_addr v6;

  if (inet_pton (AF_INET, ip_str, &v4) == 1)
    {
      if (out_family)
        *out_family = AF_INET;
      if (out_val)
        {
          out_val->hi = 0;
          out_val->lo = (uint64_t) ntohl (v4.s_addr);
        }
      return 1;
    }

  if (inet_pton (AF_INET6, ip_str, &v6) == 1)
    {
      if (out_family)
        *out_family = AF_INET6;
      if (out_val)
        {
          out_val->hi = 0;
          out_val->lo = 0;
          for (int i = 0; i < 8; i++)
            {
              out_val->hi = (out_val->hi << 8) | v6.s6_addr[i];
              out_val->lo = (out_val->lo << 8) | v6.s6_addr[i + 8];
            }
        }
      return 1;
    }

  return 0;
}

/* Compares two IP strings by value, so different textual representations of
 * the same IPv6 address (and IPv4-mapped IPv6 addresses) are equal. */
static int
ip_equal (const char *ip_a, const char *ip_b)
{
  int fam_a, fam_b;
  uint128_custom_t val_a, val_b;

  if (!parse_ip (ip_a, &fam_a, &val_a) || !parse_ip (ip_b, &fam_b, &val_b))
    return 0;

  // Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain IPv4.
  if (fam_a == AF_INET6 && val_a.hi == 0 && (val_a.lo >> 32) == 0xFFFFULL)
    {
      fam_a = AF_INET;
      val_a.lo &= 0xFFFFFFFFULL;
    }
  if (fam_b == AF_INET6 && val_b.hi == 0 && (val_b.lo >> 32) == 0xFFFFULL)
    {
      fam_b = AF_INET;
      val_b.lo &= 0xFFFFFFFFULL;
    }

  return fam_a == fam_b && u128_cmp (val_a, val_b) == 0;
}

static int
parse_cidr (const char *cidr_str, int *out_family, uint128_custom_t *out_ip,
            int *out_prefix)
{
  if (!cidr_str)
    return 0;

  char buf[CIDR_BUF_SIZE];
  if (strlen (cidr_str) >= sizeof (buf))
    return 0;
  strcpy (buf, cidr_str);

  char *slash = strchr (buf, '/');
  if (!slash)
    return 0;
  *slash = '\0';

  int family;
  uint128_custom_t ip;
  if (!parse_ip (trim_whitespace (buf), &family, &ip))
    {
      return 0;
    }

  int max_prefix = (family == AF_INET) ? 32 : 128;
  char *prefix_str = trim_whitespace (slash + 1);
  char *endptr;
  long prefix = strtol (prefix_str, &endptr, 10);
  if (*prefix_str == '\0' || *endptr != '\0' || prefix < 0
      || prefix > max_prefix)
    {
      return 0;
    }

  if (out_family)
    *out_family = family;
  if (out_ip)
    *out_ip = ip;
  if (out_prefix)
    *out_prefix = (int) prefix;
  return 1;
}

static int
parse_ipv4_short_end (uint32_t start_ip, const char *short_str,
                      uint32_t *out_end)
{
  if (!short_str || *short_str == '\0')
    return 0;

  uint32_t octets[MAX_V4_OCTETS];
  int count = 0;
  const char *p = short_str;

  while (*p != '\0')
    {
      if (count >= MAX_V4_OCTETS || !isdigit ((unsigned char) *p))
        return 0;
      char *endptr;
      long val = strtol (p, &endptr, 10);
      if (val < 0 || val > 255)
        return 0;
      octets[count++] = (uint32_t) val;

      if (*endptr == '.')
        {
          p = endptr + 1;
          if (*p == '\0')
            return 0;
        }
      else if (*endptr == '\0')
        {
          break;
        }
      else
        {
          return 0;
        }
    }

  int keep_bits = (4 - count) * 8;
  uint32_t mask = (keep_bits == 0) ? 0 : (~0U << (32 - keep_bits));
  uint32_t end_ip = start_ip & mask;

  for (int i = 0; i < count; i++)
    {
      int shift = (count - 1 - i) * 8;
      end_ip |= (octets[i] << shift);
    }

  *out_end = end_ip;
  return 1;
}

static int
parse_ipv6_short_end (uint128_custom_t start_ip, const char *short_str,
                      uint128_custom_t *out_end)
{
  if (!short_str || *short_str == '\0' || strstr (short_str, "::") != NULL)
    {
      return 0;
    }

  uint16_t hextets[MAX_V6_HEXTETS];
  int count = 0;
  const char *p = short_str;

  while (*p != '\0')
    {
      if (count >= MAX_V6_HEXTETS || !isxdigit ((unsigned char) *p))
        return 0;
      char *endptr;
      unsigned long val = strtoul (p, &endptr, 16);
      if (val > 0xFFFF || (endptr - p) > 4)
        return 0;
      hextets[count++] = (uint16_t) val;

      if (*endptr == ':')
        {
          p = endptr + 1;
          if (*p == '\0')
            return 0;
        }
      else if (*endptr == '\0')
        {
          break;
        }
      else
        {
          return 0;
        }
    }

  uint16_t words[V6_WORD_COUNT];
  for (int i = 0; i < 4; i++)
    {
      words[i] = (uint16_t) ((start_ip.hi >> ((3 - i) * 16)) & 0xFFFF);
      words[i + 4] = (uint16_t) ((start_ip.lo >> ((3 - i) * 16)) & 0xFFFF);
    }

  for (int i = 0; i < count; i++)
    {
      words[V6_WORD_COUNT - count + i] = hextets[i];
    }

  out_end->hi = 0;
  out_end->lo = 0;
  for (int i = 0; i < 4; i++)
    {
      out_end->hi = (out_end->hi << 16) | words[i];
      out_end->lo = (out_end->lo << 16) | words[i + 4];
    }
  return 1;
}

/**
 * Parses an IPv4 or IPv6 range in long or short format:
 *   e.g. "192.168.0.1-192.168.2.255", "192.168.0.1-2.255", "2001:db8::1-ff"
 */
static int
parse_range (const char *range_str, int *out_family,
             uint128_custom_t *out_start, uint128_custom_t *out_end)
{
  if (!range_str)
    return 0;

  char buf[RANGE_BUF_SIZE];
  if (strlen (range_str) >= sizeof (buf))
    return 0;
  strcpy (buf, range_str);

  char *dash = strchr (buf, '-');
  if (!dash || strchr (dash + 1, '-') != NULL)
    return 0;
  *dash = '\0';

  char *start_str = trim_whitespace (buf);
  char *end_str = trim_whitespace (dash + 1);

  int start_fam, end_fam;
  uint128_custom_t start_ip, end_ip;

  if (!parse_ip (start_str, &start_fam, &start_ip))
    return 0;

  if (parse_ip (end_str, &end_fam, &end_ip))
    {
      if (start_fam != end_fam)
        return 0;
    }
  else if (start_fam == AF_INET)
    {
      uint32_t end_v4;
      if (!parse_ipv4_short_end ((uint32_t) start_ip.lo, end_str, &end_v4))
        return 0;
      end_ip.hi = 0;
      end_ip.lo = (uint64_t) end_v4;
    }
  else
    {
      if (!parse_ipv6_short_end (start_ip, end_str, &end_ip))
        return 0;
    }

  if (u128_cmp (start_ip, end_ip) > 0)
    return 0;

  if (out_family)
    *out_family = start_fam;
  if (out_start)
    *out_start = start_ip;
  if (out_end)
    *out_end = end_ip;
  return 1;
}

/* ============================================================================
 * Public API Functions
 * ============================================================================
 */

/**
 * 1. Checks if a range ("start-end", long or short) includes strictly more IPs
 * than a CIDR. Returns: 1 (range > CIDR), 0 (range <= CIDR), -1 (invalid input
 * or family mismatch).
 */
static int
compare_range_and_cidr (const char *range_str, const char *cidr_str)
{
  int range_fam, cidr_fam, prefix;
  uint128_custom_t start_ip, end_ip;

  if (!parse_range (range_str, &range_fam, &start_ip, &end_ip)
      || !parse_cidr (cidr_str, &cidr_fam, NULL, &prefix))
    {
      return -1;
    }

  if (range_fam != cidr_fam)
    return -1;

  int max_prefix = (cidr_fam == AF_INET) ? 32 : 128;
  int host_bits = max_prefix - prefix;
  uint128_custom_t range_span = u128_sub (end_ip, start_ip);
  uint128_custom_t cidr_span = max_host_offset (host_bits);

  /* The scanner skips the network and broadcast addresses of a CIDR, so only
   * 2^host_bits - 2 hosts are usable (span = count - 1). Blocks with 1 or 2
   * addresses keep all of them. */
  if (host_bits >= 2)
    cidr_span = u128_sub (cidr_span, (uint128_custom_t) {0, 2});

  return (u128_cmp (range_span, cidr_span) > 0) ? 1 : 0;
}

/**
 * 2. Checks if a single IP address falls inside a range ("start-end", long or
 * short).
 */
static int
ip_in_range (const char *ip_str, const char *range_str)
{
  int ip_fam, range_fam;
  uint128_custom_t ip, start_ip, end_ip;

  if (!parse_ip (ip_str, &ip_fam, &ip)
      || !parse_range (range_str, &range_fam, &start_ip, &end_ip))
    {
      return 0;
    }

  if (ip_fam != range_fam)
    return 0;

  return (u128_cmp (ip, start_ip) >= 0) && (u128_cmp (ip, end_ip) <= 0);
}

/**
 * 3. Checks if a single IP address falls inside a CIDR block (IPv4 or IPv6).
 */
static int
ip_in_cidr (const char *ip_str, const char *cidr_str)
{
  int ip_fam, cidr_fam, prefix;
  uint128_custom_t ip, cidr_ip;

  if (!parse_ip (ip_str, &ip_fam, &ip)
      || !parse_cidr (cidr_str, &cidr_fam, &cidr_ip, &prefix))
    {
      return 0;
    }

  if (ip_fam != cidr_fam)
    return 0;
  uint128_custom_t mask = make_netmask (cidr_fam, prefix);
  return ((ip.hi & mask.hi) == (cidr_ip.hi & mask.hi))
         && ((ip.lo & mask.lo) == (cidr_ip.lo & mask.lo));
}

/**
   Compares two CIDRs (IPv4 or IPv6) by address count.
   Returns: 1 (cidr_a > cidr_b), -1 (cidr_b > cidr_a), 0 (equal), -2 (invalid).
*/
static int
compare_cidrs (const char *cidr_a, const char *cidr_b)
{
  int fam_a, fam_b, prefix_a, prefix_b;

  if (!parse_cidr (cidr_a, &fam_a, NULL, &prefix_a)
      || !parse_cidr (cidr_b, &fam_b, NULL, &prefix_b))
    {
      return -2;
    }
  int host_bits_a = ((fam_a == AF_INET) ? 32 : 128) - prefix_a;
  int host_bits_b = ((fam_b == AF_INET) ? 32 : 128) - prefix_b;
  if (host_bits_a > host_bits_b)
    return 1;
  if (host_bits_a < host_bits_b)
    return -1;
  return 0;
}

/**
 * 5. Compares two IP ranges ("start-end", long or short, IPv4 or IPv6) by
 * address count.
 *
 * Returns:
 *   1  if range_a includes strictly more IP addresses than range_b
 *  -1  if range_b includes strictly more IP addresses than range_a
 *   0  if both ranges include the exact same number of IP addresses
 *  -2  if either range string is invalid (or if address families mismatch)
 */
static int
compare_ranges (const char *range_a, const char *range_b)
{
  int fam_a, fam_b;
  uint128_custom_t start_a, end_a;
  uint128_custom_t start_b, end_b;

  if (!parse_range (range_a, &fam_a, &start_a, &end_a)
      || !parse_range (range_b, &fam_b, &start_b, &end_b))
    {
      return -2;
    }

  // Optional: remove this check if you want to allow comparing IPv4 vs IPv6
  // ranges
  if (fam_a != fam_b)
    {
      return -2;
    }

  // Compare (end_a - start_a) vs (end_b - start_b), which is mathematically
  // identical to comparing (count_a) vs (count_b) without +1 overflow.
  uint128_custom_t span_a = u128_sub (end_a, start_a);
  uint128_custom_t span_b = u128_sub (end_b, start_b);

  return u128_cmp (span_a, span_b);
}
