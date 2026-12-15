/* SPDX-FileCopyrightText: 2026 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "credentials.c"
#include "scanneraux.h"

#include <cgreen/cgreen.h>
#include <cgreen/internal/assertions_internal.h>
#include <cgreen/mocks.h>
#include <gvm/base/hosts.h>

Describe (credentials);
BeforeEach (credentials)
{
}
AfterEach (credentials)
{
}

Ensure (credentials, ip_in_range_matches_long_and_short_ranges)
{
  assert_true (ip_in_range ("192.168.0.5", "192.168.0.1-192.168.0.10"));
  assert_true (ip_in_range ("192.168.0.1", "192.168.0.1-192.168.0.10"));
  assert_true (ip_in_range ("192.168.0.10", "192.168.0.1-192.168.0.10"));
  assert_false (ip_in_range ("192.168.0.11", "192.168.0.1-192.168.0.10"));
  assert_false (ip_in_range ("192.168.0.0", "192.168.0.1-192.168.0.10"));

  assert_true (ip_in_range ("192.168.15.15", "192.168.15.10-20"));
  assert_false (ip_in_range ("192.168.15.21", "192.168.15.10-20"));
  assert_true (ip_in_range ("192.168.16.1", "192.168.15.10-16.5"));

  assert_true (ip_in_range ("::10", "::1-ff"));
  assert_false (ip_in_range ("::100", "::1-ff"));
  assert_true (ip_in_range ("2001:db8::5", "2001:db8::1-2001:db8::10"));
  assert_false (ip_in_range ("2001:db8::11", "2001:db8::1-2001:db8::10"));
}

Ensure (credentials, ip_in_range_rejects_invalid_input)
{
  assert_false (ip_in_range ("192.168.0.5", "2001:db8::1-2001:db8::10"));
  assert_false (ip_in_range ("::5", "192.168.0.1-192.168.0.10"));
  assert_false (ip_in_range ("192.168.0.5", "192.168.0.10-192.168.0.1"));
  assert_false (ip_in_range ("192.168.0.5", "192.168.0.1"));
  assert_false (ip_in_range ("192.168.0.5", "192.168.0.1-"));
  assert_false (ip_in_range ("not-an-ip", "192.168.0.1-192.168.0.10"));
  assert_false (ip_in_range (NULL, "192.168.0.1-192.168.0.10"));
  assert_false (ip_in_range ("192.168.0.5", NULL));
}

Ensure (credentials, ip_in_cidr_matches_ipv4_and_ipv6)
{
  assert_true (ip_in_cidr ("192.168.1.77", "192.168.1.0/24"));
  assert_false (ip_in_cidr ("192.168.2.1", "192.168.1.0/24"));
  assert_true (ip_in_cidr ("10.1.2.3", "10.0.0.0/8"));
  assert_true (ip_in_cidr ("192.168.1.1", "192.168.1.1/32"));
  assert_false (ip_in_cidr ("192.168.1.2", "192.168.1.1/32"));
  assert_true (ip_in_cidr ("8.8.8.8", "0.0.0.0/0"));

  assert_true (ip_in_cidr ("2001:db8::1", "2001:db8::/32"));
  assert_false (ip_in_cidr ("2001:db9::1", "2001:db8::/32"));
  assert_true (ip_in_cidr ("2001:db8::ff", "2001:db8::/120"));
  assert_false (ip_in_cidr ("2001:db8::100", "2001:db8::/120"));
  assert_true (ip_in_cidr ("2001:db8::1", "2001:db8::1/128"));
  assert_true (ip_in_cidr ("::1", "::/0"));
}

Ensure (credentials, ip_in_cidr_rejects_invalid_input)
{
  assert_false (ip_in_cidr ("192.168.1.1", "2001:db8::/32"));
  assert_false (ip_in_cidr ("2001:db8::1", "192.168.1.0/24"));
  assert_false (ip_in_cidr ("192.168.1.1", "192.168.1.0"));
  assert_false (ip_in_cidr ("192.168.1.1", "192.168.1.0/33"));
  assert_false (ip_in_cidr ("192.168.1.1", "192.168.1.0/"));
  assert_false (ip_in_cidr ("192.168.1.1", "192.168.1.0/abc"));
  assert_false (ip_in_cidr ("2001:db8::1", "2001:db8::/129"));
  assert_false (ip_in_cidr (NULL, "192.168.1.0/24"));
  assert_false (ip_in_cidr ("192.168.1.1", NULL));
}

Ensure (credentials, compare_cidrs_orders_by_size)
{
  assert_equal (compare_cidrs ("10.0.0.0/8", "10.0.0.0/24"), 1);
  assert_equal (compare_cidrs ("10.0.0.0/24", "10.0.0.0/8"), -1);
  assert_equal (compare_cidrs ("10.0.0.0/24", "192.168.0.0/24"), 0);
  assert_equal (compare_cidrs ("2001:db8::/32", "2001:db8::/64"), 1);
  assert_equal (compare_cidrs ("2001:db8::/120", "2001:db8::/64"), -1);
  assert_equal (compare_cidrs ("2001:db8::/64", "2001:db9::/64"), 0);
  assert_equal (compare_cidrs ("10.0.0.0/24", "10.0.0.0"), -2);
  assert_equal (compare_cidrs ("bad/24", "10.0.0.0/24"), -2);
  assert_equal (compare_cidrs (NULL, "10.0.0.0/24"), -2);
}

Ensure (credentials, compare_range_and_cidr_compares_address_count)
{
  // range bigger than the cidr
  assert_equal (compare_range_and_cidr ("10.0.0.0-10.0.1.255", "10.0.0.0/24"),
                1);
  // range smaller than the cidr
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.10", "10.0.0.0/24"),
                0);
  // same number of usable hosts is not "strictly more": the network and
  // broadcast addresses of the cidr are not counted
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.254", "10.0.0.0/24"),
                0);
  // one more address than the usable hosts of the cidr
  assert_equal (compare_range_and_cidr ("10.0.0.0-10.0.0.254", "10.0.0.0/24"),
                1);
  assert_equal (compare_range_and_cidr ("10.0.0.0-10.0.0.255", "10.0.0.0/24"),
                1);
  // /28 has 14 usable hosts
  assert_equal (compare_range_and_cidr ("192.168.0.5-18", "192.168.0.0/28"), 0);
  assert_equal (compare_range_and_cidr ("192.168.0.5-20", "192.168.0.0/28"), 1);
  // short range format
  assert_equal (compare_range_and_cidr ("10.0.0.1-10", "10.0.0.0/24"), 0);

  // blocks with one or two addresses keep all of them
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.1", "10.0.0.1/32"), 0);
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.2", "10.0.0.1/32"), 1);
  assert_equal (compare_range_and_cidr ("10.0.0.0-10.0.0.1", "10.0.0.0/31"), 0);
  assert_equal (compare_range_and_cidr ("10.0.0.0-10.0.0.2", "10.0.0.0/31"), 1);

  assert_equal (
    compare_range_and_cidr ("2001:db8::1-2001:db8::1:0", "2001:db8::/120"), 1);
  assert_equal (compare_range_and_cidr ("2001:db8::1-fe", "2001:db8::/120"), 0);
  assert_equal (compare_range_and_cidr ("2001:db8::1-ff", "2001:db8::/120"), 1);

  // family mismatch and invalid input
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.10", "2001:db8::/120"),
                -1);
  assert_equal (compare_range_and_cidr ("10.0.0.1", "10.0.0.0/24"), -1);
  assert_equal (compare_range_and_cidr ("10.0.0.1-10.0.0.10", "10.0.0.0"), -1);
}

Ensure (credentials, compare_ranges_orders_by_size)
{
  assert_equal (compare_ranges ("10.0.0.1-10.0.0.10", "10.0.0.1-5"), 1);
  assert_equal (compare_ranges ("10.0.0.1-5", "10.0.0.1-10.0.0.10"), -1);
  assert_equal (compare_ranges ("10.0.0.1-10", "10.0.1.1-10"), 0);
  assert_equal (compare_ranges ("::1-ff", "::1-f"), 1);
  assert_equal (
    compare_ranges ("2001:db8::1-2001:db8::10", "2001:db8::1-2001:db8::10"), 0);

  // family mismatch and invalid input
  assert_equal (compare_ranges ("10.0.0.1-10", "::1-ff"), -2);
  assert_equal (compare_ranges ("10.0.0.10-1", "10.0.0.1-10"), -2);
  assert_equal (compare_ranges ("10.0.0.1", "10.0.0.1-10"), -2);
  assert_equal (compare_ranges (NULL, "10.0.0.1-10"), -2);
}

Ensure (credentials, ip_equal_compares_by_value)
{
  assert_true (ip_equal ("10.0.0.1", "10.0.0.1"));
  assert_false (ip_equal ("10.0.0.1", "10.0.0.2"));

  assert_true (ip_equal ("2001:db8::1", "2001:0db8:0:0:0:0:0:1"));
  assert_true (ip_equal ("2001:DB8::1", "2001:db8::1"));
  assert_true (ip_equal ("::1", "0:0:0:0:0:0:0:1"));
  assert_false (ip_equal ("2001:db8::1", "2001:db8::2"));

  // IPv4-mapped IPv6 equals plain IPv4
  assert_true (ip_equal ("::ffff:10.0.0.1", "10.0.0.1"));
  assert_true (ip_equal ("10.0.0.1", "::ffff:a00:1"));
  assert_false (ip_equal ("::ffff:10.0.0.1", "10.0.0.2"));
  assert_false (ip_equal ("::10.0.0.1", "10.0.0.1"));

  // invalid input and non-single-IP strings never match
  assert_false (ip_equal ("10.0.0.0/24", "10.0.0.0/24"));
  assert_false (ip_equal ("10.0.0.1-10", "10.0.0.1"));
  assert_false (ip_equal ("host.example", "host.example"));
  assert_false (ip_equal (NULL, "10.0.0.1"));
  assert_false (ip_equal ("10.0.0.1", NULL));
}

/* Calls ip_match and releases the selected host it returns. */
static int
test_ip_match (credential_t *cred, const char *ip_str, cred_host_t *pre)
{
  char *host = NULL;
  int type = 0;
  int ret = ip_match (cred, ip_str, pre, &host, &type);

  g_free (host);
  return ret;
}
#define ip_match(cred, ip, pre) test_ip_match (cred, ip, pre)

/* Credential with a single target. The target list node is shared, so only
 * one credential built with it is valid at a time. */
static GSList single_target_node;

static credential_t
test_cred (char *hosts, enum host_type type, cred_host_t *host)
{
  credential_t cred = {0};

  host->hosts = hosts;
  host->type = type;
  single_target_node.data = host;
  single_target_node.next = NULL;
  cred.targets = &single_target_node;
  return cred;
}

Ensure (credentials, ip_match_without_preselected_credential)
{
  cred_host_t h;
  credential_t cred;

  cred = test_cred ("192.168.1.5", HOST_TYPE_IPV4, &h);
  assert_true (ip_match (&cred, "192.168.1.5", NULL));
  assert_false (ip_match (&cred, "192.168.1.6", NULL));

  cred = test_cred ("192.168.1.0/24", HOST_TYPE_CIDR_BLOCK, &h);
  assert_true (ip_match (&cred, "192.168.1.77", NULL));
  assert_false (ip_match (&cred, "192.168.2.77", NULL));

  cred = test_cred ("192.168.1.1-192.168.1.10", HOST_TYPE_RANGE_LONG, &h);
  assert_true (ip_match (&cred, "192.168.1.5", NULL));
  assert_false (ip_match (&cred, "192.168.1.11", NULL));

  cred = test_cred ("192.168.1.1-10", HOST_TYPE_RANGE_SHORT, &h);
  assert_true (ip_match (&cred, "192.168.1.5", NULL));
  assert_false (ip_match (&cred, "192.168.1.11", NULL));

  cred = test_cred ("2001:db8::/32", HOST_TYPE_CIDR6_BLOCK, &h);
  assert_true (ip_match (&cred, "2001:db8::1", NULL));
  assert_false (ip_match (&cred, "2001:db9::1", NULL));

  cred = test_cred ("2001:db8::1-2001:db8::10", HOST_TYPE_RANGE6_LONG, &h);
  assert_true (ip_match (&cred, "2001:db8::5", NULL));
  assert_false (ip_match (&cred, "2001:db8::11", NULL));

  cred = test_cred ("::1-ff", HOST_TYPE_RANGE6_SHORT, &h);
  assert_true (ip_match (&cred, "::10", NULL));
  assert_false (ip_match (&cred, "::100", NULL));
}

Ensure (credentials, ip_match_ipv6_in_different_notation)
{
  cred_host_t h;
  credential_t cred = test_cred ("2001:0db8:0:0:0:0:0:1", HOST_TYPE_IPV6, &h);

  assert_true (ip_match (&cred, "2001:db8::1", NULL));
  assert_false (ip_match (&cred, "2001:db8::2", NULL));
}

Ensure (credentials, ip_match_invalid_data)
{
  cred_host_t h = {0};
  credential_t cred = {0};

  assert_false (ip_match (NULL, "192.168.1.5", NULL));
  // no targets
  assert_false (ip_match (&cred, "192.168.1.5", NULL));
  // target without hosts
  single_target_node.data = &h;
  single_target_node.next = NULL;
  cred.targets = &single_target_node;
  assert_false (ip_match (&cred, "192.168.1.5", NULL));

  cred = test_cred ("192.168.1.5", HOST_TYPE_IPV4, &h);
  assert_false (ip_match (&cred, NULL, NULL));
}

Ensure (credentials, ip_match_keeps_preselected_ip)
{
  cred_host_t h;
  cred_host_t pre_v4 = {"192.168.1.5", HOST_TYPE_IPV4, 0};
  cred_host_t pre_v6 = {"2001:db8::1", HOST_TYPE_IPV6, 0};
  credential_t cred;

  cred = test_cred ("192.168.1.5", HOST_TYPE_IPV4, &h);
  assert_false (ip_match (&cred, "192.168.1.5", &pre_v4));

  cred = test_cred ("192.168.1.0/24", HOST_TYPE_CIDR_BLOCK, &h);
  assert_false (ip_match (&cred, "192.168.1.5", &pre_v4));

  cred = test_cred ("2001:db8::/32", HOST_TYPE_CIDR6_BLOCK, &h);
  assert_false (ip_match (&cred, "2001:db8::1", &pre_v6));
}

Ensure (credentials, ip_match_exact_ip_beats_cidr_and_range)
{
  cred_host_t h;
  cred_host_t pre_cidr = {"192.168.1.0/30", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t pre_range = {"192.168.1.5-192.168.1.6", HOST_TYPE_RANGE_LONG, 0};
  credential_t cred = test_cred ("192.168.1.5", HOST_TYPE_IPV4, &h);

  assert_true (ip_match (&cred, "192.168.1.5", &pre_cidr));
  assert_true (ip_match (&cred, "192.168.1.5", &pre_range));
}

Ensure (credentials, ip_match_prefers_more_specific_cidr)
{
  cred_host_t h;
  cred_host_t pre_wide = {"10.0.0.0/8", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t pre_narrow = {"10.1.0.0/16", HOST_TYPE_CIDR_BLOCK, 0};
  credential_t cred;

  // narrower cidr replaces the wider one
  cred = test_cred ("10.1.0.0/16", HOST_TYPE_CIDR_BLOCK, &h);
  assert_true (ip_match (&cred, "10.1.2.3", &pre_wide));
  // wider cidr does not replace the narrower one
  cred = test_cred ("10.0.0.0/8", HOST_TYPE_CIDR_BLOCK, &h);
  assert_false (ip_match (&cred, "10.1.2.3", &pre_narrow));
  // same size does not replace (first one wins)
  cred = test_cred ("10.1.0.0/16", HOST_TYPE_CIDR_BLOCK, &h);
  assert_false (ip_match (&cred, "10.1.2.3", &pre_narrow));
  // a cidr not containing the host never replaces
  cred = test_cred ("10.9.0.0/16", HOST_TYPE_CIDR_BLOCK, &h);
  assert_false (ip_match (&cred, "10.1.2.3", &pre_wide));

  // same for IPv6
  cred_host_t pre_wide6 = {"2001:db8::/32", HOST_TYPE_CIDR6_BLOCK, 0};
  cred = test_cred ("2001:db8::/64", HOST_TYPE_CIDR6_BLOCK, &h);
  assert_true (ip_match (&cred, "2001:db8::1", &pre_wide6));
  cred_host_t pre_narrow6 = {"2001:db8::/64", HOST_TYPE_CIDR6_BLOCK, 0};
  cred = test_cred ("2001:db8::/32", HOST_TYPE_CIDR6_BLOCK, &h);
  assert_false (ip_match (&cred, "2001:db8::1", &pre_narrow6));
}

Ensure (credentials, ip_match_prefers_more_specific_range)
{
  cred_host_t h;
  cred_host_t pre_wide = {"10.0.0.1-10.0.0.100", HOST_TYPE_RANGE_LONG, 0};
  cred_host_t pre_narrow = {"10.0.0.1-10", HOST_TYPE_RANGE_SHORT, 0};
  credential_t cred;

  cred = test_cred ("10.0.0.1-10", HOST_TYPE_RANGE_SHORT, &h);
  assert_true (ip_match (&cred, "10.0.0.5", &pre_wide));
  cred = test_cred ("10.0.0.1-10.0.0.100", HOST_TYPE_RANGE_LONG, &h);
  assert_false (ip_match (&cred, "10.0.0.5", &pre_narrow));
  // same size does not replace
  cred = test_cred ("10.0.0.2-11", HOST_TYPE_RANGE_SHORT, &h);
  assert_false (ip_match (&cred, "10.0.0.5", &pre_narrow));
  // a range not containing the host never replaces
  cred = test_cred ("10.0.0.20-30", HOST_TYPE_RANGE_SHORT, &h);
  assert_false (ip_match (&cred, "10.0.0.5", &pre_wide));
}

Ensure (credentials, ip_match_cidr_versus_range)
{
  cred_host_t h;
  // 256 addresses
  cred_host_t pre_cidr = {"10.0.0.0/24", HOST_TYPE_CIDR_BLOCK, 0};
  // 10 addresses
  cred_host_t pre_small_range = {"10.0.0.1-10", HOST_TYPE_RANGE_SHORT, 0};
  // 512 addresses
  cred_host_t pre_big_range = {"10.0.0.0-10.0.1.255", HOST_TYPE_RANGE_LONG, 0};
  credential_t cred;

  // cidr replaces a bigger range
  cred = test_cred ("10.0.0.0/24", HOST_TYPE_CIDR_BLOCK, &h);
  assert_true (ip_match (&cred, "10.0.0.5", &pre_big_range));
  // cidr does not replace a smaller range
  assert_false (ip_match (&cred, "10.0.0.5", &pre_small_range));

  // range replaces a bigger cidr
  cred = test_cred ("10.0.0.1-10", HOST_TYPE_RANGE_SHORT, &h);
  assert_true (ip_match (&cred, "10.0.0.5", &pre_cidr));
  // range does not replace a smaller cidr
  cred = test_cred ("10.0.0.0-10.0.1.255", HOST_TYPE_RANGE_LONG, &h);
  assert_false (ip_match (&cred, "10.0.0.5", &pre_cidr));
}

Ensure (credentials, ip_match_range_vs_cidr)
{
  cred_host_t pre_cidr14 = {"192.168.0.0/28", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t pre_range16 = {"192.168.0.5-20", HOST_TYPE_RANGE_SHORT, 0};
  cred_host_t pre_range14 = {"192.168.0.5-18", HOST_TYPE_RANGE_SHORT, 0};
  cred_host_t h;
  credential_t cred;

  // cidr replaces a bigger range -> 14 vs 16
  cred = test_cred ("192.168.0.5-20", HOST_TYPE_RANGE_SHORT, &h);
  assert_equal (ip_match (&cred, "192.168.0.8", &pre_cidr14), 0);
  // cidr does not replace a smaller range
  cred = test_cred ("192.168.0.0/28", HOST_TYPE_CIDR_BLOCK, &h);
  assert_equal (ip_match (&cred, "192.168.0.8", &pre_range16), 1);

  assert_equal (ip_match (&cred, "192.168.0.8", &pre_range14), 0);
}
#undef ip_match

Ensure (credentials, ip_match_selects_best_target_of_a_credential)
{
  cred_host_t wide = {"10.0.0.0/8", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t narrow = {"10.1.0.0/16", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t other = {"172.16.0.0/12", HOST_TYPE_CIDR_BLOCK, 0};
  cred_host_t exact = {"10.1.2.3", HOST_TYPE_IPV4, 0};
  GSList *targets = NULL;
  credential_t cred = {0};
  char *host = NULL;
  int type = 0;

  targets = g_slist_append (targets, &other);
  targets = g_slist_append (targets, &wide);
  targets = g_slist_append (targets, &narrow);
  cred.targets = targets;

  // the most specific matching target is reported
  assert_true (ip_match (&cred, "10.1.2.3", NULL, &host, &type));
  assert_string_equal (host, "10.1.0.0/16");
  assert_equal (type, HOST_TYPE_CIDR_BLOCK);
  g_free (host);
  host = NULL;

  // no target contains the host
  assert_false (ip_match (&cred, "192.168.0.1", NULL, &host, &type));
  assert_true (host == NULL);

  // a preselected narrower match is kept
  cred_host_t pre = {"10.1.2.0/24", HOST_TYPE_CIDR_BLOCK, 0};
  assert_false (ip_match (&cred, "10.1.2.3", &pre, &host, &type));
  assert_true (host == NULL);

  // an exact IP target wins over the CIDR targets
  targets = g_slist_append (targets, &exact);
  assert_true (ip_match (&cred, "10.1.2.3", &pre, &host, &type));
  assert_string_equal (host, "10.1.2.3");
  assert_equal (type, HOST_TYPE_IPV4);
  g_free (host);

  g_slist_free (targets);
}

static void
set_default_prefs (void)
{
  prefs_set (OID_SSH_AUTH_USER, "ssh-default");
  prefs_set (OID_SMB_AUTH_USER, "smb-default");
}

static void
assert_selected (struct scan_globals *globals, const char *host,
                 const char *ssh_user, const char *smb_user)
{
  set_default_prefs ();
  override_host_credentials (globals, host);
  assert_string_equal (prefs_get (OID_SSH_AUTH_USER), ssh_user);
  assert_string_equal (prefs_get (OID_SMB_AUTH_USER), smb_user);
}

Ensure (credentials, whole_feature_selects_best_credential_per_host_and_service)
{
  const char *json =
    "["
    "{\"service\":\"ssh\",\"hosts\":[\"10.0.0.0/24\"],"
    " \"up\":{\"username\":\"ssh-net\",\"password\":\"p\"}},"
    "{\"service\":\"ssh\",\"hosts\":[\"10.0.0.1-10.0.0.50\"],"
    " \"up\":{\"username\":\"ssh-range\",\"password\":\"p\"}},"
    "{\"service\":\"ssh\",\"hosts\":[\"10.0.0.0/28\"],"
    " \"up\":{\"username\":\"ssh-small\",\"password\":\"p\"}},"
    "{\"service\":\"ssh\",\"hosts\":[\"10.0.0.7\"],"
    " \"up\":{\"username\":\"ssh-exact\",\"password\":\"p\"}},"
    "{\"service\":\"ssh\",\"hosts\":[\"2001:db8::/64\"],"
    " \"up\":{\"username\":\"ssh-v6\",\"password\":\"p\"}},"
    "{\"service\":\"ssh\","
    " \"up\":{\"username\":\"ssh-no-hosts\",\"password\":\"p\"}},"
    "{\"service\":\"smb\",\"hosts\":[\"10.0.0.0/24\",\"10.0.1.1-20\"],"
    " \"up\":{\"username\":\"smb-net\",\"password\":\"p\"}},"
    "{\"service\":\"smb\",\"hosts\":[\"10.0.0.200\"],"
    " \"up\":{\"username\":\"smb-exact\",\"password\":\"p\"}}"
    "]";
  struct scan_globals *globals = g_malloc0 (sizeof (struct scan_globals));
  char *err = NULL;

  assert_equal (process_credentials_json (json, &globals, &err), 0);
  assert_that (err, is_null);
  /* the credential without hosts is dropped */
  assert_equal (g_slist_length (globals->credentials), 7);

  /* exact IP beats the CIDR and the range containing it */
  assert_selected (globals, "10.0.0.7", "ssh-exact", "smb-net");
  /* /28 has 14 hosts, fewer than the range with 50 */
  assert_selected (globals, "10.0.0.5", "ssh-small", "smb-net");
  /* range with 50 hosts is more specific than the /24 */
  assert_selected (globals, "10.0.0.30", "ssh-range", "smb-net");
  /* only the /24 contains it; the exact SMB credential wins for .200 */
  assert_selected (globals, "10.0.0.200", "ssh-net", "smb-exact");
  /* short range of the SMB credential */
  assert_selected (globals, "10.0.1.15", "ssh-default", "smb-net");
  /* IPv6 only matches the SSH credential */
  assert_selected (globals, "2001:db8::1", "ssh-v6", "smb-default");
  /* no match keeps the defaults */
  assert_selected (globals, "192.168.1.1", "ssh-default", "smb-default");

  destroy_credentials (&globals->credentials);
  g_free (globals);
}

Ensure (credentials, whole_feature_reports_invalid_hosts)
{
  const char *json =
    "[{\"service\":\"ssh\",\"hosts\":[\"10.0.0.1\",\"not a host!\"],"
    " \"up\":{\"username\":\"u\",\"password\":\"p\"}}]";
  struct scan_globals *globals = g_malloc0 (sizeof (struct scan_globals));
  char *err = NULL;

  assert_equal (process_credentials_json (json, &globals, &err), -1);
  assert_that (err, is_non_null);
  g_free (err);

  err = NULL;
  assert_equal (process_credentials_json ("not json", &globals, &err), -1);
  assert_that (err, is_non_null);
  g_free (err);

  destroy_credentials (&globals->credentials);
  g_free (globals);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, credentials,
                         ip_in_range_matches_long_and_short_ranges);
  add_test_with_context (suite, credentials, ip_in_range_rejects_invalid_input);
  add_test_with_context (suite, credentials, ip_in_cidr_matches_ipv4_and_ipv6);
  add_test_with_context (suite, credentials, ip_in_cidr_rejects_invalid_input);
  add_test_with_context (suite, credentials, compare_cidrs_orders_by_size);
  add_test_with_context (suite, credentials,
                         compare_range_and_cidr_compares_address_count);
  add_test_with_context (suite, credentials, compare_ranges_orders_by_size);
  add_test_with_context (suite, credentials, ip_equal_compares_by_value);
  add_test_with_context (suite, credentials,
                         ip_match_without_preselected_credential);
  add_test_with_context (suite, credentials,
                         ip_match_ipv6_in_different_notation);
  add_test_with_context (suite, credentials, ip_match_invalid_data);
  add_test_with_context (suite, credentials, ip_match_keeps_preselected_ip);
  add_test_with_context (suite, credentials,
                         ip_match_exact_ip_beats_cidr_and_range);
  add_test_with_context (suite, credentials,
                         ip_match_prefers_more_specific_cidr);
  add_test_with_context (suite, credentials,
                         ip_match_prefers_more_specific_range);
  add_test_with_context (suite, credentials, ip_match_cidr_versus_range);
  add_test_with_context (suite, credentials,
                         ip_match_selects_best_target_of_a_credential);
  add_test_with_context (suite, credentials, ip_match_range_vs_cidr);
  add_test_with_context (
    suite, credentials,
    whole_feature_selects_best_credential_per_host_and_service);
  add_test_with_context (suite, credentials,
                         whole_feature_reports_invalid_hosts);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
