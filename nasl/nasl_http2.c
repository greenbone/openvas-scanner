/* SPDX-FileCopyrightText: 2023 Greenbone AG
 * SPDX-FileCopyrightText: 2002-2004 Tenable Network Security
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "nasl_http2.h"

#include "../misc/plugutils.h"  /* plug_get_host_fqdn */
#include "../misc/user_agent.h" /* for user_agent_get */
#include "exec.h"
#include "glib.h"
#include "nasl_debug.h"
#include "nasl_func.h"
#include "nasl_global_ctxt.h"
#include "nasl_lex_ctxt.h"
#include "nasl_socket.h"
#include "nasl_tree.h"
#include "nasl_var.h"

#include <ctype.h> /* for isspace */
#include <curl/curl.h>
#include <curl/easy.h>
#include <gnutls/gnutls.h>
#include <gvm/base/prefs.h> /* for prefs_get */
#include <gvm/util/kb.h>    /* for kb_item_get_str */
#include <math.h>
#include <stddef.h>
#include <string.h> /* for strlen */

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "lib  nasl"

/*-----------------[ http2_* functions ]-------------------------------*/

// Default timeout, the same for openvas connectios. See misc/network.c.
#define TIMEOUT 20L

/** @brief Allowed methods
 **/
typedef enum KEYWORD_E
{
  POST,
  GET,
  PUT,
  DELETE,
  HEAD,
} KEYWORD;

/** @brief Struct to store handles
 **/
struct handle_table_s
{
  int handle_id;
  char *ca_cert;
  CURL *handle;
  long http_code;
  struct curl_slist *customheader;
};

#define MAX_HANDLES 10

/** @brief Handle Table
 **/
static struct handle_table_s *handle_table[MAX_HANDLES];

/** @brief Get the new available handle identifier
 **/
static int
next_handle_id (void)
{
  static int last = 9000;
  last++;

  return last;
}

/**
 * @brief Creates a handle for http requests
 * @naslfn{http2_handle}
 *
 * @naslret Handle identifier. Null on error.
 *
 * @param[in] lexic Lexical context of NASL interpreter.
 * @param[in] ca_cert Optional CA certificate for server verification.
 *
 * @return On success the function returns a tree-cell with the handle
 *         identifier. Null on error.
 */
tree_cell *
nasl_http2_handle (lex_ctxt *lexic)
{
  (void) lexic;
  tree_cell *retc = NULL;
  CURL *handle = curl_easy_init ();
  unsigned int table_slot;
  char *ca_cert;

  if (!handle)
    return NULL;

  for (table_slot = 0; table_slot < MAX_HANDLES; table_slot++)
    if (!handle_table[table_slot] || !handle_table[table_slot]->handle_id)
      break;

  if (!(table_slot < MAX_HANDLES))
    {
      g_message ("%s: No space left in HTTP2 handle table", __func__);
      curl_easy_cleanup (handle);
      return NULL;
    }
  handle_table[table_slot] = g_malloc0 (sizeof (struct handle_table_s));
  handle_table[table_slot]->handle = handle;
  handle_table[table_slot]->handle_id = next_handle_id ();

  ca_cert = get_str_var_by_name (lexic, "ca_cert");
  if (ca_cert)
    handle_table[table_slot]->ca_cert = g_strdup (ca_cert);

  retc = alloc_typed_cell (CONST_INT);
  retc->x.i_val = handle_table[table_slot]->handle_id;
  return retc;
}

/**
 * @brief Remove handle from the handle table.
 * @param[in] handle_id
 *
 * @return O on success, -1 if the handle id was not found.
 */
static int
close_handle (int handle_id)
{
  unsigned int table_slot;
  int ret = -1;
  for (table_slot = 0; table_slot < MAX_HANDLES; table_slot++)
    {
      if (handle_table[table_slot] != NULL
          && handle_table[table_slot]->handle_id == handle_id)
        {
          curl_easy_cleanup (handle_table[table_slot]->handle);
          curl_slist_free_all (handle_table[table_slot]->customheader);
          handle_table[table_slot]->handle = NULL;
          handle_table[table_slot]->handle_id = 0;
          g_free (handle_table[table_slot]->ca_cert);
          g_free (handle_table[table_slot]);
          handle_table[table_slot] = NULL;
          ret = 0;
          break;
        }
    }
  return ret;
}

/**
 * @brief Close a handle for http requests previously initialized
 * @naslfn{http2_handle}
 *
 * @naslnparam
 * - @a handle The handle identifier for the handle to be closed
 *
 * @naslret O on success, -1 on error
 *
 * @param[in] lexic Lexical context of NASL interpreter.
 *
 * @return The function returns a tree-cell with a integer.
 *         O on success, -1 on error.
 */
tree_cell *
nasl_http2_close_handle (lex_ctxt *lexic)
{
  tree_cell *retc = NULL;
  int handle_id = get_int_var_by_num (lexic, 0, -1);
  int ret = 0;

  ret = close_handle (handle_id);

  if (ret == -1)
    g_message ("%s: Unknown handle identifier %d", __func__, handle_id);

  retc = alloc_typed_cell (CONST_INT);
  retc->x.i_val = ret;
  return retc;
}

/** @brief Define a string struct for storing the response or header.
 */
struct string
{
  char *ptr;
  size_t len;
};

/** @brief Initialize the string struct to hold the response or header
 *
 *  @param s[in/out] The string struct to be initialized
 */
static void
init_string (struct string *s)
{
  s->len = 0;
  s->ptr = g_malloc0 (s->len + 1);
  if (s->ptr == NULL)
    {
      g_warning ("%s: Error allocating memory for response", __func__);
      return;
    }
  s->ptr[0] = '\0';
}

/** @brief Call back function to stored the response.
 *
 *  @description The function signature is the necessary to work with
 *  libcurl. It stores the response in s. It reallocate memory if necessary.
 */
static size_t
response_callback_fn (void *ptr, size_t size, size_t nmemb, void *struct_string)
{
  struct string *s = struct_string;
  size_t new_len = s->len + size * nmemb;
  char *ptr_aux = g_realloc (s->ptr, new_len + 1);
  s->ptr = ptr_aux;
  if (s->ptr == NULL)
    {
      g_warning ("%s: Error allocating memory for response", __func__);
      return 0; // no memory left
    }
  memcpy (s->ptr + s->len, ptr, size * nmemb);
  s->ptr[new_len] = '\0';
  s->len = new_len;

  return size * nmemb;
}

/** @brief Call back function to stored the header.
 *
 *  @description The function signature is the necessary to work with
 *  libcurl. It stores the header in s. It reallocate memory if necessary.
 */
static size_t
header_callback_fn (char *buffer, size_t size, size_t nmemb,
                    void *struct_string)
{
  struct string *s = struct_string;
  size_t new_len = s->len + size * nmemb;
  char *ptr_aux = g_realloc (s->ptr, new_len + 1);
  s->ptr = ptr_aux;
  if (s->ptr == NULL)
    {
      g_warning ("%s: Error allocating memory for response", __func__);
      return 0; // no memory left
    }
  memcpy (s->ptr + s->len, buffer, size * nmemb);
  s->ptr[new_len] = '\0';
  s->len = new_len;

  return size * nmemb;
}

static size_t
dummy_callback (void *ptr, size_t size, size_t nmemb, void *userdata)
{
  (void) ptr;
  (void) userdata;
  return size * nmemb;
}

/**
 * @brief Find out which HTTP/1.x version a server speaks, after an HTTP/2
 * request failed.
 * @return "HTTP/1.0", "HTTP/1.1" or "unknown".
 */
static const char *
check_server_http_version (const char *url)
{
  const char *version = "unknown";
  long http_version = 0;
  CURL *probe = curl_easy_init ();

  if (!probe)
    return version;

  curl_easy_setopt (probe, CURLOPT_URL, url);
  curl_easy_setopt (probe, CURLOPT_HTTP_VERSION, (long) CURL_HTTP_VERSION_1_1);
  curl_easy_setopt (probe, CURLOPT_NOBODY, 1L);
  curl_easy_setopt (probe, CURLOPT_TIMEOUT, 5L);
  curl_easy_setopt (probe, CURLOPT_SSL_VERIFYPEER, 0L);
  curl_easy_setopt (probe, CURLOPT_SSL_VERIFYHOST, 0L);
  curl_easy_setopt (probe, CURLOPT_WRITEFUNCTION, dummy_callback);

  if (curl_easy_perform (probe) == CURLE_OK
      && curl_easy_getinfo (probe, CURLINFO_HTTP_VERSION, &http_version)
           == CURLE_OK)
    {
      if (http_version == CURL_HTTP_VERSION_1_0)
        version = "HTTP/1.0";
      else if (http_version == CURL_HTTP_VERSION_1_1)
        version = "HTTP/1.1";
    }

  curl_easy_cleanup (probe);
  return version;
}

/**
 * @brief Perform an HTTP request. Forcing HTTP2 if possible.
 * @naslnparam
 *
 * - @a handle The handle identifier
 *
 * - @a port The port to use for the connection
 *
 * - @a item The path
 *
 * - @a schema Optional URL schema to be used. http or https. Default to https.
 *
 * - @a data Optional data to be sent with POST or PUT
 *
 * @naslret http header followed by the response from the server. Null on error.
 *
 * @param[in] lexic Lexical context of NASL interpreter.
 *
 * @return On success the function returns a tree-cell with the http header
 *         followed by the response from the server. If the server does not
 *         support http/2, responds with a string telling the server version.
 *         Null on other error.
 */
static tree_cell *
_http2_req (lex_ctxt *lexic, KEYWORD keyword)
{
  tree_cell *retc;
  char *item = get_str_var_by_name (lexic, "item");
  char *data = get_str_var_by_name (lexic, "data");
  size_t data_len = get_var_size_by_name (lexic, "data");
  int port = get_int_var_by_name (lexic, "port", -1);
  char *schema = get_str_var_by_name (lexic, "schema");
  struct script_infos *script_infos = lexic->script_infos;
  char *hostname;
  GString *url = NULL;
  char *probe_url = NULL;
  CURL *handle = NULL;
  int handle_id = get_int_var_by_name (lexic, "handle", -1);
  int timeout = get_int_var_by_name (lexic, "timeout", 0);
  struct string response, header_data;
  CURLcode ret = CURLE_OK;

  if (item == NULL || port < 0 || handle_id < 0)
    {
      nasl_perror (lexic,
                   "Error : http2_* functions have the following syntax :\n");
      nasl_perror (lexic, "http_*(handle: <handle>, port:<port>, item:<item> "
                          "[,schema:<schema>][, data:<data>]\n");
      return NULL;
    }

  unsigned int table_slot;
  int found = 0;
  for (table_slot = 0; table_slot < MAX_HANDLES; table_slot++)
    {
      if (handle_table[table_slot] != NULL
          && handle_table[table_slot]->handle_id == handle_id)
        {
          found = 1;
          break;
        }
    }
  if (found == 0)
    {
      g_message ("%s: Unknown handle identifier %d", __func__, handle_id);
      return NULL;
    }

  handle = handle_table[table_slot]->handle;

  if (port <= 0 || port > 65535)
    {
      nasl_perror (lexic, "http2_req: invalid value %d for port parameter\n",
                   port);
      return NULL;
    }

  // Fork here for every vhost
  hostname = plug_get_host_fqdn (script_infos);
  if (hostname == NULL)
    return NULL;

  curl_easy_reset (handle);

  // force http2
  curl_easy_setopt (handle, CURLOPT_HTTP_VERSION,
                    (long) CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);

  // Set timeout
  curl_easy_setopt (handle, CURLOPT_TIMEOUT_MS,
                    (timeout > 0 ? timeout : TIMEOUT) * 1000L);

  // Build URL
  url = schema ? g_string_new (schema) : g_string_new ("https");
  g_string_append (url, "://");
  g_string_append (url, hostname);

  /* Servers should not have a problem with port 80 or 443 appended.
   * RFC2616 allows to omit the port in which case the default port for
   * that service is assumed.
   * However, some servers like IIS/OWA wrongly respond with a "404"
   * instead of a "200" in case the port is appended. Because of this,
   * ports 80 and 443 are not appended.
   */
  if (port != 80 && port != 443)
    {
      char buf[12];
      snprintf (buf, sizeof (buf), ":%d", port);
      g_string_append (url, buf);
    }
  probe_url = g_strdup (url->str);
  g_string_append (url, item);

  // Set URL
  if (curl_easy_setopt (handle, CURLOPT_URL, url->str) != CURLE_OK)
    {
      g_warning ("Not possible to set the URL");
      g_free (probe_url);
      g_string_free (url, TRUE);
      if (close_handle (handle_id))
        g_warning ("%s: Handle %d already closed", __func__, handle_id);
      return NULL;
    }
  g_string_free (url, TRUE);

  char *ca_cert = handle_table[table_slot]->ca_cert;
  if (ca_cert)
    {
      struct curl_blob ca_blob = {(void *) ca_cert, strlen (ca_cert),
                                  CURL_BLOB_COPY};
      curl_easy_setopt (handle, CURLOPT_SSL_VERIFYPEER, 1L);
      curl_easy_setopt (handle, CURLOPT_SSL_VERIFYHOST, 2L);
      if ((ret = curl_easy_setopt (handle, CURLOPT_CAINFO_BLOB, &ca_blob))
          != CURLE_OK)
        {
          g_warning ("%s: Failed to set CA certificate: %s", __func__,
                     curl_easy_strerror (ret));
          g_free (probe_url);
          if (close_handle (handle_id))
            g_warning ("%s: Handle %d already closed", __func__, handle_id);
          return NULL;
        }
    }
  else
    {
      curl_easy_setopt (handle, CURLOPT_SSL_VERIFYPEER, 0L);
      curl_easy_setopt (handle, CURLOPT_SSL_VERIFYHOST, 0L);
    }

  // Set User Agent
  char *ua = NULL;
  if ((user_agent_get (lexic->script_infos->ipc_context, &ua) == -2)
      && !script_infos->standalone)
    {
      g_message ("Not possible to send the User Agent to the host process. "
                 "Invalid IPC context");
    }
  if (ua)
    {
      curl_easy_setopt (handle, CURLOPT_USERAGENT, g_strdup (ua));
      g_free (ua);
    }

  // Set custom headers
  if (handle_table[table_slot]->customheader != NULL)
    {
      curl_easy_setopt (handle, CURLOPT_HTTPHEADER,
                        handle_table[table_slot]->customheader);
    }
  // Init the struct where the response is stored and set the callback function
  init_string (&response);
  curl_easy_setopt (handle, CURLOPT_WRITEFUNCTION, response_callback_fn);
  curl_easy_setopt (handle, CURLOPT_WRITEDATA, &response);

  init_string (&header_data);
  curl_easy_setopt (handle, CURLOPT_HEADERFUNCTION, header_callback_fn);
  curl_easy_setopt (handle, CURLOPT_HEADERDATA, &header_data);

  switch (keyword)
    {
    case DELETE:
      curl_easy_setopt (handle, CURLOPT_CUSTOMREQUEST, "DELETE");
      break;
    case HEAD:
      curl_easy_setopt (handle, CURLOPT_NOBODY, 1L);
      break;
    case PUT:
      curl_easy_setopt (handle, CURLOPT_CUSTOMREQUEST, "PUT");
      if (data)
        {
          curl_easy_setopt (handle, CURLOPT_POSTFIELDS, data);
          curl_easy_setopt (handle, CURLOPT_POSTFIELDSIZE, data_len);
        }
      break;
    case GET:
      curl_easy_setopt (handle, CURLOPT_HTTPGET, 1L);
      break;
    case POST:
      // Set body. POST is set automatically with this options
      if (data)
        {
          curl_easy_setopt (handle, CURLOPT_POSTFIELDS, data);
          curl_easy_setopt (handle, CURLOPT_POSTFIELDSIZE, data_len);
        }
      break;
    default:
      g_message ("%s: Invalid http method.", __func__);
      break;
    }

  ret = CURLE_OK;
  if ((ret = curl_easy_perform (handle)) != CURLE_OK)
    {
      char *err_msg = NULL;
      if (ret == CURLE_HTTP2 || ret == CURLE_HTTP2_STREAM
          || ret == CURLE_RECV_ERROR || ret == CURLE_GOT_NOTHING
          || ret == CURLE_UNSUPPORTED_PROTOCOL
          || ret == CURLE_WEIRD_SERVER_REPLY)
        err_msg = g_strdup_printf (
          "Error sending request: %s (server HTTP version: %s)",
          curl_easy_strerror (ret), check_server_http_version (probe_url));
      else
        g_warning ("%s: Error sending request: %s", __func__,
                   curl_easy_strerror (ret));
      g_free (probe_url);
      if (close_handle (handle_id))
        g_warning ("%s: Handle %d already closed", __func__, handle_id);
      g_free (response.ptr);
      g_free (header_data.ptr);
      if (err_msg == NULL)
        return NULL;

      // Return the error, including the server's HTTP version, to the script.
      g_warning ("%s: %s", __func__, err_msg);
      retc = alloc_typed_cell (CONST_DATA);
      retc->size = strlen (err_msg);
      retc->x.str_val = err_msg;
      return retc;
    }

  g_free (probe_url);
  size_t total_len = header_data.len + response.len;
  char *complete_resp = g_malloc0 (sizeof (char) * total_len);
  //  GString *complete_resp = g_string_new (header_data.ptr);
  memcpy (complete_resp, header_data.ptr, header_data.len);
  memcpy (complete_resp + header_data.len, response.ptr, response.len);
  g_free (response.ptr);
  g_free (header_data.ptr);

  long http_code = -1;
  curl_easy_getinfo (handle, CURLINFO_RESPONSE_CODE, &http_code);
  handle_table[table_slot]->http_code = http_code;

  retc = alloc_typed_cell (CONST_DATA);
  retc->size = total_len;
  retc->x.str_val = complete_resp;

  return retc;
}

/**
 * @brief Get the http response code after performing a HTTP request.
 * @naslnparam
 *
 * - @a handle The handle identifier
 *
 * @naslret http code or 0 if not set. NULL on error
 *
 * @param[in] lexic Lexical context of NASL interpreter.
 *
 * @return On success the function returns a tree-cell with and integer
 *         representing the http code response. Null on error.
 */
tree_cell *
nasl_http2_get_response_code (lex_ctxt *lexic)
{
  tree_cell *retc = NULL;
  unsigned int table_slot;
  int handle_id = get_int_var_by_name (lexic, "handle", -1);

  if (handle_id < 0)
    {
      nasl_perror (lexic,
                   "Error : http2_* functions have the following syntax :\n");
      nasl_perror (lexic, "http_*(handle: <handle>\n");
      return NULL;
    }

  int found = 0;
  for (table_slot = 0; table_slot < MAX_HANDLES; table_slot++)
    {
      if (handle_table[table_slot] != NULL
          && handle_table[table_slot]->handle_id == handle_id)
        {
          found = 1;
          break;
        }
    }
  if (found == 0)
    {
      g_message ("%s: Unknown handle identifier %d", __func__, handle_id);
      return NULL;
    }

  retc = alloc_typed_cell (CONST_INT);
  retc->x.i_val = handle_table[table_slot]->http_code;
  return retc;
}

/**
 * @brief Stores a custom header element to be set in the header
 * @naslnparam
 *
 * - @a handle The handle identifier
 *
 * - @a header_item A string to add to the header
 *
 * @naslret 0 on success. NULL on error
 *
 * @param[in] lexic Lexical context of NASL interpreter.
 *
 * @return On success the function returns a tree-cell
 *         integer 0 on success. Null on error.
 */
tree_cell *
nasl_http2_set_custom_header (lex_ctxt *lexic)
{
  tree_cell *retc = NULL;

  unsigned int table_slot;
  int handle_id = get_int_var_by_name (lexic, "handle", -1);
  char *headeritem = get_str_var_by_name (lexic, "header_item");

  if (handle_id < 0 || headeritem == NULL)
    {
      nasl_perror (lexic,
                   "Error : http2_* functions have the following syntax :\n");
      nasl_perror (lexic,
                   "http_*(handle: <handle>, header_item:<header_item>\n");
      return NULL;
    }
  int found = 0;
  for (table_slot = 0; table_slot < MAX_HANDLES; table_slot++)
    {
      if (handle_table[table_slot] != NULL
          && handle_table[table_slot]->handle_id == handle_id)
        {
          found = 1;
          break;
        }
    }
  if (found == 0)
    {
      g_message ("%s: Unknown handle identifier %d", __func__, handle_id);
      return NULL;
    }

  handle_table[table_slot]->customheader =
    curl_slist_append (handle_table[table_slot]->customheader, headeritem);

  retc = alloc_typed_cell (CONST_INT);
  retc->x.i_val = 0;
  return retc;
}

/** @brief Wrapper function for GET request. See @_http2_req
 */
tree_cell *
nasl_http2_get (lex_ctxt *lexic)
{
  return _http2_req (lexic, GET);
}

/** @brief Wrapper function for HEAD request. See @_http2_req
 */
tree_cell *
nasl_http2_head (lex_ctxt *lexic)
{
  return _http2_req (lexic, HEAD);
}

/** @brief Wrapper function for POST request. See @_http2_req
 */
tree_cell *
nasl_http2_post (lex_ctxt *lexic)
{
  return _http2_req (lexic, POST);
}

/** @brief Wrapper function for DELETE request. See @_http2_req
 */
tree_cell *
nasl_http2_delete (lex_ctxt *lexic)
{
  return _http2_req (lexic, DELETE);
}

/** @brief Wrapper function for PUT request. See @_http2_req
 */
tree_cell *
nasl_http2_put (lex_ctxt *lexic)
{
  return _http2_req (lexic, PUT);
}
