// Goodix Tls driver for libfprint

// Copyright (C) 2021 Alexander Meiler <alex.meiler@protonmail.com>
// Copyright (C) 2021 Matthieu CHARETTE <matthieu.charette@gmail.com>
// Copyright (C) 2021 Natasha England-Elbro <natasha@natashaee.me>

// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.

// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.

// You should have received a copy of the GNU Lesser General Public
// License along with this library; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA

#include <arpa/inet.h>
#include <errno.h>
#include <glib.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>

#include "drivers_api.h"
#include "fp-device.h"
#include "fpi-device.h"
#include "glibconfig.h"
#include "goodix.h"
#include "goodixtls.h"

static GError *
err_from_ssl (void)
{
  unsigned long code = ERR_get_error ();
  const char *msg = ERR_reason_error_string (code);

  return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                   "SSL error (%lu): %s",
                                   code, msg ? msg : "unknown");
}


static unsigned int
tls_server_psk_server_callback (SSL           *ssl,
                                const char    *identity,
                                unsigned char *psk,
                                unsigned int   max_psk_len)
{
  const int len = 32;

  /* Goodix 27c6:5f10 (milanG): устройство провизинено НАШИМ PSK (docs/psk.hex),
   * не нулевым как у 5110. TLS-PSK должен совпадать с тем, что записан во флеш. */
  static const unsigned char gx5f10_psk[32] = {
    0xc2, 0x7e, 0x89, 0x4f, 0x34, 0x51, 0xf8, 0x26,
    0x51, 0x8f, 0x18, 0x4e, 0x2a, 0xdc, 0x51, 0x2c,
    0x4b, 0x68, 0x02, 0x60, 0x5a, 0x65, 0x28, 0xe8,
    0xd2, 0xfc, 0xe9, 0x74, 0xac, 0x1a, 0x4b, 0x85,
  };

  fp_dbg ("PSK WANTED %d", max_psk_len);
  if (len > max_psk_len)
  {
    fp_err ("max psk length (%d) too short (needs %d)", max_psk_len, len);
    return 0;
  }

  memcpy (psk, gx5f10_psk, len);

  return len;
}

static SSL_CTX *
tls_server_create_ctx (void)
{
  const SSL_METHOD *method;

  method = TLS_server_method ();

  SSL_CTX *ctx = SSL_CTX_new (method);

  if (!ctx)
    return NULL;

  return ctx;
}

static void
tls_server_config_ctx (SSL_CTX *ctx)
{
  SSL_CTX_set_ecdh_auto (ctx, 1);
  SSL_CTX_set_dh_auto (ctx, 1);
  SSL_CTX_set_cipher_list (ctx, "ALL");
  SSL_CTX_set_min_proto_version (ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version (ctx, TLS1_2_VERSION);
  SSL_CTX_set_psk_server_callback (ctx, tls_server_psk_server_callback);
}

int
goodix_tls_client_write (GoodixTlsServer *self, guint8 *data, guint16 length)
{
  return write (self->client_fd, data, length * sizeof (guint8));
}
int
goodix_tls_client_read (GoodixTlsServer *self, guint8 *data, guint16 length)
{
  return read (self->client_fd, data, length * sizeof (guint8));
}

int
goodix_tls_server_read (GoodixTlsServer *self, guint8 *data,
                        guint32 length, GError **error)
{
  int retr = SSL_read (self->ssl_layer, data, length * sizeof (guint8));

  if (retr <= 0)
    *error = err_from_ssl ();
  return retr;
}

static void
tls_config_ssl (SSL *ssl)
{
  SSL_set_min_proto_version (ssl, TLS1_2_VERSION);
  SSL_set_max_proto_version (ssl, TLS1_2_VERSION);
  SSL_set_psk_server_callback (ssl, tls_server_psk_server_callback);
  SSL_set_cipher_list (ssl, "ALL");
}

static void *
goodix_tls_init_serve (void *me)
{
  GoodixTlsServer *self = me;

  fp_dbg ("TLS server waiting to accept...");
  int retr = SSL_accept (self->ssl_layer);

  fp_dbg ("TLS server accept done");
  if (retr <= 0)
    fp_err ("server ready failed: %s", ERR_reason_error_string (ERR_get_error ()));
  else
    fp_dbg ("TLS connection ready");
  return NULL;
}

gboolean
goodix_tls_server_deinit (GoodixTlsServer *self, GError **error)
{
  // разбудить SSL_accept(), если хендшейк ещё не завершился — иначе pthread_join повиснет
  if (self->client_fd >= 0)
    shutdown (self->client_fd, SHUT_RDWR);

  // сначала дождаться потока (он держит ssl_layer), потом освобождать — иначе UAF в потоке
  pthread_join (self->serve_thread, NULL);

  if (self->ssl_layer)
  {
    SSL_shutdown (self->ssl_layer);
    SSL_free (self->ssl_layer);
    self->ssl_layer = NULL;
  }

  if (self->client_fd >= 0)
  {
    close (self->client_fd);
    self->client_fd = -1;
  }
  if (self->sock_fd >= 0)
  {
    close (self->sock_fd);
    self->sock_fd = -1;
  }

  if (self->ssl_ctx)
  {
    SSL_CTX_free (self->ssl_ctx);
    self->ssl_ctx = NULL;
  }

  return TRUE;
}

gboolean
goodix_tls_server_init (GoodixTlsServer *self, GError **error)
{
  SSL_load_error_strings ();
  OpenSSL_add_ssl_algorithms ();
  SSL_library_init ();

  self->ssl_ctx = NULL;
  self->ssl_layer = NULL;
  self->sock_fd = -1;
  self->client_fd = -1;

  self->ssl_ctx = tls_server_create_ctx ();
  if (self->ssl_ctx == NULL)
  {
    fp_dbg ("Unable to create TLS server context\n");
    g_propagate_error (error,
                       fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                 "Unable to create TLS server context"));
    return FALSE;
  }
  tls_server_config_ctx (self->ssl_ctx);

  int socks[2] = {-1, -1};
  if (socketpair (AF_UNIX, SOCK_STREAM, 0, socks) != 0)
  {
    g_set_error (error, G_FILE_ERROR, errno,
                 "failed to create socket pair: %s", strerror (errno));
    SSL_CTX_free (self->ssl_ctx);
    self->ssl_ctx = NULL;
    return FALSE;
  }
  self->sock_fd = socks[0];
  self->client_fd = socks[1];

  self->ssl_layer = SSL_new (self->ssl_ctx);
  if (self->ssl_layer == NULL)
  {
    g_propagate_error (error, err_from_ssl ());
    close (self->client_fd);
    close (self->sock_fd);
    self->client_fd = -1;
    self->sock_fd = -1;
    SSL_CTX_free (self->ssl_ctx);
    self->ssl_ctx = NULL;
    return FALSE;
  }
  tls_config_ssl (self->ssl_layer);
  SSL_set_fd (self->ssl_layer, self->sock_fd);

  int rc = pthread_create (&self->serve_thread, 0, goodix_tls_init_serve, self);
  if (rc != 0)
  {
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                 "failed to start TLS server thread: %s", strerror (rc));
    SSL_free (self->ssl_layer);
    self->ssl_layer = NULL;
    close (self->client_fd);
    close (self->sock_fd);
    self->client_fd = -1;
    self->sock_fd = -1;
    SSL_CTX_free (self->ssl_ctx);
    self->ssl_ctx = NULL;
    return FALSE;
  }

  return TRUE;
}
