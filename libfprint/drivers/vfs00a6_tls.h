/*
 * Validity / Synaptics VFS00A6 TLS Protocol Implementation
 * Reverse-engineered TLS 1.2 layer over USB for Synaptics 138a:00a6
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#pragma once

#include <glib.h>
#include <openssl/evp.h>
#include <openssl/ec.h>

typedef struct _Vfs00a6Tls Vfs00a6Tls;

struct _Vfs00a6Tls
{
  gboolean is_open;

  /* Session randoms */
  guint8 client_random[32];
  guint8 server_random[32];

  /* OpenSSL keys */
  EVP_PKEY *ec_key;
  EVP_PKEY *client_priv_key;
  GByteArray *client_cert;

  /* Derived symmetric keys */
  guint8 master_secret[48];
  guint8 sign_key[32];
  guint8 validation_key[32];
  guint8 encryption_key[32];
  guint8 decryption_key[32];

  /* Handshake transcript digest */
  EVP_MD_CTX *handshake_md_ctx;
};

Vfs00a6Tls *vfs00a6_tls_new (void);
void        vfs00a6_tls_free (Vfs00a6Tls *tls);
gboolean    vfs00a6_tls_has_credentials (Vfs00a6Tls *tls);

/* Generate ClientHello record */
GByteArray *vfs00a6_tls_make_client_hello (Vfs00a6Tls *tls);

/* Parse ServerHello transcript */
gboolean    vfs00a6_tls_parse_server_hello (Vfs00a6Tls *tls, const guint8 *data, gsize len);

/* Generate ClientKeyExchange + ChangeCipherSpec + Finished */
GByteArray *vfs00a6_tls_make_client_finish (Vfs00a6Tls *tls);

/* Finalize session after Server Finished */
gboolean    vfs00a6_tls_finalize_session (Vfs00a6Tls *tls, const guint8 *data, gsize len);

/* Encrypt plaintext payload into TLS Application Data record */
GByteArray *vfs00a6_tls_encrypt_app_data (Vfs00a6Tls *tls, const guint8 *data, gsize len);

/* Decrypt TLS Application Data record into plaintext */
GByteArray *vfs00a6_tls_decrypt_app_data (Vfs00a6Tls *tls, const guint8 *data, gsize len);
