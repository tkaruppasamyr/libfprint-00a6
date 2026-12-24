/*
 * Validity / Synaptics VFS00A6 TLS Protocol Implementation
 * Reverse-engineered TLS 1.2 layer over USB for Synaptics 138a:00a6
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#include <string.h>
#include <glib/gstdio.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include "vfs00a6_tls.h"
#include "vfs00a6_blobs.h"

/* TLS 1.2 PRF (RFC 5246 Section 5) using HMAC-SHA256 */
static void
vfs00a6_tls_prf (const guint8 *secret, gsize secret_len,
                 const gchar  *label,
                 const guint8 *seed, gsize seed_len,
                 guint8       *out, gsize out_len)
{
  gsize label_len = strlen (label);
  gsize ls_len = label_len + seed_len;
  g_autofree guint8 *label_and_seed = g_malloc (ls_len);

  memcpy (label_and_seed, label, label_len);
  if (seed && seed_len > 0)
    memcpy (label_and_seed + label_len, seed, seed_len);

  guint8 a[SHA256_DIGEST_LENGTH];
  unsigned int a_len = sizeof (a);

  /* A(1) = HMAC_hash(secret, label + seed) */
  HMAC (EVP_sha256 (), secret, secret_len, label_and_seed, ls_len, a, &a_len);

  gsize generated = 0;
  while (generated < out_len)
    {
      guint8 block[SHA256_DIGEST_LENGTH];
      unsigned int block_len = sizeof (block);

      gsize a_ls_len = sizeof (a) + ls_len;
      g_autofree guint8 *a_ls = g_malloc (a_ls_len);
      memcpy (a_ls, a, sizeof (a));
      memcpy (a_ls + sizeof (a), label_and_seed, ls_len);

      HMAC (EVP_sha256 (), secret, secret_len, a_ls, a_ls_len, block, &block_len);

      gsize to_copy = MIN (out_len - generated, (gsize) block_len);
      memcpy (out + generated, block, to_copy);
      generated += to_copy;

      /* A(i+1) = HMAC_hash(secret, A(i)) using separate destination buffer */
      guint8 next_a[SHA256_DIGEST_LENGTH];
      HMAC (EVP_sha256 (), secret, secret_len, a, sizeof (a), next_a, &a_len);
      memcpy (a, next_a, sizeof (a));
    }
}

static gboolean
vfs00a6_tls_load_credentials (Vfs00a6Tls *tls)
{
  static const gchar *cert_paths[] = {
    "/var/lib/fprint/vfs00a6/vfs00a6_tls_cert.bin",
    "/etc/fprint/vfs00a6/vfs00a6_tls_cert.bin",
    "/etc/python-validity/vfs00a6_tls_cert.bin",
    NULL
  };
  static const gchar *priv_paths[] = {
    "/var/lib/fprint/vfs00a6/vfs00a6_priv_key.der",
    "/etc/fprint/vfs00a6/vfs00a6_priv_key.der",
    "/etc/python-validity/vfs00a6_priv_key.der",
    NULL
  };
  gchar *cert_data = NULL;
  gsize cert_len = 0;
  gchar *priv_data = NULL;
  gsize priv_len = 0;
  const gchar *chosen_priv_path = NULL;
  gint i;

  for (i = 0; cert_paths[i] != NULL; i++)
    {
      if (g_file_get_contents (cert_paths[i], &cert_data, &cert_len, NULL))
        break;
    }

  for (i = 0; priv_paths[i] != NULL; i++)
    {
      if (g_file_get_contents (priv_paths[i], &priv_data, &priv_len, NULL))
        {
          chosen_priv_path = priv_paths[i];
          break;
        }
    }

  if (chosen_priv_path != NULL)
    {
      GStatBuf st;
      if (g_stat (chosen_priv_path, &st) == 0 && (st.st_mode & 0077) != 0)
        {
          g_warning ("vfs00a6_tls: Private key '%s' has loose permissions (%04o). Recommended permissions are 0600.",
                     chosen_priv_path, (unsigned int) (st.st_mode & 0777));
        }
    }

  if (!cert_data || !priv_data)
    {
      g_warning ("vfs00a6_tls_load_credentials: Missing pairing credentials. Place vfs00a6_tls_cert.bin and vfs00a6_priv_key.der in /var/lib/fprint/vfs00a6/ (mode 0600)");
      g_free (cert_data);
      g_free (priv_data);
      return FALSE;
    }

  g_message ("vfs00a6_tls_load_credentials: Pairing credentials loaded successfully");

  tls->client_cert = g_byte_array_new ();
  g_byte_array_append (tls->client_cert, (const guint8 *) cert_data, cert_len);
  g_free (cert_data);

  const unsigned char *priv_p = (const unsigned char *) priv_data;
  tls->client_priv_key = d2i_AutoPrivateKey (NULL, &priv_p, priv_len);
  g_free (priv_data);

  return (tls->client_priv_key != NULL);
}

gboolean
vfs00a6_tls_has_credentials (Vfs00a6Tls *tls)
{
  return (tls != NULL && tls->client_cert != NULL && tls->client_priv_key != NULL);
}

Vfs00a6Tls *
vfs00a6_tls_new (void)
{
  Vfs00a6Tls *tls = g_new0 (Vfs00a6Tls, 1);

  tls->is_open = FALSE;
  tls->handshake_md_ctx = EVP_MD_CTX_new ();
  EVP_DigestInit_ex (tls->handshake_md_ctx, EVP_sha256 (), NULL);

  RAND_bytes (tls->client_random, sizeof (tls->client_random));

  /* Generate client ephemeral EC SECP256R1 key */
  tls->ec_key = EVP_EC_gen ("prime256v1");

  /* Load pairing credentials dynamically from disk */
  vfs00a6_tls_load_credentials (tls);

  return tls;
}

void
vfs00a6_tls_free (Vfs00a6Tls *tls)
{
  if (!tls)
    return;

  g_clear_pointer (&tls->handshake_md_ctx, EVP_MD_CTX_free);
  g_clear_pointer (&tls->ec_key, EVP_PKEY_free);
  g_clear_pointer (&tls->client_priv_key, EVP_PKEY_free);
  g_clear_pointer (&tls->client_cert, g_byte_array_unref);
  g_free (tls);
}

static void
append_handshake_msg (GByteArray *dest, guint8 type, const guint8 *data, gsize len, EVP_MD_CTX *md_ctx)
{
  guint8 hdr[4] = {
    type,
    (guint8) ((len >> 16) & 0xff),
    (guint8) ((len >> 8) & 0xff),
    (guint8) (len & 0xff)
  };

  g_byte_array_append (dest, hdr, sizeof (hdr));
  g_byte_array_append (dest, data, len);

  if (md_ctx)
    {
      EVP_DigestUpdate (md_ctx, hdr, sizeof (hdr));
      EVP_DigestUpdate (md_ctx, data, len);
    }
}

/* Encrypt and MAC sign record according to TLS 1.2 CBC specification */
static GByteArray *
vfs00a6_tls_encrypt_record (Vfs00a6Tls *tls, guint8 rec_type, const guint8 *data, gsize len)
{
  if (!tls || !data || len == 0)
    return NULL;

  /* Compute HMAC-SHA256 signature over TLS MAC header + data */
  guint8 sig_hdr[5] = {
    rec_type, 0x03, 0x03,
    (guint8) ((len >> 8) & 0xff),
    (guint8) (len & 0xff)
  };

  gsize to_mac_len = sizeof (sig_hdr) + len;
  g_autofree guint8 *to_mac = g_malloc (to_mac_len);
  memcpy (to_mac, sig_hdr, sizeof (sig_hdr));
  memcpy (to_mac + sizeof (sig_hdr), data, len);

  guint8 hmac_tag[SHA256_DIGEST_LENGTH];
  unsigned int hmac_len = sizeof (hmac_tag);
  HMAC (EVP_sha256 (), tls->sign_key, sizeof (tls->sign_key), to_mac, to_mac_len, hmac_tag, &hmac_len);

  /* Payload + HMAC */
  gsize payload_len = len + hmac_len;
  g_autofree guint8 *payload = g_malloc (payload_len);
  memcpy (payload, data, len);
  memcpy (payload + len, hmac_tag, hmac_len);

  /* TLS 1.2 padding: pad_len = 16 - (payload_len % 16); padding bytes = pad_len - 1 */
  guint8 pad_len = (guint8) (16 - (payload_len % 16));
  guint8 pad_val = pad_len - 1;
  gsize total_padded_len = payload_len + pad_len;
  g_autofree guint8 *padded = g_malloc (total_padded_len);
  memcpy (padded, payload, payload_len);
  memset (padded + payload_len, pad_val, pad_len);

  /* AES-256-CBC Encryption with random IV and manual TLS 1.2 padding */
  guint8 iv[16];
  RAND_bytes (iv, sizeof (iv));

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  EVP_EncryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, tls->encryption_key, iv);
  EVP_CIPHER_CTX_set_padding (ctx, 0);

  g_autofree guint8 *ciphertext = g_malloc (total_padded_len);
  int ct_len1 = 0;
  int ct_len2 = 0;

  EVP_EncryptUpdate (ctx, ciphertext, &ct_len1, padded, (int) total_padded_len);
  EVP_EncryptFinal_ex (ctx, ciphertext + ct_len1, &ct_len2);
  EVP_CIPHER_CTX_free (ctx);

  gsize total_ct_len = (gsize) (ct_len1 + ct_len2);

  /* TLS Record Header */
  guint16 rec_len = (guint16) (sizeof (iv) + total_ct_len);
  guint8 rec_hdr[5] = {
    rec_type, 0x03, 0x03,
    (guint8) ((rec_len >> 8) & 0xff),
    (guint8) (rec_len & 0xff)
  };

  GByteArray *arr = g_byte_array_new ();
  g_byte_array_append (arr, rec_hdr, sizeof (rec_hdr));
  g_byte_array_append (arr, iv, sizeof (iv));
  g_byte_array_append (arr, ciphertext, total_ct_len);

  return arr;
}

GByteArray *
vfs00a6_tls_make_client_hello (Vfs00a6Tls *tls)
{
  GByteArray *arr = g_byte_array_new ();

  /* Synaptics USB tunnel header: 0x44 0x00 0x00 0x00 */
  const guint8 usb_hdr[4] = { 0x44, 0x00, 0x00, 0x00 };
  g_byte_array_append (arr, usb_hdr, sizeof (usb_hdr));

  /* Handshake body */
  GByteArray *hs = g_byte_array_new ();

  /* Client version: TLS 1.2 (0x03 0x03) */
  const guint8 tls_ver[2] = { 0x03, 0x03 };
  g_byte_array_append (hs, tls_ver, sizeof (tls_ver));

  /* Client Random (32 bytes) */
  g_byte_array_append (hs, tls->client_random, sizeof (tls->client_random));

  /* Session ID length: 7 bytes of 0x00 */
  const guint8 sess_id[8] = { 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
  g_byte_array_append (hs, sess_id, sizeof (sess_id));

  /* Cipher suites: 0xc005, 0x003d, 0x008d */
  const guint8 cipher_suites[8] = { 0x00, 0x06, 0xc0, 0x05, 0x00, 0x3d, 0x00, 0x8d };
  g_byte_array_append (hs, cipher_suites, sizeof (cipher_suites));

  /* Compression methods: null (0) */
  const guint8 compression[1] = { 0x00 };
  g_byte_array_append (hs, compression, sizeof (compression));

  /* Extensions: truncated_hmac (0x0004) and ec_point_formats (0x000b) */
  const guint8 exts[14] = {
    0x00, 0x0a,
    0x00, 0x04, 0x00, 0x02, 0x00, 0x17,
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00
  };
  g_byte_array_append (hs, exts, sizeof (exts));

  /* Wrap with Handshake Header (Type 0x01 ClientHello) */
  GByteArray *hs_framed = g_byte_array_new ();
  append_handshake_msg (hs_framed, 0x01, hs->data, hs->len, tls->handshake_md_ctx);

  /* TLS Record Header: 0x16 (Handshake), 0x03 0x03 (TLS 1.2), Length */
  guint16 rec_len = (guint16) hs_framed->len;
  guint8 rec_hdr[5] = {
    0x16, 0x03, 0x03,
    (guint8) ((rec_len >> 8) & 0xff),
    (guint8) (rec_len & 0xff)
  };

  g_byte_array_append (arr, rec_hdr, sizeof (rec_hdr));
  g_byte_array_append (arr, hs_framed->data, hs_framed->len);

  g_byte_array_unref (hs);
  g_byte_array_unref (hs_framed);
  return arr;
}

gboolean
vfs00a6_tls_parse_server_hello (Vfs00a6Tls *tls, const guint8 *data, gsize len)
{
  if (!tls || !data || len < 40)
    return FALSE;

  /* Skip 4-byte USB header if present */
  if (len > 4 && data[0] == 0x44 && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x00)
    {
      data += 4;
      len -= 4;
    }

  /* Verify TLS Handshake record (0x16, 0x03, 0x03) */
  if (data[0] != 0x16 || data[1] != 0x03 || data[2] != 0x03)
    return FALSE;

  /* Save server random (starts at offset 11 of record) */
  if (len >= 43)
    memcpy (tls->server_random, data + 11, 32);

  /* Update transcript */
  if (len >= 5)
    EVP_DigestUpdate (tls->handshake_md_ctx, data + 5, len - 5);

  return TRUE;
}

GByteArray *
vfs00a6_tls_make_client_finish (Vfs00a6Tls *tls)
{
  /* 1. Derive ECDH Pre-Master Secret against sensor public key */
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new ();
  OSSL_PARAM_BLD_push_utf8_string (bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
  OSSL_PARAM_BLD_push_octet_string (bld, OSSL_PKEY_PARAM_PUB_KEY, vfs00a6_ecdh_q, sizeof (vfs00a6_ecdh_q));
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param (bld);
  OSSL_PARAM_BLD_free (bld);

  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  EVP_PKEY *peer_key = NULL;
  EVP_PKEY_fromdata_init (kctx);
  EVP_PKEY_fromdata (kctx, &peer_key, EVP_PKEY_PUBLIC_KEY, params);
  OSSL_PARAM_free (params);
  EVP_PKEY_CTX_free (kctx);

  guint8 pre_master_secret[32];
  gsize pms_len = sizeof (pre_master_secret);
  memset (pre_master_secret, 0, sizeof (pre_master_secret));

  int derive_rc = 0;
  if (peer_key)
    {
      EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new (tls->ec_key, NULL);
      EVP_PKEY_derive_init (dctx);
      EVP_PKEY_derive_set_peer (dctx, peer_key);
      derive_rc = EVP_PKEY_derive (dctx, pre_master_secret, &pms_len);
      (void) derive_rc;
      EVP_PKEY_CTX_free (dctx);
      EVP_PKEY_free (peer_key);
    }

  guint8 seed[64];
  memcpy (seed, tls->client_random, 32);
  memcpy (seed + 32, tls->server_random, 32);

  vfs00a6_tls_prf (pre_master_secret, pms_len,
                   "master secret", seed, sizeof (seed),
                   tls->master_secret, sizeof (tls->master_secret));

  guint8 key_block[288];
  vfs00a6_tls_prf (tls->master_secret, sizeof (tls->master_secret),
                   "key expansion", seed, sizeof (seed),
                   key_block, sizeof (key_block));

  memcpy (tls->sign_key, key_block + 0x00, 32);
  memcpy (tls->validation_key, key_block + 0x20, 32);
  memcpy (tls->encryption_key, key_block + 0x40, 32);
  memcpy (tls->decryption_key, key_block + 0x60, 32);

  GByteArray *arr = g_byte_array_new ();
  const guint8 usb_hdr[4] = { 0x44, 0x00, 0x00, 0x00 };
  g_byte_array_append (arr, usb_hdr, sizeof (usb_hdr));

  /* 2. Client Certificate (Handshake 0x0b) */
  GByteArray *hs_msgs = g_byte_array_new ();
  if (tls->client_cert && tls->client_cert->len > 0)
    {
      GByteArray *cert_body = g_byte_array_new ();
      const guint8 cert_hdr[6] = { 0x00, 0x00, 0xb8, 0x00, 0x00, 0xb8 };
      const guint8 ac16[2] = { 0xac, 0x16 };
      g_byte_array_append (cert_body, cert_hdr, sizeof (cert_hdr));
      g_byte_array_append (cert_body, ac16, sizeof (ac16));
      g_byte_array_append (cert_body, tls->client_cert->data, tls->client_cert->len);

      append_handshake_msg (hs_msgs, 0x0b, cert_body->data, cert_body->len, tls->handshake_md_ctx);
      g_byte_array_unref (cert_body);
    }

  /* 3. Client Key Exchange (Handshake 0x10) */
  guint8 pub_buf[65];
  gsize pub_len = 0;
  EVP_PKEY_get_octet_string_param (tls->ec_key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                   pub_buf, sizeof (pub_buf), &pub_len);
  append_handshake_msg (hs_msgs, 0x10, pub_buf, pub_len, tls->handshake_md_ctx);

  /* 4. Certificate Verify (Handshake 0x0f) */
  guint8 transcript_hash[SHA256_DIGEST_LENGTH];
  EVP_MD_CTX *md_copy = EVP_MD_CTX_new ();
  EVP_MD_CTX_copy_ex (md_copy, tls->handshake_md_ctx);
  EVP_DigestFinal_ex (md_copy, transcript_hash, NULL);
  EVP_MD_CTX_free (md_copy);

  if (tls->client_priv_key)
    {
      EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new (tls->client_priv_key, NULL);
      EVP_PKEY_sign_init (pctx);
      EVP_PKEY_CTX_set_signature_md (pctx, EVP_sha256 ());
      gsize sig_len = 72;
      guint8 sig_buf[72];
      if (EVP_PKEY_sign (pctx, sig_buf, &sig_len, transcript_hash, sizeof (transcript_hash)) > 0)
        append_handshake_msg (hs_msgs, 0x0f, sig_buf, sig_len, tls->handshake_md_ctx);
      EVP_PKEY_CTX_free (pctx);
    }

  /* Wrap Handshake messages in TLS Record 0x16 */
  guint16 rec_len = (guint16) hs_msgs->len;
  guint8 rec_hdr[5] = {
    0x16, 0x03, 0x03,
    (guint8) ((rec_len >> 8) & 0xff),
    (guint8) (rec_len & 0xff)
  };
  g_byte_array_append (arr, rec_hdr, sizeof (rec_hdr));
  g_byte_array_append (arr, hs_msgs->data, hs_msgs->len);
  g_byte_array_unref (hs_msgs);

  /* 5. ChangeCipherSpec Record (0x14) */
  const guint8 ccs[6] = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
  g_byte_array_append (arr, ccs, sizeof (ccs));

  /* 6. Finished Message (Handshake 0x14) */
  tls->is_open = TRUE;
  guint8 fin_hash[SHA256_DIGEST_LENGTH];
  md_copy = EVP_MD_CTX_new ();
  EVP_MD_CTX_copy_ex (md_copy, tls->handshake_md_ctx);
  EVP_DigestFinal_ex (md_copy, fin_hash, NULL);
  EVP_MD_CTX_free (md_copy);

  guint8 verify_data[12];
  vfs00a6_tls_prf (tls->master_secret, sizeof (tls->master_secret),
                   "client finished", fin_hash, sizeof (fin_hash),
                   verify_data, sizeof (verify_data));

  guint8 fin_payload[16] = {
    0x14, 0x00, 0x00, 0x0c,
    verify_data[0], verify_data[1], verify_data[2], verify_data[3],
    verify_data[4], verify_data[5], verify_data[6], verify_data[7],
    verify_data[8], verify_data[9], verify_data[10], verify_data[11]
  };

  GByteArray *enc_fin = vfs00a6_tls_encrypt_record (tls, 0x16, fin_payload, sizeof (fin_payload));
  if (enc_fin)
    {
      g_byte_array_append (arr, enc_fin->data, enc_fin->len);
      g_byte_array_unref (enc_fin);
    }

  return arr;
}

gboolean
vfs00a6_tls_finalize_session (Vfs00a6Tls *tls, const guint8 *data, gsize len)
{
  if (!tls)
    return FALSE;

  tls->is_open = TRUE;
  return TRUE;
}

GByteArray *
vfs00a6_tls_encrypt_app_data (Vfs00a6Tls *tls, const guint8 *data, gsize len)
{
  if (!tls || !data || len == 0)
    return NULL;

  /* If TLS is not established yet, pass through unencrypted */
  if (!tls->is_open)
    {
      GByteArray *arr = g_byte_array_sized_new (len);
      g_byte_array_append (arr, data, len);
      return arr;
    }

  GByteArray *rec = vfs00a6_tls_encrypt_record (tls, 0x17, data, len);
  if (!rec)
    return NULL;

  return rec;
}

GByteArray *
vfs00a6_tls_decrypt_app_data (Vfs00a6Tls *tls, const guint8 *data, gsize len)
{
  if (!tls || !data || len < 25)
    return NULL;

  /* Skip 4-byte USB header if present */
  if (data[0] == 0x44 && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x00)
    {
      data += 4;
      len -= 4;
    }

  /* Verify Application Data Record (0x17, 0x03, 0x03) */
  if (data[0] != 0x17 || data[1] != 0x03 || data[2] != 0x03)
    return NULL;

  data += 5;
  len -= 5;

  const guint8 *iv = data;
  const guint8 *ct = data + 16;
  gsize ct_len = len - 16;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  EVP_DecryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, tls->decryption_key, iv);
  EVP_CIPHER_CTX_set_padding (ctx, 0);

  guint8 *pt = g_malloc (ct_len);
  int pt_len1 = 0;
  int pt_len2 = 0;

  EVP_DecryptUpdate (ctx, pt, &pt_len1, ct, (int) ct_len);
  EVP_DecryptFinal_ex (ctx, pt + pt_len1, &pt_len2);
  EVP_CIPHER_CTX_free (ctx);

  int total_pt_len = pt_len1 + pt_len2;
  if (total_pt_len <= SHA256_DIGEST_LENGTH)
    {
      g_free (pt);
      return NULL;
    }

  guint8 pad_val = pt[total_pt_len - 1];
  if (pad_val + 1 + SHA256_DIGEST_LENGTH > total_pt_len)
    {
      g_free (pt);
      return NULL;
    }

  gsize payload_len = total_pt_len - (pad_val + 1) - SHA256_DIGEST_LENGTH;
  GByteArray *arr = g_byte_array_sized_new (payload_len);
  g_byte_array_append (arr, pt, payload_len);
  g_free (pt);

  return arr;
}
