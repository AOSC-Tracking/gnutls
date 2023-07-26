/* hpke.h

   Main HPKE workflow.

   Copyright (C) 2022 Red Hat, Inc.

   Author: Norbert Pócs

   This file is part of GNU Nettle.

   GNU Nettle is free software: you can redistribute it and/or
   modify it under the terms of either:

     * the GNU Lesser General Public License as published by the Free
       Software Foundation; either version 3 of the License, or (at your
       option) any later version.

   or

     * the GNU General Public License as published by the Free
       Software Foundation; either version 2 of the License, or (at your
       option) any later version.

   or both in parallel, as here.

   GNU Nettle is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received copies of the GNU General Public License and
   the GNU Lesser General Public License along with this program.  If
   not, see http://www.gnu.org/licenses/.
*/

#include <stdint.h>
#if HAVE_CONFIG_H
# include "config.h"
#endif

#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include "hpke.h"

#include "hpke-gmp.h"
#include "nettle-alloca.h"
#include <nettle/memxor.h>
#include <nettle/gcm.h>
#include <nettle/chacha-poly1305.h>
#include <nettle/sha2.h>

// FIXME remove later
#define HPKE_SKIP_NON_BASIC


int
hpke_key_schedule (uint8_t *psk, size_t psk_len,
                   uint8_t *psk_id, size_t psk_id_len,
                   uint8_t *info, size_t info_len,
                   uint8_t *shared_secret,
                   const struct hpke_dhkem *dhkem,
                   const struct hpke_hkdf *hkdf,
                   const struct hpke_aead *aead,
                   enum hpke_mode_e mode,
                   uint8_t **key,
                   uint8_t **base_nonce,
                   uint8_t **exporter_secret)
{
  uint8_t *psk_id_hash = NULL, *info_hash = NULL, *secret = NULL;

  assert(key);
  assert(base_nonce);
  assert(exporter_secret);

  psk_id_hash = _nettle_labeled_extract_hpke (NULL,
                                              0,
                                              "psk_id_hash",
                                              psk_id,
                                              psk_id_len,
                                              dhkem,
                                              hkdf,
                                              aead);
  if (!psk_id_hash)
    return 0;
  info_hash = _nettle_labeled_extract_hpke (NULL,
                                            0,
                                            "info_hash",
                                            info,
                                            info_len,
                                            dhkem,
                                            hkdf,
                                            aead);
  if (!info_hash)
    return 0;

  const size_t key_schedule_cnt_len = 2*(hkdf->hmac->digest_size)+1;

  TMP_DECL (key_schedule_cnt, uint8_t, key_schedule_cnt_len);
  TMP_ALLOC (key_schedule_cnt, key_schedule_cnt_len);
  *key_schedule_cnt = mode;
  memcpy (key_schedule_cnt+1, psk_id_hash, hkdf->hmac->digest_size);
  memcpy (key_schedule_cnt+1+hkdf->hmac->digest_size, info_hash,
          hkdf->hmac->digest_size);

  secret = _nettle_labeled_extract_hpke (shared_secret,
                                         hkdf->nh,
                                         "secret",
                                         psk,
                                         psk_len,
                                         dhkem,
                                         hkdf,
                                         aead);
  if (!secret)
    return 0;

  if (aead->aead != HPKE_AEAD_EXPORT_ONLY)
    {
      *key = _nettle_labeled_expand_hpke (secret,
                                         "key",
                                         key_schedule_cnt,
                                         key_schedule_cnt_len,
                                         aead->nk,
                                         dhkem,
                                         hkdf,
                                         aead);
      if (!key)
        return 0;

      *base_nonce = _nettle_labeled_expand_hpke (secret,
                                                "base_nonce",
                                                key_schedule_cnt,
                                                key_schedule_cnt_len,
                                                HPKE_AEAD_NN,
                                                dhkem,
                                                hkdf,
                                                aead);
      if (!base_nonce)
        {
          free (key);
          key = NULL;
          return 0;
        }
    }

  *exporter_secret = _nettle_labeled_expand_hpke (secret,
                                                 "exp",
                                                 key_schedule_cnt,
                                                 key_schedule_cnt_len,
                                                 hkdf->nh,
                                                 dhkem,
                                                 hkdf,
                                                 aead);
  if (!exporter_secret)
    {
      free (key);
      free (base_nonce);
      key = NULL;
      base_nonce = NULL;
      return 0;
    }

  free (psk_id_hash);
  free (info_hash);

  return 1;
}

#ifndef HPKE_SKIP_NON_BASIC
// TODO maybe these setup functions can be emitted and shown as example
int
hpke_setup_base_s (uint8_t *pkr, size_t pkr_len, uint8_t **enc,
                   size_t *enc_len, uint8_t *info,
                   size_t info_len, void *random_ctx,
                   nettle_random_func *random,
                   const struct hpke_dhkem *dhkem,
                   const struct hpke_hkdf *hkdf,
                   const struct hpke_aead *aead,
                   uint8_t **key, uint8_t **base_nonce,
                   uint8_t **exporter_secret)
{
  int r;
  uint8_t *shared_secret = NULL;

  r = nettle_hpke_encap (pkr, pkr_len, enc, enc_len,
                         &shared_secret, dhkem, random_ctx, random);
  if (!r)
    return r;

  r = hpke_key_schedule (NULL, 0,
                         NULL, 0,
                         info, info_len,
                         shared_secret,
                         dhkem, hkdf, aead,
                         HPKE_MODE_BASE,
                         key, base_nonce, exporter_secret);
  free (shared_secret);
  return r;
}

int
hpke_setup_base_r (uint8_t *enc, size_t enc_len, uint8_t *pkr, size_t pkr_len,
                   uint8_t *skr, size_t skr_len, uint8_t *info,
                   size_t info_len, const struct hpke_dhkem *dhkem,
                   const struct hpke_hkdf *hkdf, const struct hpke_aead *aead,
                   uint8_t **key, uint8_t **base_nonce,
                   uint8_t **exporter_secret)
{
  int r;
  uint8_t *shared_secret = NULL;

  r = nettle_hpke_decap (enc, enc_len, pkr, pkr_len,
                         skr, skr_len, dhkem, &shared_secret);
  if (!r)
    return r;

  r = hpke_key_schedule (NULL, 0,
                         NULL, 0,
                         info, info_len,
                         shared_secret,
                         dhkem, hkdf, aead,
                         HPKE_MODE_BASE,
                         key, base_nonce, exporter_secret);
  
  free (shared_secret);
  return r;
}
#endif /* HPKE_SKIP_NON_BASIC */

int
hpke_seal (uint8_t *aad, size_t aad_len, uint8_t *pt,
           size_t pt_len, uint8_t **ct, size_t *ct_len,
           const struct hpke_aead *aead, uint8_t *key,
           uint8_t *base_nonce, uint64_t *seq_n)
{
  if (aead->aead == HPKE_AEAD_EXPORT_ONLY)
    return -1;
  uint8_t seq_octet[HPKE_AEAD_NN] = {0};
  uint8_t nonce[HPKE_AEAD_NN];
  mpz_t seq;
  const struct nettle_aead *n_aead = aead->alg;

  mpz_init_set_ui (seq, *seq_n);
  nettle_mpz_get_str_256 (HPKE_AEAD_NN, seq_octet, seq);
  mpz_clear (seq);

  memxor3 (nonce, base_nonce, seq_octet, HPKE_AEAD_NN);

  *ct_len = pt_len + n_aead->digest_size;
  *ct = gmp_alloc (*ct_len);

  TMP_DECL_ALIGN (c, n_aead->context_size);
  TMP_ALLOC_ALIGN (c, n_aead->context_size);
  n_aead->set_encrypt_key (c, key);
  n_aead->set_nonce (c, nonce);
  n_aead->update (c, aad_len, aad);
  n_aead->encrypt (c, pt_len, *ct, pt);
  n_aead->digest (c, n_aead->digest_size, (*ct)+pt_len);

  ++*seq_n;

  return 1;
}

int
hpke_open (uint8_t *aad, size_t aad_len, uint8_t *ct,
           size_t ct_len, uint8_t **pt, size_t *pt_len,
           const struct hpke_aead *aead, uint8_t *key,
           uint8_t *base_nonce, uint64_t *seq_n)
{
  if (aead->aead == HPKE_AEAD_EXPORT_ONLY)
    return 0;
  int r;
  uint8_t seq_octet[HPKE_AEAD_NN] = {0};
  uint8_t nonce[HPKE_AEAD_NN];
  uint8_t tag[GCM_DIGEST_SIZE];
  mpz_t seq;
  const struct nettle_aead *n_aead = aead->alg;

  mpz_init_set_ui (seq, *seq_n);
  nettle_mpz_get_str_256 (HPKE_AEAD_NN, seq_octet, seq);
  mpz_clear (seq);

  memxor3 (nonce, base_nonce, seq_octet, HPKE_AEAD_NN);

  *pt_len = ct_len - n_aead->digest_size;
  *pt = gmp_alloc (*pt_len);

  TMP_DECL_ALIGN (c, n_aead->context_size);
  TMP_ALLOC_ALIGN (c, n_aead->context_size);
  n_aead->set_decrypt_key (c, key);
  n_aead->set_nonce (c, nonce);
  n_aead->update (c, aad_len, aad);
  n_aead->decrypt (c, ct_len-n_aead->digest_size, *pt, ct);
  n_aead->digest (c, n_aead->digest_size, tag);

  memxor (tag, ct+(ct_len - n_aead->digest_size), n_aead->digest_size);
  int tag_cmp = 0;
  for (uint32_t i = 0; i < n_aead->digest_size; i++)
    tag_cmp += tag[i];
  r = tag_cmp == 0;

  ++*seq_n;

  return !r;
}

uint8_t *
hpke_export_secret (const struct hpke_dhkem *dhkem,
                    const struct hpke_hkdf *hkdf,
                    const struct hpke_aead *aead,
                    uint8_t *exporter_secret, uint8_t *exporter_context,
                    size_t exporter_context_len, size_t l)
{
  if (l > 255 * hkdf->nh)
    return NULL;

  return _nettle_labeled_expand_hpke (exporter_secret,
                                      "sec",
                                      exporter_context,
                                      exporter_context_len,
                                      l,
                                      dhkem,
                                      hkdf,
                                      aead);
}
