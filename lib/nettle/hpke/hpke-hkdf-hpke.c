/* hpke-hkdf-hpke.h

   HKDF used anywhere else than the KEM part.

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

#if HAVE_CONFIG_H
# include "config.h"
#endif

#include <string.h>
#include <stdlib.h>

#include "hpke-internal.h"
#include "hpke.h"

#include "hpke-gmp.h"
#include <nettle/hkdf.h>
#include "nettle-alloca.h"
#include <nettle/hmac.h>

uint8_t *
_nettle_labeled_extract_hpke (uint8_t *salt, size_t salt_len,
                              const char *label,
                              uint8_t *ikm, size_t ikm_len,
                              const struct hpke_dhkem *dhkem,
                              const struct hpke_hkdf *hkdf,
                              const struct hpke_aead *aead)
{
  uint8_t *dst;
  mpz_t id_conv;

  size_t labeled_ikm_offset = HPKE_RFC_NUM_LEN;
  const size_t label_len = strlen(label);
  const size_t labeled_ikm_len = HPKE_RFC_NUM_LEN + 10
                                 + label_len + ikm_len;
  const struct nettle_mac *hmac_s = hkdf->hmac;

  TMP_DECL (labeled_ikm, uint8_t, labeled_ikm_len);
  TMP_ALLOC (labeled_ikm, labeled_ikm_len);
  memcpy (labeled_ikm, HPKE_RFC_NUM, HPKE_RFC_NUM_LEN);

  uint8_t id[2];

  mpz_init_set_ui (id_conv, dhkem->dhkem);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);

  memcpy (labeled_ikm + labeled_ikm_offset, "HPKE", 4);
  labeled_ikm_offset += 4;
  memcpy (labeled_ikm + labeled_ikm_offset, id, 2);
  labeled_ikm_offset += 2;

  mpz_init_set_ui (id_conv, hkdf->hkdf);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);
  memcpy (labeled_ikm + labeled_ikm_offset, id, 2);
  labeled_ikm_offset += 2;

  mpz_init_set_ui (id_conv, aead->aead);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);
  memcpy (labeled_ikm + labeled_ikm_offset, id, 2);
  labeled_ikm_offset += 2;

  memcpy (labeled_ikm + labeled_ikm_offset, label, label_len);
  labeled_ikm_offset += label_len;
  memcpy (labeled_ikm + labeled_ikm_offset, ikm, ikm_len);

  TMP_DECL_ALIGN (ctx, hmac_s->context_size);
  TMP_ALLOC_ALIGN (ctx, hmac_s->context_size);
  if(hkdf->hkdf == HPKE_HKDF_SHA256)
    hmac_sha256_set_key (ctx, salt_len, salt);
  else
    hmac_sha512_set_key (ctx, salt_len, salt);
  dst = gmp_alloc (hmac_s->digest_size);
  if (!dst)
    return NULL;
  hkdf_extract (ctx,
                hmac_s->update,
                hmac_s->digest,
                hmac_s->digest_size,
                labeled_ikm_len,
                labeled_ikm,
                dst);

  return dst;
}

uint8_t *
_nettle_labeled_expand_hpke (uint8_t *prk, const char *label,
                             uint8_t *info, size_t info_len, uint16_t l,
                             const struct hpke_dhkem *dhkem,
                             const struct hpke_hkdf *hkdf,
                             const struct hpke_aead *aead)
{
  uint8_t id[2];
  uint8_t *dst;
  mpz_t id_conv;

  size_t labeled_info_offset = 2;
  const size_t label_len = strlen(label);
  const size_t labeled_info_len = 2 + HPKE_RFC_NUM_LEN + 10
                                  + label_len + info_len;
  const struct nettle_mac *hmac_s = hkdf->hmac;

  TMP_DECL (labeled_info, uint8_t, labeled_info_len);
  TMP_ALLOC (labeled_info, labeled_info_len);
  dst = gmp_alloc (l);
  if (!dst)
    return NULL;

  mpz_init_set_ui (id_conv, l);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);
  memcpy (labeled_info, id, 2);
  memcpy (labeled_info + labeled_info_offset, HPKE_RFC_NUM, HPKE_RFC_NUM_LEN);
  labeled_info_offset += HPKE_RFC_NUM_LEN;

  mpz_init_set_ui (id_conv, dhkem->dhkem);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);

  memcpy (labeled_info + labeled_info_offset, "HPKE", 4);
  labeled_info_offset += 4;
  memcpy (labeled_info + labeled_info_offset, id, 2);
  labeled_info_offset += 2;

  mpz_init_set_ui (id_conv, hkdf->hkdf);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);
  memcpy (labeled_info + labeled_info_offset, id, 2);
  labeled_info_offset += 2;

  mpz_init_set_ui (id_conv, aead->aead);
  nettle_mpz_get_str_256 (2, id, id_conv);
  mpz_clear (id_conv);
  memcpy (labeled_info + labeled_info_offset, id, 2);
  labeled_info_offset += 2;

  memcpy (labeled_info + labeled_info_offset, label, label_len);
  labeled_info_offset += label_len;
  memcpy (labeled_info + labeled_info_offset, info, info_len);

  TMP_DECL_ALIGN (ctx, hmac_s->context_size);
  TMP_ALLOC_ALIGN (ctx, hmac_s->context_size);
  hmac_s->set_key (ctx, prk);
  hkdf_expand (ctx,
               hmac_s->update,
               hmac_s->digest,
               hmac_s->digest_size,
               labeled_info_len,
               labeled_info,
               l,
               dst);

  return dst;
}
