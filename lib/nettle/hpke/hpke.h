/* hpke.h

   HPKE public functions.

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

#ifndef __HPKE_HPKE_H__
#define __HPKE_HPKE_H__

#include <stdint.h>

#include <nettle/ecc.h>
#include "hpke-internal.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Name mangling */
#define hpke_setup_base_s nettle_hpke_setup_base_s
#define hpke_setup_base_r nettle_hpke_setup_base_r
#define hpke_encap nettle_hpke_encap
#define hpke_decap nettle_hpke_decap
#define hpke_seal nettle_hpke_seal
#define hpke_open nettle_hpke_open
#define hpke_export_secret nettle_hpke_export_secret
#define hpke_key_schedule nettle_hpke_key_schedule

extern const struct hpke_dhkem nettle_hpke_dhkem_p256;

extern const struct hpke_dhkem nettle_hpke_dhkem_x25519;

extern const struct hpke_hkdf nettle_hpke_hkdf_sha256;

extern const struct hpke_aead nettle_hpke_aead_aes128;
extern const struct hpke_aead nettle_hpke_aead_export;

enum hpke_mode_e;

int
hpke_encap (uint8_t *pkr, size_t pkr_len,
            uint8_t **enc, size_t *enc_len,
            uint8_t **shared_secret,
            const struct hpke_dhkem *dhkem,
            void *random_ctx, nettle_random_func *random);

int
hpke_decap (uint8_t *enc, size_t enc_len, uint8_t *pkr, size_t pkr_len,
            uint8_t *skr, size_t skr_len, const struct hpke_dhkem *dhkem,
            uint8_t **shared_secret);

/*
 * lengths:
 * key - aead->nk
 * base_nonce - HPKE_AEAD_NN
 * exporter_secret - hkdf->nh
 */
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
                   uint8_t **exporter_secret);

int
hpke_seal (uint8_t *aad, size_t aad_len, uint8_t *pt,
           size_t pt_len, uint8_t **ct, size_t *ct_len,
           const struct hpke_aead *aead, uint8_t *key,
           uint8_t *base_nonce, uint64_t *seq_n);

int
hpke_open (uint8_t *aad, size_t aad_len, uint8_t *ct,
           size_t ct_len, uint8_t **pt, size_t *pt_len,
           const struct hpke_aead *aead, uint8_t *key,
           uint8_t *base_nonce, uint64_t *seq_n);

uint8_t *
hpke_export_secret (const struct hpke_dhkem *dhkem,
                    const struct hpke_hkdf *hkdf,
                    const struct hpke_aead *aead,
                    uint8_t *exporter_secret, uint8_t *exporter_context,
                    size_t exporter_context_len, size_t l);

#ifdef __cplusplus
}
#endif

#endif /* __HPKE_HPKE_H__ */
