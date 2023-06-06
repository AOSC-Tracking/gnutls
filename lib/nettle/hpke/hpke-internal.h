/* hpke-internal.h

   HPKE private functions.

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

#ifndef __HPKE_INTERNAL__
#define __HPKE_INTERNAL__

#include <stdint.h>

#include <nettle/ecc.h>
#include <nettle/nettle-meta.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HPKE_RFC_NUM      "HPKE-v1"
#define HPKE_RFC_NUM_LEN  7
#define HPKE_AEAD_NN      12
#define HPKE_NSK_MAX      66

struct hpke_dhkem;

typedef int nettle_hpke_encap_helper (const struct hpke_dhkem *dhkem,
                                      uint8_t *pkr, size_t pkr_len,
                                      uint8_t **dh_ser, size_t *dh_ser_len,
                                      uint8_t **enc, size_t *enc_len,
                                      uint8_t *entropy);

typedef int nettle_hpke_decap_helper (const struct hpke_dhkem *dhkem,
                                      uint8_t *enc, size_t enc_len,
                                      uint8_t *skr, size_t skr_len,
                                      uint8_t **dh_ser, size_t *dh_ser_len);

enum hpke_mode_e {  
  HPKE_MODE_BASE=0,
  HPKE_MODE_PSK=1,
  HPKE_MODE_AUTH,
  HPKE_MODE_AUTH_PSK,
};

enum hpke_hkdf_e {
  HPKE_HKDF_SHA256=1,
  HPKE_HKDF_SHA384,
  HPKE_HKDF_SHA512,
};

enum hpke_aead_e {
  HPKE_AEAD_AES_128_GCM=1,
  HPKE_AEAD_AES_256_GCM,
  HPKE_AEAD_CHACHA20POLY1305,
  HPKE_AEAD_EXPORT_ONLY=0xffff,
};

enum hpke_dhkem_e {
  HPKE_DHKEM_P256=0x0010,
  HPKE_DHKEM_P384=0x0011,
  HPKE_DHKEM_P521=0x0012,
  HPKE_DHKEM_X25519=0x0020,
  HPKE_DHKEM_X448=0x0021,
};

struct hpke_dhkem
{
	enum hpke_dhkem_e dhkem;
	uint8_t Nsecret;
	uint8_t nsk;
  uint8_t byte_mask;
	const struct ecc_curve *ecc;
  const struct nettle_mac *hmac;
  nettle_hpke_encap_helper *encap;
  nettle_hpke_decap_helper *decap;
  void (*mul)(uint8_t *q, const uint8_t *n, const uint8_t *p);
  void (*mul_g)(uint8_t *q, const uint8_t *n);
};

struct hpke_hkdf
{
	enum hpke_hkdf_e hkdf;
	uint8_t nh;
  const struct nettle_mac *hmac;
};

struct hpke_aead
{
	enum hpke_aead_e aead;
	uint8_t nk;
  const struct nettle_aead *alg;
};

int
_nettle_ecc_point_to_octet (uint8_t **s, size_t *s_len, struct ecc_point *p,
                            const struct hpke_dhkem *dhkem);

int
_nettle_octet_to_ecc_point (struct ecc_point *p, uint8_t *s, size_t s_len);

/* the sizes of the outputs of extract and expand functions are
 * dependent on the digest size */
uint8_t *
_nettle_labeled_extract_kem (uint8_t *salt, size_t salt_len, const char *label,
                             uint8_t *ikm, size_t ikm_len,
                             const struct hpke_dhkem *dhkem);

uint8_t *
_nettle_labeled_expand_kem (uint8_t *prk, const char *label,
                            uint8_t *info, size_t info_len, uint16_t l,
                            const struct hpke_dhkem *dhkem);

uint8_t *
_nettle_extract_and_expand_kem (uint8_t *dh, size_t dh_len,
                                uint8_t *kem_context, size_t kem_context_len,
                                const struct hpke_dhkem *dhkem);

uint8_t *
_nettle_labeled_extract_hpke (uint8_t *salt, size_t salt_len, const char *label,
                              uint8_t *ikm, size_t ikm_len,
                              const struct hpke_dhkem *dhkem,
                              const struct hpke_hkdf *hkdf,
                              const struct hpke_aead *aead);

uint8_t *
_nettle_labeled_expand_hpke (uint8_t *prk, const char *label,
                             uint8_t *info, size_t info_len, uint16_t l,
                             const struct hpke_dhkem *dhkem,
                             const struct hpke_hkdf *hkdf,
                             const struct hpke_aead *aead);

int
_nettle_derive_key_pair_p (uint8_t *ikm, size_t ikm_len,
                           const struct hpke_dhkem *dhkem,
                           struct ecc_scalar *sk, struct ecc_point *pk);

int
_nettle_derive_key_pair_x (uint8_t *ikm, size_t ikm_len, uint8_t **enc,
                           size_t *enc_len, const struct hpke_dhkem *dhkem,
                           uint8_t **sk);

nettle_hpke_encap_helper _nettle_hpke_encap_prime;
nettle_hpke_decap_helper _nettle_hpke_decap_prime;
nettle_hpke_encap_helper _nettle_hpke_encap_montgomery;
nettle_hpke_decap_helper _nettle_hpke_decap_montgomery;

#ifdef __cplusplus
}
#endif

#endif /* __HPKE_INTERNAL__ */
