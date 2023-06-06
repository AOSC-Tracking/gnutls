/* hpke-dhkem->h

   DHKEM Encapsulation and Decapsulation.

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

#include "hpke.h"

#include <nettle/ecc.h>
#include <nettle/ecc-curve.h>
#include "hpke-gmp.h"
#include "nettle-alloca.h"
#include <nettle/curve25519.h>
#include <nettle/curve448.h>

int
_nettle_hpke_encap_prime (const struct hpke_dhkem *dhkem,
                          uint8_t *pkr, size_t pkr_len,
                          uint8_t **dh_ser, size_t *dh_ser_len,
                          uint8_t **enc, size_t *enc_len,
                          uint8_t *entropy)
{
  struct ecc_point p, dh, pR;
  struct ecc_scalar key;
  mpz_t x;
  int r = 1;

  assert(dh_ser);

  ecc_point_init (&pR, dhkem->ecc);
  _nettle_octet_to_ecc_point (&pR, pkr, pkr_len);

  ecc_point_init (&p, dhkem->ecc);
  ecc_scalar_init (&key, dhkem->ecc);

  r = _nettle_derive_key_pair_p (entropy, dhkem->nsk, dhkem, &key, &p);
  if (!r)
    return 0;

  ecc_point_init (&dh, dhkem->ecc);
  ecc_point_mul (&dh, &key, &pR);

  mpz_init (x);
  ecc_point_get (&dh, x, NULL);
  *dh_ser_len = (ecc_bit_size(dhkem->ecc) + 7) / 8;
  *dh_ser = malloc (*dh_ser_len);
  if (!dh_ser)
    {
      r = 0;
      goto out;
    }

  nettle_mpz_get_str_256 (*dh_ser_len, *dh_ser, x);

  _nettle_ecc_point_to_octet (enc, enc_len, &p, dhkem);

out:
  mpz_clear (x);
  ecc_point_clear (&p);
  ecc_point_clear (&pR);
  ecc_point_clear (&dh);
  ecc_scalar_clear (&key);

  return r;
}

int
_nettle_hpke_decap_prime (const struct hpke_dhkem *dhkem,
                          uint8_t *enc, size_t enc_len,
                          uint8_t *skr, size_t skr_len,
                          uint8_t **dh_ser, size_t *dh_ser_len)
{
  struct ecc_point pkE, dh;
  struct ecc_scalar skR;
  mpz_t x, z;
  ecc_point_init (&pkE, dhkem->ecc);
  ecc_point_init (&dh, dhkem->ecc);
  ecc_scalar_init (&skR, dhkem->ecc);
  int r = 1;

  assert(dh_ser);

  mpz_init (z);
  nettle_mpz_set_str_256_u (z, skr_len, skr);
  ecc_scalar_set (&skR, z);
  mpz_clear (z);

  r = _nettle_octet_to_ecc_point (&pkE, enc, enc_len);
  if (!r)
    goto out;

  ecc_point_mul (&dh, &skR, &pkE);

  mpz_init (x);
  ecc_point_get (&dh, x, NULL);
  *dh_ser_len = (ecc_bit_size(dhkem->ecc) + 7) / 8;
  *dh_ser = malloc (*dh_ser_len);
  if (!dh_ser)
    {
      r = 0;
      goto out;
    }

  nettle_mpz_get_str_256 (*dh_ser_len, *dh_ser, x);

out:
  mpz_clear (x);
  ecc_point_clear (&pkE);
  ecc_point_clear (&dh);
  ecc_scalar_clear (&skR);

  return r;
}

/* pkR is an octet string representing the
 * point on the ec */
int
nettle_hpke_encap (uint8_t *pkr, size_t pkr_len,
                   uint8_t **enc, size_t *enc_len,
                   uint8_t **shared_secret,
                   const struct hpke_dhkem *dhkem,
                   void *random_ctx, nettle_random_func *random)
{
  uint8_t *dh_ser;
  size_t dh_ser_len;
  uint8_t entropy[HPKE_NSK_MAX];
  int r;

  assert(shared_secret);

  random (random_ctx, HPKE_NSK_MAX, entropy);

  r = dhkem->encap (dhkem, pkr, pkr_len, &dh_ser, &dh_ser_len,
                    enc, enc_len, (uint8_t*)entropy);
  if (!r)
    return 0;

  TMP_DECL (kem_context, uint8_t, *enc_len + pkr_len);
  TMP_ALLOC (kem_context, *enc_len + pkr_len);
  memcpy (kem_context, *enc, *enc_len);
  memcpy (kem_context + *enc_len, pkr, pkr_len);

  *shared_secret = _nettle_extract_and_expand_kem (dh_ser,
                                                   dh_ser_len,
                                                   kem_context,
                                                   *enc_len+pkr_len,
                                                   dhkem);
  free (dh_ser);
  if (!shared_secret)
      return 0;

  return 1;
}

int
nettle_hpke_decap (uint8_t *enc, size_t enc_len, uint8_t *pkr, size_t pkr_len,
                   uint8_t *skr, size_t skr_len, const struct hpke_dhkem *dhkem,
                   uint8_t **shared_secret)
{
  uint8_t *dh_ser;
  size_t dh_ser_len;
  int r;

  r = dhkem->decap (dhkem, enc, enc_len, skr, skr_len, &dh_ser, &dh_ser_len);
  if (!r)
    return 0;

  TMP_DECL (kem_context, uint8_t, enc_len + pkr_len);
  TMP_ALLOC (kem_context, enc_len + pkr_len);

  memcpy (kem_context, enc, enc_len);
  memcpy (kem_context + enc_len, pkr, pkr_len);

  *shared_secret = _nettle_extract_and_expand_kem (dh_ser,
                                                  dh_ser_len,
                                                  kem_context,
                                                  enc_len+pkr_len,
                                                  dhkem);
  free (dh_ser);
  if (!*shared_secret)
    return 0;

  return 1;
}

int
_nettle_hpke_encap_montgomery (const struct hpke_dhkem *dhkem, uint8_t *pkr,
                               size_t pkr_len, uint8_t **dh_ser,
                               size_t *dh_ser_len, uint8_t **enc,
                               size_t *enc_len, uint8_t *entropy)
{
  uint8_t *sk;
  int r;
  
  r = _nettle_derive_key_pair_x (entropy, dhkem->nsk, enc, enc_len, dhkem, &sk);
  if (!r)
    return 0;

  *dh_ser_len = dhkem->nsk;
  *dh_ser = malloc (*dh_ser_len);

  dhkem->mul (*dh_ser, sk, pkr);

  free (sk);

  return 1;
}


int
_nettle_hpke_decap_montgomery (const struct hpke_dhkem *dhkem, uint8_t *enc,
                               size_t enc_len, uint8_t *skr, size_t skr_len,
                               uint8_t **dh_ser, size_t *dh_ser_len)
{
  *dh_ser_len = dhkem->nsk;
  *dh_ser = malloc (*dh_ser_len);
  dhkem->mul(*dh_ser, skr, enc);
  return 1;
}


