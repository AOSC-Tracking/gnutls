/* hpke-hkdf.h

   HKDF for P and X curves.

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

#include <stdlib.h>

#include "hpke-internal.h"
#include "hpke.h"

#include "hpke-gmp.h"

int
_nettle_derive_key_pair_p (uint8_t *ikm, size_t ikm_len,
                           const struct hpke_dhkem *dhkem,
                           struct ecc_scalar *sk, struct ecc_point *pk)
{
  int r = 1, counter = 0;
  uint8_t *dkp_prk = NULL, *bytes = NULL;
  mpz_t z;

  mpz_init (z);

  dkp_prk = _nettle_labeled_extract_kem (NULL, 0, "dkp_prk", ikm, ikm_len,
                                         dhkem);
  if (!dkp_prk)
    {
      r = 0;
      goto out;
    }
  while (ecc_scalar_set(sk, z))
    {
      if (counter > 255)
        {
          r = 0;
          goto out;
        }
      uint8_t counter_oct[1];
      nettle_mpz_get_str_256 (1, counter_oct, z);
      bytes = _nettle_labeled_expand_kem (dkp_prk,
                                          "candidate",
                                          counter_oct,
                                          1,
                                          dhkem->nsk,
                                          dhkem);
      if (!bytes)
        {
          r = 0;
          goto out;
        }
        bytes[0] &= dhkem->byte_mask;
      /*
       * keeping this here as a note when other algos
       * will be added
      if (dhkem->dhkem == HPKE_DHKEM_P256)
        bytes[0] &= 0xff;
      else
        bytes[0] &= 0x01;
      */

      nettle_mpz_set_str_256_u (z, dhkem->nsk, bytes);
      counter++;
      free (bytes);
    }

  ecc_scalar_set (sk, z);

  ecc_point_mul_g (pk, sk);

out:
  free (dkp_prk);
  mpz_clear (z);

  return r;
}

int
_nettle_derive_key_pair_x (uint8_t *ikm, size_t ikm_len,uint8_t **enc,
                           size_t *enc_len, const struct hpke_dhkem *dhkem,
                           uint8_t **sk)
{
  uint8_t *dkp_prk;
  *enc = gmp_alloc (dhkem->nsk);
  if (!*enc)
    return 0;

  dkp_prk = _nettle_labeled_extract_kem (NULL, 0, "dkp_prk", ikm, ikm_len,
                                         dhkem);
  if (!dkp_prk)
    {
      free (*enc);
      *enc = NULL;
      return 0;
    }
  *sk = _nettle_labeled_expand_kem (dkp_prk,
                                    "sk",
                                    NULL,
                                    0,
                                    dhkem->nsk,
                                    dhkem);
  if (!*sk)
    {
      free (*enc);
      *enc = NULL;
      free (dkp_prk);
      return 0;
    }

  dhkem->mul_g (*enc, *sk);
  *enc_len = dhkem->nsk;

  free (dkp_prk);

  return 1;
}


