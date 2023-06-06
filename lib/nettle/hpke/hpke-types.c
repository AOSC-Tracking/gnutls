/* hpke-types.h

   Helper and context functions.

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

#include "hpke-internal.h"
#include "hpke.h"

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "hpke-gmp.h"

#include <nettle/hmac.h>
#include <nettle/ecc.h>
#include <nettle/ecc-curve.h>
#include <nettle/curve25519.h>
#include <nettle/curve448.h>

int
_nettle_ecc_point_to_octet (uint8_t **s, size_t *s_len, struct ecc_point *p,
                            const struct hpke_dhkem *dhkem)
{
  if (!*p->p)
    {
      *s = gmp_alloc (1);
      **s = 0x00;
      return 1;
    }
  size_t bit_size = (ecc_bit_size(dhkem->ecc) + 7) / 8;

  mpz_t x,y;
  mpz_init (x);
  mpz_init (y);
  ecc_point_get (p, x, y);

  *s_len = 2*bit_size+1;
  *s = gmp_alloc (*s_len);
  if (!*s)
    return 0;
  **s = 0x04;

  nettle_mpz_get_str_256 (bit_size, (*s)+1, x);
  nettle_mpz_get_str_256 (bit_size, (*s)+1+bit_size, y);

  mpz_clear (x);
  mpz_clear (y);

  return 1;
}

int
_nettle_octet_to_ecc_point (struct ecc_point *p, uint8_t *s, size_t s_len)
{
  mpz_t x, y;
  int r = 1;

  mpz_init (x);
  mpz_init (y);

  if (!s[0])
    r = ecc_point_set (p, x, y);
  else if (s[0] == 0x04)
    {
      unsigned bit_size = ((s_len-1)/2);
      nettle_mpz_set_str_256_u (x, bit_size, s+1);
      nettle_mpz_set_str_256_u (y, bit_size, s+1+bit_size);
      r = ecc_point_set (p, x, y);
    }

  mpz_clear (x);
  mpz_clear (y);

  return r;
}
