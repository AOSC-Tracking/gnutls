/* hpke-dhkem-p256.c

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
#include <nettle/ecc.h>

extern const struct ecc_curve _nettle_secp_256r1;

const struct hpke_dhkem nettle_hpke_dhkem_p256 = 
  {
    HPKE_DHKEM_P256,
    32, 32, 0xff,
    &_nettle_secp_256r1,
    &nettle_hmac_sha256,
    _nettle_hpke_encap_prime,
    _nettle_hpke_decap_prime,
    NULL, NULL,
  };
