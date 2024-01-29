/*
 * Copyright (C) 2023
 * Author: Ajit Singh
 *
 * This file is part of GnuTLS.
 *
 * The GnuTLS is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 *
 */

#ifndef GNUTLS_LIB_EXT_ECH_PROVIDER_H
#define GNUTLS_LIB_EXT_ECH_PROVIDER_H

#include "gnutls_int.h"
#include <ext/ech.h>

int _gnutls_ech_preprocess_client_hello(gnutls_session_t session,
					gnutls_buffer_t data);

/* against server hello */
int _gnutls_ech_check_acceptance(gnutls_session_t session);
int _gnutls_ech_update_server_random(gnutls_session_t session, uint8_t *data,
				     uint32_t datalen);

/* against HRR */
int _gnutls_ech_update_ech_payload(gnutls_session_t session, uint8_t *data,
				   uint32_t datalen);
int _gnutls_ech_check_hrr_acceptance(gnutls_session_t session);

#endif
