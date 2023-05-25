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

#include "gnutls_int.h"
#include <ext/ech_outer_exts.h>

static int _gnutls_ech_outer_exts_recv_params(gnutls_session_t session,
					      const uint8_t *data,
					      size_t data_size);
static int _gnutls_ech_outer_exts_send_params(gnutls_session_t session,
					      gnutls_buffer_st *extdata);
static void _gnutls_ech_outer_exts_deinit_data(gnutls_ext_priv_data_t priv);

const hello_ext_entry_st ext_mod_ech_outer_exts = {
	.name = "Ech Outer Extensions",
	.tls_id = 0xfd00,
	.gid = GNUTLS_EXTENSION_ECH_OUTER_EXTS,
	.client_parse_point = GNUTLS_EXT_TLS,
	.server_parse_point = GNUTLS_EXT_TLS,
	.validity = GNUTLS_EXT_FLAG_TLS | GNUTLS_EXT_FLAG_CLIENT_HELLO |
		    GNUTLS_EXT_FLAG_TLS13_SERVER_HELLO | GNUTLS_EXT_FLAG_EE |
		    GNUTLS_EXT_FLAG_HRR,
	.recv_func = _gnutls_ech_outer_exts_recv_params,
	.send_func = _gnutls_ech_outer_exts_send_params,
	.deinit_func = _gnutls_ech_outer_exts_deinit_data,
	.cannot_be_overriden = 1
};

static int _gnutls_ech_outer_exts_recv_params(gnutls_session_t session,
					      const uint8_t *data,
					      size_t data_size)
{
	return 0;
}
static int _gnutls_ech_outer_exts_send_params(gnutls_session_t session,
					      gnutls_buffer_st *extdata)
{
	return GNUTLS_E_INT_RET_0;
}

static void _gnutls_ech_outer_exts_deinit_data(gnutls_ext_priv_data_t priv)
{
	gnutls_free(priv);
}
