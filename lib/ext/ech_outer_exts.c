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

#include <ext/ech_outer_exts.h>

static int _gnutls_ech_outer_exts_send_params(gnutls_session_t session,
					      gnutls_buffer_st *extdata);

const hello_ext_entry_st ext_mod_ech_outer_exts = {
	.name = "ECH Outer Extensions",
	.tls_id = 0xfd00,
	.gid = GNUTLS_EXTENSION_ECH_OUTER_EXTS,
	.client_parse_point = GNUTLS_EXT_TLS,
	.server_parse_point = GNUTLS_EXT_TLS,
	.validity = GNUTLS_EXT_FLAG_TLS | GNUTLS_EXT_FLAG_CLIENT_HELLO |
		    GNUTLS_EXT_FLAG_TLS13_SERVER_HELLO | GNUTLS_EXT_FLAG_EE |
		    GNUTLS_EXT_FLAG_HRR,
	.send_func = _gnutls_ech_outer_exts_send_params,
	.cannot_be_overriden = 1
};

static int _gnutls_ech_outer_exts_send_params(gnutls_session_t session,
					      gnutls_buffer_st *extdata)
{
	if (!IS_SERVER(session)) {
		if (session->internals.ech.gen_ext == ECH_GEN_ENCODED_INNER) {
			size_t len = session->internals.ech.outer_exts_len;

			_gnutls_buffer_append_prefix(extdata, 8, 2);
			for (size_t i = 0; i < len; i++) {
				_gnutls_buffer_append_prefix(
					extdata, 16,
					session->internals.ech.outer_exts[i]);
			}
		}
	}
	return 0;
}
