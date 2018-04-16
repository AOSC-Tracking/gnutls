/*
 * Copyright (C) 2017-2018 Free Software Foundation, Inc.
 *
 * Author: Ander Juaristi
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
 * along with this program.  If not, see <http://www.gnu.org/licenses/>
 *
 */

#include "gnutls_int.h"
#include "ext/psk_ke_modes.h"
#include "ext/pre_shared_key.h"

static bool
psk_ke_modes_is_required(gnutls_session_t session)
{
	gnutls_psk_client_credentials_t cred;

	if (session->internals.session_ticket_enable &&
	    session->internals.tls13_ticket.ticket.data != NULL)
		return 1;

	if (session->internals.priorities->have_psk) {
		cred = (gnutls_psk_client_credentials_t)
		    _gnutls_get_cred(session, GNUTLS_CRD_PSK);
		if (cred && _gnutls_have_psk_credentials(cred))
			return 1;
	}

	return 0;
}

static unsigned
psk_ke_modes_get_enabled(gnutls_session_t session, uint8_t ke_modes[2])
{
	unsigned i;
	bool have_psk = 0, have_dhpsk = 0;

	for (i = 0; i < session->internals.priorities->_kx.algorithms; i++) {
		switch (session->internals.priorities->_kx.priority[i]) {
		case GNUTLS_KX_PSK:
			have_psk = 1;
			break;
		case GNUTLS_KX_DHE_PSK:
		case GNUTLS_KX_ECDHE_PSK:
			have_dhpsk = 1;
			break;
		default:
			break;
		}
		if (have_psk && have_dhpsk)
			break;
	}

	i = 0;
	if (have_psk)
		ke_modes[i++] = PSK_KE;
	if (have_dhpsk)
		ke_modes[i++] = PSK_DHE_KE;

	/* If no modes are enabled in priority strings and the client
	 * has a ticket to send, enable DHE-PSK at least */
	if (i == 0 &&
	    session->internals.session_ticket_enable &&
	    session->internals.tls13_ticket.ticket.data != NULL) {
		ke_modes[0] = PSK_DHE_KE;
		return 1;
	}

	return i;
}

static int
psk_ke_modes_send_params(gnutls_session_t session,
			 gnutls_buffer_t extdata)
{
	int ret;
	uint8_t ke_modes[2];
	unsigned ke_modes_len;
	const version_entry_st *vers;

	/* Server doesn't send psk_key_exchange_modes */
	if (session->security_parameters.entity == GNUTLS_SERVER)
		return 0;

	vers = _gnutls_version_max(session);
	if (!vers || !vers->tls13_sem)
		return 0;

	if (!psk_ke_modes_is_required(session))
		return 0;

	ke_modes_len = psk_ke_modes_get_enabled(session, ke_modes);

	ret = _gnutls_buffer_append_data_prefix(extdata, 8, ke_modes, ke_modes_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	session->internals.hsk_flags |= HSK_PSK_KE_MODES_SENT;

	return 0;
}

static int
psk_ke_modes_recv_params(gnutls_session_t session,
			 const unsigned char *data, size_t _len)
{
	const uint8_t *ke_modes;
	uint8_t ke_modes_len;
	ssize_t len = _len;
	const version_entry_st *vers = get_version(session);
	unsigned have_dhpsk = 0;
	unsigned have_psk = 0;
	unsigned i;

	/* Client doesn't receive psk_key_exchange_modes */
	if (session->security_parameters.entity == GNUTLS_CLIENT)
		return gnutls_assert_val(GNUTLS_E_RECEIVED_ILLEGAL_EXTENSION);

	/* we set hsk_flags to HSK_PSK_KE_MODE_INVALID on failure to ensure that
	 * when we parse the pre-shared key extension we detect PSK_KE_MODES as
	 * received. */
	if (!vers || !vers->tls13_sem) {
		session->internals.hsk_flags |= HSK_PSK_KE_MODE_INVALID;
		return gnutls_assert_val(0);
	}

	DECR_LEN(len, 1);
	ke_modes_len = *(data++);
	ke_modes = data;
	DECR_LEN(len, ke_modes_len);

	for (i = 0; i < ke_modes_len; i++) {
		_gnutls_handshake_log("EXT[%p]: PSK KE mode %.2x received\n",
				      session, (unsigned)ke_modes[i]);
		switch (ke_modes[i]) {
		case PSK_KE:
			have_psk = 1;
			break;
		case PSK_DHE_KE:
			have_dhpsk = 1;
			break;
		default:
			gnutls_assert();
			break;
		}
		if (have_psk && have_dhpsk)
			break;
	}

	i = 0;
	if (have_psk)
		session->internals.psk_ke_modes[i++] = PSK_KE;
	if (have_dhpsk)
		session->internals.psk_ke_modes[i++] = PSK_DHE_KE;
	session->internals.psk_ke_modes_size = i;

	session->internals.hsk_flags |= HSK_PSK_KE_MODES_RECEIVED;

	return 0;
}

const hello_ext_entry_st ext_psk_ke_modes = {
	.name = "PSK Key Exchange Modes",
	.tls_id = 45,
	.gid = GNUTLS_EXTENSION_PSK_KE_MODES,
	.parse_type = GNUTLS_EXT_TLS,
	.validity = GNUTLS_EXT_FLAG_CLIENT_HELLO | GNUTLS_EXT_FLAG_TLS13_SERVER_HELLO,
	.send_func = psk_ke_modes_send_params,
	.recv_func = psk_ke_modes_recv_params
};
