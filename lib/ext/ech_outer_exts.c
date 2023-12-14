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
static int _gnutls_ech_outer_exts_recv_params(gnutls_session_t session,
					      const uint8_t *data,
					      size_t data_size);

const hello_ext_entry_st ext_mod_ech_outer_exts = {
	.name = "ECH Outer Extensions",
	.tls_id = 0xfd00,
	.gid = GNUTLS_EXTENSION_ECH_OUTER_EXTS,
	.client_parse_point = GNUTLS_EXT_NONE,
	.server_parse_point = GNUTLS_EXT_ECH,
	.validity = GNUTLS_EXT_FLAG_TLS | GNUTLS_EXT_FLAG_CLIENT_HELLO,
	.send_func = _gnutls_ech_outer_exts_send_params,
	.recv_func = _gnutls_ech_outer_exts_recv_params,
	.cannot_be_overriden = 1
};

static int decode_inner(gnutls_session_t session, const uint8_t *data,
			size_t data_size)
{
	int ret = 0;
	gnutls_buffer_st inner;
	size_t len, total_len;
	const uint8_t *ptr;
	gnutls_datum_t full_ch_outer;
	uint16_t offset, size;

	/* to ensure same extension is not referenced twice */
	size_t ref_exts = 0;

	_gnutls_buffer_init(&inner);

	/* compressed inner */
	ptr = session->internals.ech.client_hello_inner.data;
	total_len = session->internals.ech.client_hello_inner.length;

	/* copy from compresed inner upto *data ptr */
	len = (data - ptr) - 4; /* tls_id + ext_length = 4 */
	DECR_LEN(total_len, len);
	ret = _gnutls_buffer_append_data(&inner, ptr, len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	ptr += len;

	ret = _gnutls_ext_get_full_client_hello(session, &full_ch_outer);
	if (!ret) {
		ret = gnutls_assert_val(-1);
		goto cleanup;
	}

	/* replace ech_outer_ext with compressed exts into CHInner from CHOuter */
	for (size_t i = 0; i < session->internals.ech.outer_exts_len; i++) {
		uint16_t gid, tls_id;
		const uint8_t *ext_ptr;
		size_t ext_data_len, last_offset = 0;

		tls_id = session->internals.ech.outer_exts[i];
		gid = _gnutls_ext_tls_id_gid(session, tls_id);
		if (gid == GNUTLS_EXTENSION_INVALID) {
			/* Ignore if extension not supported by GNUTLS */
			continue;
		}

		if ((ref_exts & (1 << gid)) || gid == GNUTLS_EXTENSION_ECH) {
			/* Refrenced more than once, or refrenced ECH_EXT */
			ret = gnutls_assert_val(GNUTLS_E_ILLEGAL_PARAMETER);
			goto cleanup;
		}

		/* this offset indicate start position of exts data
		   ([tls_id][size][data])
		*/
		offset = _gnutls_ech_get_ext_data_offset(session, gid) + 4;

		if (!offset || last_offset > offset) {
			/* check if referenced extension missing in CHOuter or
			   out of order */
			ret = gnutls_assert_val(GNUTLS_E_ILLEGAL_PARAMETER);
			goto cleanup;
		}

		ext_ptr = &full_ch_outer.data[offset - 2];
		ext_data_len = _gnutls_read_uint16(ext_ptr);

		ret = _gnutls_buffer_append_data(&inner, ext_ptr - 2,
						 ext_data_len + 4);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
		last_offset = offset;
		ref_exts = ref_exts | (1 << gid);
	}

	DECR_LEN(total_len, data_size + 4);
	ptr += data_size + 4;

	/* copy remaining extensions */
	ret = _gnutls_buffer_append_data(&inner, ptr, total_len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* rewrite ext_size in client hello inner */
	offset = _gnutls_ext_get_extensions_offset(session);
	size = inner.length - (offset + 2);
	_gnutls_write_uint16(size, &inner.data[offset]);

	/* update clientHelloInner in session */
	_gnutls_buffer_clear(&session->internals.ech.client_hello_inner);
	session->internals.ech.client_hello_inner = inner;

	return ret;

cleanup:
	_gnutls_buffer_clear(&inner);
	return ret;
}

static int _gnutls_ech_outer_exts_recv_params(gnutls_session_t session,
					      const uint8_t *data,
					      size_t data_size)
{
	int ret = 0;
	if (IS_SERVER(session)) {
		size_t data_len, len, i = 0;
		const uint8_t *p = data;
		data_len = data_size;

		DECR_LEN(data_len, 1);
		len = p[0];
		p += 1;

		DECR_LEN(data_len, len);
		while (len > 0) {
			uint16_t tls_id;
			DECR_LEN(len, 2);
			tls_id = _gnutls_read_uint16(p);
			p += 2;
			session->internals.ech.outer_exts[i++] = tls_id;
		}
		DECR_LEN_FINAL(data_len, 0);
		session->internals.ech.outer_exts_len = i;
	}
	ret = decode_inner(session, data, data_size);
	if (ret < 0)
		gnutls_assert();

	return ret;
}

static int _gnutls_ech_outer_exts_send_params(gnutls_session_t session,
					      gnutls_buffer_st *extdata)
{
	/* Not required/called! Appended this data directly to encodedInner at
	   ech.c:get_encoded_inner() */
	return 0;
}
