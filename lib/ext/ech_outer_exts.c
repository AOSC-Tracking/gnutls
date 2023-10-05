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
	gnutls_buffer_t inner;
	size_t len, total_len, session_id_len, enc_len;
	const uint8_t *ptr, *enc_ptr;
	gnutls_datum_t full_ch_outer;

	/* to ensure same extension is not referenced twice */
	size_t ref_exts = 0;

	inner = &session->internals.ech.client_hello_inner;
	enc_ptr = session->internals.ech.encoded_client_hello_inner.data;
	enc_len = session->internals.ech.encoded_client_hello_inner.size;

	size_t ext_offset = _gnutls_ext_get_extensions_offset(session);
	size_t ext_size = _gnutls_read_uint16(&enc_ptr[ext_offset]);
	/* this way it ignores padding */
	total_len = ext_offset + ext_size + 2;

	for (size_t i = total_len; i < enc_len; i++) {
		if (enc_ptr[i]) {
			_gnutls_debug_log("Unexpected padding length\n");
			return gnutls_assert_val(GNUTLS_E_ILLEGAL_PARAMETER);
		}
	}

	ret = _gnutls_ext_get_full_client_hello(session, &full_ch_outer);
	if (!ret)
		return gnutls_assert_val(-1);

	/* copy client random & version from encoded CHInner */
	DECR_LEN(total_len, 2 + GNUTLS_RANDOM_SIZE);
	ret = _gnutls_buffer_append_data(inner, enc_ptr,
					 2 + GNUTLS_RANDOM_SIZE);
	if (ret < 0)
		return gnutls_assert_val(ret);

	enc_ptr += (GNUTLS_RANDOM_SIZE + 2);

	/* 4header_bytes + 2version_bytes = 6 bytes */
	ptr = full_ch_outer.data + (6 + GNUTLS_RANDOM_SIZE);
	session_id_len = ptr[0];

	/* checks if session_id_len in encInner is Zero */
	if (enc_ptr[0] != 0) {
		return gnutls_assert_val(GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER);
	}

	/* copy session id from client hello outer */
	ret = _gnutls_buffer_append_data(inner, ptr, ptr[0] + 1);
	if (ret < 0)
		return gnutls_assert_val(ret);

	DECR_LEN(total_len, 1);
	enc_ptr += 1; /* zero length session id in encoded CHInner*/
	len = (data - enc_ptr - 4); /* (tls_id + size) = 4 */

	/* continue copy other vals into CHInner */
	DECR_LEN(total_len, len);
	ret = _gnutls_buffer_append_data(inner, enc_ptr, len);
	if (ret < 0)
		return gnutls_assert_val(ret);
	enc_ptr += len;

	/* replace ech_outer_ext with compressed exts into CHInner from CHOuter */
	for (size_t i = 0; i < session->internals.ech.outer_exts_len; i++) {
		uint16_t gid, tls_id;
		const uint8_t *ext_ptr;
		size_t ext_data_len, offset, last_offset = 0;

		tls_id = session->internals.ech.outer_exts[i];
		gid = _gnutls_ext_tls_id_gid(session, tls_id);
		if (gid == GNUTLS_EXTENSION_INVALID) {
			/* Ignore if extension not supported by GNUTLS */
			continue;
		}

		if ((ref_exts & (1 << gid)) || gid == GNUTLS_EXTENSION_ECH) {
			/* Refrenced more than once, or refrenced ECH_EXT */
			return gnutls_assert_val(GNUTLS_E_ILLEGAL_PARAMETER);
		}

		/* this offset indicate start position of exts data
		   ([tls_id][size][data])
		*/
		offset = _gnutls_ech_get_ext_data_offset(session, gid) + 4;

		if (!offset || last_offset > offset) {
			/* Refrenced extension missing in CHOuter or out of order */
			return gnutls_assert_val(GNUTLS_E_ILLEGAL_PARAMETER);
		}

		ext_ptr = &full_ch_outer.data[offset - 2];
		ext_data_len = _gnutls_read_uint16(ext_ptr);

		ret = _gnutls_buffer_append_data(inner, ext_ptr - 2,
						 ext_data_len + 4);
		if (ret < 0)
			return gnutls_assert_val(ret);

		last_offset = offset;
		ref_exts = ref_exts | (1 << gid);
	}

	DECR_LEN(total_len, data_size + 4);
	enc_ptr += data_size + 4;

	/* copy remaining extensions */
	ret = _gnutls_buffer_append_data(inner, enc_ptr, total_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	/* modify ext_size in client hello inner */
	uint8_t *ext_ptr = inner->data + ext_offset + session_id_len;
	ext_size = inner->length - (ext_offset + session_id_len + 2);
	_gnutls_write_uint16(ext_size, ext_ptr);

	/* update extensions offset */
	_gnutls_ext_set_extensions_offset(session, ext_offset + session_id_len);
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
	if (!session->internals.ech_enabled)
		return 0;

	if (!IS_SERVER(session)) {
		if (session->internals.ech.gen_ext == ECH_GEN_ENCODED_INNER) {
			size_t len = session->internals.ech.outer_exts_len;

			_gnutls_buffer_append_prefix(extdata, 8, 2 * len);
			for (size_t i = 0; i < len; i++) {
				_gnutls_buffer_append_prefix(
					extdata, 16,
					session->internals.ech.outer_exts[i]);
			}
		}
	}
	return 0;
}
