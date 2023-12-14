/*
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

#include <ext/ech_internals.h>
#include "secrets.h"

static int generate_accept_confirmation(gnutls_session_t session,
					gnutls_buffer_t hash_buffer,
					uint8_t *client_random,
					const char *label,
					uint8_t *accept_confirmation)
{
	int ret = 0;
	uint8_t out[MAX_HASH_SIZE], transcript_ech_conf[MAX_HASH_SIZE];

	ret = gnutls_hash_fast(
		(gnutls_digest_algorithm_t)session->security_parameters.prf->id,
		hash_buffer->data, hash_buffer->length, transcript_ech_conf);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _tls13_init_secret2(session->security_parameters.prf,
				  client_random, GNUTLS_RANDOM_SIZE, out);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _tls13_expand_secret(
		session, label, strlen(label), transcript_ech_conf,
		session->security_parameters.prf->output_size, out, 8,
		accept_confirmation);
	if (ret < 0)
		return gnutls_assert_val(ret);

	return 0;
}

/* This function compute ech accept confirmation for server */
int _gnutls_ech_get_accept_confirmation(gnutls_session_t session,
					gnutls_buffer_t hsk_hash_buffer,
					size_t hsk_hash_buffer_client_hello_len,
					uint8_t *client_random,
					uint8_t *accept_confirmation)
{
	int ret = 0;
	gnutls_buffer_st hash_buffer;
	size_t ch_len;
	const char *label = "ech accept confirmation";

	_gnutls_buffer_init(&hash_buffer);

	/* total length of client_hello, or end mark for client hello */
	ch_len = hsk_hash_buffer_client_hello_len;

	ret = gnutls_buffer_append_data(&hash_buffer, hsk_hash_buffer->data,
					hsk_hash_buffer->length);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* set the last 8bytes of server.random to zero */
	ch_len += HANDSHAKE_HEADER_SIZE(session) + 2 + GNUTLS_RANDOM_SIZE - 8;
	for (size_t i = ch_len; i < ch_len + 8; i++) {
		hash_buffer.data[i] = 0;
	}

	ret = generate_accept_confirmation(session, &hash_buffer, client_random,
					   label, accept_confirmation);
	if (ret < 0)
		gnutls_assert();

cleanup:
	_gnutls_buffer_clear(&hash_buffer);
	return ret;
}

/* Client checks if server has accepted the ech or not */
int _gnutls_ech_check_acceptance(gnutls_session_t session)
{
	int ret = 0;
	gnutls_buffer_t hash_buffer_inner;
	uint8_t accept_confirmation[8];
	uint8_t *client_random;
	size_t hash_buffer_ch_inner_len;

	client_random = session->security_parameters.client_inner_random;
	hash_buffer_inner = &session->internals.handshake_hash_buffer_inner;
	hash_buffer_ch_inner_len =
		session->internals.handshake_hash_buffer_inner_prev_len;

	ret = _gnutls_ech_get_accept_confirmation(session, hash_buffer_inner,
						  hash_buffer_ch_inner_len,
						  client_random,
						  accept_confirmation);
	if (ret < 0)
		return gnutls_assert_val(ret);

	session->internals.ech.accepted = true;
	for (int i = 0; i < 8; i++) {
		if (accept_confirmation[i] !=
		    session->security_parameters.server_random[24 + i]) {
			session->internals.ech.accepted = false;
			break;
		}
	}

	return ret;
}

/* update server random last 8byte in server_hello & handshake_hash_buffer with accept confirmation */
int _gnutls_ech_update_server_random(gnutls_session_t session, uint8_t *data,
				     uint32_t datalen,
				     uint8_t *accept_confirmation)
{
	int ret = 0;
	size_t len, hsk_header_size, ch_len;
	uint8_t *buffer;

	hsk_header_size = HANDSHAKE_HEADER_SIZE(session);
	/* replace within server hello */

	/* 2version_bytes, 8accept_confirmation_bytes */
	DECR_LEN(datalen, 2 + GNUTLS_RANDOM_SIZE + hsk_header_size);
	data += 2 + GNUTLS_RANDOM_SIZE - 8 + hsk_header_size;

	/* replace last 8 bytes of server random with accept_confirmation */
	memcpy(data, accept_confirmation, 8);

	/* replace within hash buffer */
	ch_len = session->internals.handshake_hash_buffer_client_hello_len;
	buffer = session->internals.handshake_hash_buffer.data;
	len = session->internals.handshake_hash_buffer.length;

	DECR_LEN(len, ch_len + hsk_header_size + 2 + GNUTLS_RANDOM_SIZE);
	ch_len += hsk_header_size + 2 + GNUTLS_RANDOM_SIZE - 8;

	for (int i = 0; i < 8; i++) {
		buffer[ch_len + i] = accept_confirmation[i];
	}

	memcpy(&buffer[ch_len], accept_confirmation, 8);

	return ret;
}

/* generate hrr_accept_confirmation */
int _gnutls_ech_get_hrr_accept_confirmation(gnutls_session_t session,
					    uint8_t *hrr_accept_confirmation)
{
	int ret = 0;
	gnutls_buffer_st hash_buffer;
	void *data = NULL;
	size_t len;
	const char *label = "hrr ech accept confirmation";
	uint8_t *client_random;

	client_random = session->security_parameters.client_random;

	_gnutls_buffer_init(&hash_buffer);

	data = session->internals.handshake_hash_buffer.data;
	len = session->internals.handshake_hash_buffer.length;

	ret = gnutls_buffer_append_data(&hash_buffer, data, len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	ret = generate_accept_confirmation(session, &hash_buffer, client_random,
					   label, hrr_accept_confirmation);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

cleanup:
	_gnutls_buffer_clear(&hash_buffer);
	return ret;
}

/* this generates extensions data offset, indicates start position of
   extension data within clientHello; EXTENSION([tls_id][length][data])
*/
static int generate_exts_data_offset(gnutls_session_t session,
				     const uint8_t *data, size_t datalen,
				     size_t ext_offset,
				     size_t *exts_data_offset_list)
{
	size_t next, pos;

	if (!data)
		return -1;

	if (!exts_data_offset_list)
		exts_data_offset_list = session->internals.exts_offset_list;

	/* Init offset */
	for (extensions_t i = 0; i < MAX_EXT_TYPES; i++) {
		exts_data_offset_list[i] = 0;
	}

	pos = ext_offset;
	size_t data_size = datalen - pos;

	DECR_LENGTH_RET(data_size, 2, GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);
	next = _gnutls_read_uint16(&data[pos]);
	pos += 2;

	DECR_LENGTH_RET(data_size, next, GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);

	if (next == 0 && data_size == 0)
		/* field is present, but has zero length? Ignore it. */
		return 0;
	else if (data_size > 0) /* forbid unaccounted data */
		return gnutls_assert_val(GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);

	do {
		uint16_t tls_id, size;
		extensions_t gid;

		DECR_LENGTH_RET(next, 2, GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);
		tls_id = _gnutls_read_uint16(&data[pos]);
		pos += 2;

		DECR_LENGTH_RET(next, 2, GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);
		size = _gnutls_read_uint16(&data[pos]);
		pos += 2;

		DECR_LENGTH_RET(next, size,
				GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);

		gid = _gnutls_ext_tls_id_gid(session, tls_id);
		if (gid == GNUTLS_EXTENSION_INVALID) {
			_gnutls_debug_log("no gid corresponding to tls id(%d)",
					  tls_id);
			continue;
		}
		session->internals.exts_offset_list[gid] = pos;

		pos += size;
	} while (next > 2);

	/* forbid leftovers */
	if (next > 0)
		return gnutls_assert_val(GNUTLS_E_UNEXPECTED_EXTENSIONS_LENGTH);

	return 0;
}

static int find_ext_offset(gnutls_session_t session, const uint8_t *data,
			   int len)
{
	uint8_t session_id_len;
	size_t pos = 0;
	uint16_t suite_size, comp_size;

	/* 2_version_byte + 32_random_size */
	DECR_LEN(len, 2 + GNUTLS_RANDOM_SIZE);
	pos += 2 + GNUTLS_RANDOM_SIZE;

	DECR_LEN(len, 1);
	session_id_len = data[pos++];

	if (session_id_len > GNUTLS_MAX_SESSION_ID_SIZE) {
		gnutls_assert();
		return GNUTLS_E_UNEXPECTED_PACKET_LENGTH;
	}

	DECR_LEN(len, session_id_len);
	pos += session_id_len;

	DECR_LEN(len, 2);
	suite_size = _gnutls_read_uint16(&data[pos]);
	pos += 2;

	if (suite_size == 0 || (suite_size % 2) != 0)
		return gnutls_assert_val(GNUTLS_E_UNEXPECTED_PACKET_LENGTH);

	DECR_LEN(len, suite_size);
	pos += suite_size;

	DECR_LEN(len, 1);
	comp_size = data[pos++];
	if (comp_size == 0)
		return gnutls_assert_val(GNUTLS_E_UNEXPECTED_PACKET_LENGTH);

	DECR_LEN(len, comp_size);
	pos += comp_size;

	return pos;
}

static int get_decoded_inner(gnutls_session_t session, gnutls_datum_t *data,
			     gnutls_buffer_t buf)
{
	int ret = 0;
	gnutls_datum_t full_ch_outer;

	uint8_t session_id_len, *enc_ptr, *outer_ptr;
	uint16_t total_len, pad_len, outer_len, offset;

	enc_ptr = data->data;
	total_len = data->size;

	/* clientHelloOuter to copy session id */
	ret = _gnutls_ext_get_full_client_hello(session, &full_ch_outer);
	if (!ret)
		return gnutls_assert_val(-1);

	/* data ptr to clientHelloOuter */
	outer_ptr = full_ch_outer.data;
	outer_len = full_ch_outer.size;

	/* copy client random & version from encodedInner */
	DECR_LEN(total_len, 2 + GNUTLS_RANDOM_SIZE);
	ret = _gnutls_buffer_append_data(buf, enc_ptr, 2 + GNUTLS_RANDOM_SIZE);
	if (ret < 0)
		return gnutls_assert_val(ret);

	enc_ptr += (GNUTLS_RANDOM_SIZE + 2);

	DECR_LEN(outer_len, 6 + GNUTLS_RANDOM_SIZE);
	/* 4header_bytes + 2version_bytes = 6 bytes */
	outer_ptr = outer_ptr + (6 + GNUTLS_RANDOM_SIZE);
	session_id_len = outer_ptr[0];

	/* checks if session_id_len in encodedInner is Zero */
	if (enc_ptr[0] != 0) {
		return gnutls_assert_val(GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER);
	}

	/* copy session id from clientHelloOuter */
	ret = _gnutls_buffer_append_data(buf, outer_ptr, session_id_len + 1);
	if (ret < 0)
		return gnutls_assert_val(ret);

	DECR_LEN(total_len, 1);
	enc_ptr += 1; /* zero length session id in encoded CHInner*/

	/* remove padding */
	{
		offset = _gnutls_ext_get_extensions_offset(session);
		uint16_t ext_size = _gnutls_read_uint16(&data->data[offset]);
		uint8_t *pad_ptr = data->data + offset + 2 + ext_size;

		pad_len = data->size - offset - ext_size - 2;

		for (uint16_t i = 0; i < pad_len; i++) {
			if (pad_ptr[i]) {
				ret = gnutls_assert_val(
					GNUTLS_E_ILLEGAL_PARAMETER);
				goto cleanup;
			}
		}
	}

	/* remove padding & copy remaining */
	ret = _gnutls_buffer_append_data(buf, enc_ptr, total_len - pad_len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* new offset for decoded clientHelloInner */
	offset = offset + session_id_len;
	_gnutls_ext_set_extensions_offset(session, offset);

cleanup:
	_gnutls_free_datum(data);
	return ret;
}

int _gnutls_ech_preprocess_client_hello(gnutls_session_t session,
					gnutls_buffer_t data)
{
	int ret = 0;
	int ext_offset, ext_size;
	const uint8_t *ext_ptr;
	gnutls_buffer_st decoded_inner;
	gnutls_datum_t *encoded_inner;

	_gnutls_buffer_init(&decoded_inner);

	ext_offset = find_ext_offset(session, data->data, data->length);
	if (ext_offset < 0) {
		return gnutls_assert_val(ext_offset);
	}

	ext_size = data->length - ext_offset;
	ext_ptr = &data->data[ext_offset];

	/* Keeping CHOuter ext_offset in session for later use */
	_gnutls_ext_set_extensions_offset(session, ext_offset);

	/* keep each exts data offset in session for later use, while 
	   decryption(aad)& decompressing */
	ret = generate_exts_data_offset(session, data->data, data->length,
					ext_offset, NULL);

	/* TODO: This could be optimise if we use exts_data_offset_list */

	/* Parse OuterCH ECH Extension */
	ret = _gnutls_parse_hello_extensions(session,
					     GNUTLS_EXT_FLAG_CLIENT_HELLO,
					     GNUTLS_EXT_ECH, ext_ptr, ext_size);
	if (ret < 0)
		return gnutls_assert_val(ret);

	/* check if GNUTLS_EXTENSION_ECH was even present in OuterCH */
	if (!(session->internals.used_exts & (1 << GNUTLS_EXTENSION_ECH))) {
		/* Proceed without ECH */
		session->internals.ech_enabled = false;
		return 0;
	}

	if (session->internals.ech.greased)
		/* failed to decrypt InnerCH */
		return 0;
	else
		/* allow reparsing GNUTLS_EXTENSION_ECH for InnerCH */
		_gnutls_hello_ext_allow_reuse(session, GNUTLS_EXTENSION_ECH);

	/* Process encodedClientHelloInner */
	encoded_inner = &session->internals.ech.encoded_client_hello_inner;
	ext_offset = find_ext_offset(session, encoded_inner->data,
				     encoded_inner->size);
	if (ext_offset < 0) {
		ret = gnutls_assert_val(ext_offset);
		goto cleanup;
	}

	/* update extension offset for clientHelloInner and keep that in session 
	   used while decoding & decompression of encodedCHInner */
	_gnutls_ext_set_extensions_offset(session, ext_offset);

	/* decode encodedInner */
	ret = get_decoded_inner(session, encoded_inner, &decoded_inner);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* offset for decodedInner */
	ext_offset = _gnutls_ext_get_extensions_offset(session);

	ext_size = decoded_inner.length - ext_offset;
	ext_ptr = &decoded_inner.data[ext_offset];

	/* NOTE: supported_versions check for innerCH depending on front facing
	   server's tls1.3 support or version negotiation, it is seems trivial
	   that front facing server will have support for tls1.3
	*/

	session->internals.ech.client_hello_inner = decoded_inner;
	/* avoid double free */
	_gnutls_buffer_init(&decoded_inner);

	/* version negotiation */
	ret = _gnutls_parse_hello_extensions(session,
					     GNUTLS_EXT_FLAG_CLIENT_HELLO,
					     GNUTLS_EXT_VERSION_NEG, ext_ptr,
					     ext_size);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* Parse GNUTLS_EXTENSION_ECH_OUTER_EXTS & GNUTLS_EXTENSION_ECH */
	ret = _gnutls_parse_hello_extensions(session,
					     GNUTLS_EXT_FLAG_CLIENT_HELLO,
					     GNUTLS_EXT_ECH, ext_ptr, ext_size);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* check if GNUTLS_EXTENSION_ECH was present in EncodedInnerCH */
	if (session->internals.used_exts & (1 << GNUTLS_EXTENSION_ECH)) {
		_gnutls_hello_ext_allow_reuse(session, GNUTLS_EXTENSION_ECH);
	} else {
		gnutls_assert();
		goto cleanup;
	}

	/* allow reparsing GNUTLS_EXTENSION_ECH incase of combined topology */
	_gnutls_hello_ext_allow_reuse(session, GNUTLS_EXTENSION_ECH);

	/* allow reparsing for GNUTLS_EXTENSION_SUPPORTED_VERSIONS */
	_gnutls_hello_ext_allow_reuse(session,
				      GNUTLS_EXTENSION_SUPPORTED_VERSIONS);

	return ret;

cleanup:
	_gnutls_free_datum(encoded_inner);
	_gnutls_buffer_clear(&decoded_inner);
	return ret;
}
