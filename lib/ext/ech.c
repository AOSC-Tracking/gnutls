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

#include "mbuffers.h"
#include "x509_b64.h"
#include <nettle/yarrow.h>

#include <ext/ech.h>
#include <ext/ech_utils.h>

static int _gnutls_ech_recv_params(gnutls_session_t session,
				   const uint8_t *data, size_t data_size);
static int _gnutls_ech_send_params(gnutls_session_t session,
				   gnutls_buffer_st *extdata);
static void _gnutls_ech_deinit_data(gnutls_ext_priv_data_t priv);

const hello_ext_entry_st ext_mod_ech = {
	.name = "ECH",
	.tls_id = 0xfe0d,
	.gid = GNUTLS_EXTENSION_ECH,
	.client_parse_point = GNUTLS_EXT_TLS,
	.server_parse_point = GNUTLS_EXT_ECH | GNUTLS_EXT_TLS,
	.validity = GNUTLS_EXT_FLAG_TLS | GNUTLS_EXT_FLAG_CLIENT_HELLO |
		    GNUTLS_EXT_FLAG_EE | GNUTLS_EXT_FLAG_HRR,
	.recv_func = _gnutls_ech_recv_params,
	.send_func = _gnutls_ech_send_params,
	.deinit_func = _gnutls_ech_deinit_data,
	.cannot_be_overriden = 1
};

static int srv_read_ech(const uint8_t *data, size_t data_size, ech_ext_st *priv)
{
	int ret = 0;
	size_t len = data_size;
	const uint8_t *p = data;

	DECR_LEN(len, 1);
	priv->type = p[0];
	p += 1;

	if (priv->type == INNER) {
		DECR_LEN_FINAL(len, 0);
		return 0;
	}

	DECR_LEN(len, 4);
	priv->hpke_suite.kdf_id = _gnutls_read_uint16(p);
	priv->hpke_suite.aead_id = _gnutls_read_uint16(p + 2);
	p += 4;

	DECR_LEN(len, 1);
	priv->config_id = p[0];
	p += 1;

	DECR_LEN(len, 2);
	priv->enc_len = _gnutls_read_uint16(p);
	p += 2;

	DECR_LEN(len, priv->enc_len);
	ALLOCCPY(priv->enc, p, priv->enc_len, uint8_t);
	p += priv->enc_len;

	DECR_LENGTH_COM(len, 2, goto exit);
	priv->payload_len = _gnutls_read_uint16(p);
	p += 2;

	DECR_LENGTH_COM(len, priv->payload_len, goto exit);
	ALLOCCPY(priv->payload, p, priv->payload_len, uint8_t);
	p += priv->payload_len;

	if (len > 0)
		goto exit;

	return 0;

exit:
	ret = GNUTLS_E_UNEXPECTED_PACKET_LENGTH;

cleanup:
	gnutls_free(priv->enc);
	gnutls_free(priv->payload);
	return ret;
}

static int get_encoded_inner(gnutls_session_t session, ech_ext_st *priv,
			     gnutls_datum_t *encoded_inner)
{
	assert(priv);

	int ret;
	uint16_t matched_configs[ECH_MAX_CONFIGS];
	size_t matched_configs_len = 0;

	matched_configs_len = _gnutls_ech_match_config_id(
		session, priv->config_id, matched_configs);

	/* TODO: mess with candidate configs */
	if (!matched_configs_len) {
		_gnutls_debug_log("ECH: mismatched config_id(%d)\n",
				  priv->config_id);
		return gnutls_assert_val(-1);
	} else {
		int index;
		ech_key_config_t *key_config;

		index = _gnutls_ech_match_suite(session, matched_configs,
						matched_configs_len,
						priv->hpke_suite);
		key_config = session->internals.ech.key_config_list[index];

		if (key_config) {
			uint8_t *pt;
			size_t pt_len;
			gnutls_datum_t outer_aad;

			/*TODO: Allow trial decryption */
			ret = _gnutls_ext_get_full_client_hello(session,
								&outer_aad);
			if (!ret)
				return gnutls_assert_val(-1);

			/* skip first 4bytes of full_client_hello, unwanted for aad */
			outer_aad.data = &outer_aad.data[4];
			outer_aad.size -= 4;

			ret = _gnutls_ech_decrypt_payload(
				session, &outer_aad, priv->enc, priv->enc_len,
				priv->hpke_suite, key_config, priv->payload,
				priv->payload_len, &pt, &pt_len);

			if (ret < 0) {
				gnutls_free(pt);
				return gnutls_assert_val(-1);
			}
			encoded_inner->data = pt;
			encoded_inner->size = pt_len;
		}
	}
	return 0;
}

static int _gnutls_ech_recv_params(gnutls_session_t session,
				   const uint8_t *data, size_t data_size)
{
	int ret = 0;

	if (!session->internals.ech_enabled)
		return 0;

	if (IS_SERVER(session)) {
		ech_ext_st priv;
		priv.enc = NULL, priv.payload = NULL;

		ret = srv_read_ech(data, data_size, &priv);
		if (ret < 0) {
			return gnutls_assert_val(ret);
		}

		if (priv.type == INNER && session->internals.ech.backend) {
			/* TODO: Confirm error type, action */
			unsigned ver = get_num_version(session);
			if (ver < GNUTLS_TLS1_3 || ver > GNUTLS_DTLS0_9)
				return gnutls_assert_val(
					GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER);
			return 0;
		} else if (priv.type == OUTER &&
			   !session->internals.ech.backend) {
			/* check if server got keys */
			if (!session->internals.ech.key_config_list[0]) {
				session->internals.ech_enabled = false;
				return gnutls_assert_val(0);
			}

			/* Forwarded for backend server */
			session->internals.ech.backend = true;

			gnutls_datum_t *encoded_inner =
				&session->internals.ech
					 .encoded_client_hello_inner;

			ret = get_encoded_inner(session, &priv, encoded_inner);
			if (ret < 0) {
				/* TODO: add trial decryption */
				/* failed in decryption */
				_gnutls_debug_log("ECH: Decryption Failed\n");
				ret = gnutls_assert_val(0);
				session->internals.ech.greased = true;
			}
		} else {
			/* abort with 'illegal parameter' alert */
			ret = gnutls_assert_val(
				GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER);
		}

		gnutls_free(priv.enc);
		gnutls_free(priv.payload);
	} else {
		/* If server sent ech extension with retry configs in response to the
		   inner variant, abort with "unsupported_extension" alert
		   [draft-ietf-tls-esni-17#section-5-9] */
		if (session->internals.ech.accepted && data_size) {
			return gnutls_assert_val(
				GNUTLS_A_UNSUPPORTED_EXTENSION);
		}

		/* HRR */
		/* 8 bytes hrr_confirmation */

		/* Retry Configs */
		gnutls_datum_t result;
		_gnutls_fbase64_encode(NULL, data, data_size, &result);
		_gnutls_debug_log(
			"\033[1;31mech_retry_configs(b64): %s\033[0m\n",
			result.data);

		/*TODO: Update configs with retry-configs */
	}
	return ret;
}

/* This function copies the appropriate compression methods, to a locally allocated buffer
 * Needed in hello messages. Returns the new data length.
 *
 * Originally implemented in lib/handshake.c
 */
static int append_null_comp(gnutls_session_t session, gnutls_buffer_st *cdata)
{
	uint8_t compression_methods[2] = { 0x01, 0x00 };
	size_t init_length = cdata->length;
	int ret;

	ret = _gnutls_buffer_append_data(cdata, compression_methods, 2);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = cdata->length - init_length;

	return ret;
}

/* Originally implemented in lib/handshake.c */
static int gen_client_inner_random(gnutls_session_t session)
{
	int ret;

	/* generate new random */
	_gnutls_memory_mark_defined(
		session->security_parameters.client_inner_random,
		GNUTLS_RANDOM_SIZE);
	ret = gnutls_rnd(GNUTLS_RND_NONCE,
			 session->security_parameters.client_inner_random,
			 GNUTLS_RANDOM_SIZE);
	if (ret < 0) {
		_gnutls_memory_mark_undefined(
			session->security_parameters.client_inner_random,
			GNUTLS_RANDOM_SIZE);
		return gnutls_assert_val(ret);
	}
	return 0;
}

/* This function can generate clientHelloInner, encodedClientHelloInner, clientHelloOuterAAD */
static int gen_client_hello_variant(gnutls_session_t session,
				    gnutls_buffer_st *buf, unsigned int gen_for)
{
	int ret = 0, type = 0;
	const version_entry_st *hver, *min_ver;
	uint8_t tver[2];
	uint8_t *session_id;
	uint8_t session_id_len;
	unsigned add_sr_scsv = 0;
	uint8_t ech_gen_prev;

	if (gen_for == ECH_GEN_INNER) {
		ret = _gnutls_buffer_init_handshake_mbuffer(buf);
		if (ret < 0)
			return gnutls_assert_val(ret);
	}

	hver = _gnutls_legacy_version_max(session);
	//TODO: Session resumption
	min_ver = _gnutls_legacy_version_max(session);

	if (unlikely(session->internals.default_hello_version[0] != 0)) {
		tver[0] = session->internals.default_hello_version[0];
		tver[1] = session->internals.default_hello_version[1];
	} else {
		tver[0] = hver->major;
		tver[1] = hver->minor;
	}
	ret = _gnutls_buffer_append_data(buf, tver, 2);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	if (gen_for == ECH_GEN_INNER || gen_for == ECH_GEN_ENCODED_INNER) {
		ret = _gnutls_buffer_append_data(
			buf, session->security_parameters.client_inner_random,
			GNUTLS_RANDOM_SIZE);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	} else if (gen_for == ECH_GEN_AAD) {
		ret = _gnutls_buffer_append_data(
			buf, session->security_parameters.client_random,
			GNUTLS_RANDOM_SIZE);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	}

	if (gen_for == ECH_GEN_INNER || gen_for == ECH_GEN_AAD) {
		session_id = session->security_parameters.session_id;
		session_id_len = session->security_parameters.session_id_size;
		ret = _gnutls_buffer_append_data_prefix(buf, 8, session_id,
							session_id_len);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	} else if (gen_for == ECH_GEN_ENCODED_INNER) {
		ret = _gnutls_buffer_append_prefix(buf, 8, 0);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	}

	ret = _gnutls_get_client_ciphersuites(session, buf, min_ver,
					      add_sr_scsv);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* Copy the compression methods.*/
	ret = append_null_comp(session, buf);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	if (_gnutls_version_has_extensions(hver)) {
		type = GNUTLS_EXT_ANY;
	} else {
		type = GNUTLS_EXT_MANDATORY;
	}

	ech_gen_prev = session->internals.ech.gen_ext;
	if (gen_for == ECH_GEN_INNER)
		session->internals.ech.gen_ext = ECH_GEN_INNER;
	else if (gen_for == ECH_GEN_ENCODED_INNER)
		session->internals.ech.gen_ext = ECH_GEN_ENCODED_INNER;
	else if (gen_for == ECH_GEN_AAD)
		session->internals.ech.gen_ext = ECH_GEN_AAD;

	size_t exts_offset = _gnutls_ext_get_extensions_offset(session);
	ret = _gnutls_gen_hello_extensions(session, buf,
					   GNUTLS_EXT_FLAG_CLIENT_HELLO, type);
	_gnutls_ext_set_extensions_offset(session, exts_offset);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	/* Revert it back to original */
	session->internals.ech.gen_ext = ech_gen_prev;

	if (gen_for == ECH_GEN_ENCODED_INNER) {
		/* Add padding*/
		size_t pad_len = 0;
		size_t sni_pad_len = 9;
		uint8_t zeroes[32];
		memset(zeroes, 0, 32);

		size_t srv_name_len =
			strlen(session->internals.ech.config->public_name);
		size_t max_name_len =
			session->internals.ech.config->max_name_len;
		if (srv_name_len > 0) {
			int n = max_name_len - srv_name_len;
			if (n > 0) {
				pad_len += n;
			}
		} else {
			pad_len += sni_pad_len + max_name_len;
		}

		pad_len = 31 - ((buf->length + pad_len - 1) % 32);

		/* encode inner */
		ret = _gnutls_buffer_append_data(buf, zeroes, pad_len);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	}
	return ret;
cleanup:
	_gnutls_buffer_clear(buf);
	return ret;
}

/* for in case ech got accept this function keeps clientHelloInner handshake message 
 * 
 * This code is extracted & modified part of originally implemented lib/handshake.c:handshake_hash_add_sent() function
*/
static int gen_client_inner_handshake_hash_buffer(gnutls_session_t session)
{
	// TODO: consider REVIEW
	int ret = 0;
	uint8_t *data;
	uint32_t datasize, i_datasize;
	int pos = 0;
	mbuffer_st *bufel = NULL;
	gnutls_buffer_st inner;
	_gnutls_buffer_init(&inner);

	ret = gen_client_hello_variant(session, &inner, ECH_GEN_INNER);
	if (ret < 0) {
		return gnutls_assert_val(ret);
	}

	_gnutls_debug_log(
		"Size of clientHelloInner without compression: %lu bytes\n",
		inner.length);

	bufel = _gnutls_buffer_to_mbuffer(&inner);

	data = _mbuffer_get_uhead_ptr(bufel);
	i_datasize = _mbuffer_get_udata_size(bufel);
	datasize = i_datasize + _mbuffer_get_uhead_size(bufel);

	data[pos++] = (uint8_t)REAL_HSK_TYPE(GNUTLS_HANDSHAKE_CLIENT_HELLO);
	_gnutls_write_uint24(_mbuffer_get_udata_size(bufel), &data[pos]);

	ret = _gnutls_buffer_append_data(
		&session->internals.handshake_hash_buffer_inner, data,
		datasize);
	if (ret < 0) {
		_mbuffer_xfree(&bufel);
		return gnutls_assert_val(ret);
	}

	session->internals.handshake_hash_buffer_inner_client_hello_len =
		session->internals.handshake_hash_buffer_inner.length;

	// TODO: Consider sending a PSK
	return ret;
}

static int gen_client_grease_ext(gnutls_session_t session, ech_ext_st *priv)
{
	int ret = 0;
	nettle_random_func *yarrow_rnd = (nettle_random_func *)yarrow256_random;
	struct yarrow256_ctx yarrow_ctx;
	uint8_t entropy[YARROW256_SEED_FILE_SIZE];
	ret = gnutls_rnd(GNUTLS_RND_NONCE, entropy, YARROW256_SEED_FILE_SIZE);
	if (ret < 0)
		return gnutls_assert_val(ret);

	yarrow256_init(&yarrow_ctx, 0, NULL);
	yarrow256_seed(&yarrow_ctx, YARROW256_SEED_FILE_SIZE, entropy);

	priv->type = OUTER;

	/* TODO: Support randomly selecting a ciphersuite */
	priv->hpke_suite.kdf_id = HPKE_HKDF_SHA256;
	priv->hpke_suite.aead_id = HPKE_AEAD_AES_128_GCM;

	ret = gnutls_rnd(GNUTLS_RND_RANDOM, &priv->config_id, 1);
	if (ret < 0)
		return gnutls_assert_val(ret);
	// hard-coded KEM public key
	uint8_t pkr[] = {
		143, 38,  37,  36,  12,	 6,   229, 30,	140, 27,  167,
		73,  26,  100, 203, 107, 216, 81,  163, 222, 52,  211,
		54,  210, 46,  37,  78,	 216, 157, 97,	241, 244,
	};
	uint8_t pkr_len = 32;

	/* TODO: Support randomly selecting kem_id */
	const struct hpke_dhkem *dhkem = _gnutls_ech_get_dhkem(HPKE_DHKEM_P256);

	uint8_t *shared_secret = NULL;
	uint8_t *enc = NULL;
	size_t enc_len;

	ret = hpke_encap(pkr, pkr_len, &enc, &enc_len, &shared_secret, dhkem,
			 &yarrow_ctx, yarrow_rnd);
	if (!ret)
		return gnutls_assert_val(ret);

	priv->enc = enc;
	priv->enc_len = enc_len;

	/* generate payload */
	/* TODO: Compute length EncodedclientHelloInner */

	size_t L = 100;
	size_t C = 16;

	priv->payload = (uint8_t *)gnutls_malloc(L + C);
	if (priv->payload == NULL)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	priv->payload_len = L + C;

	ret = gnutls_rnd(GNUTLS_RND_RANDOM, (void *)priv->payload, L + C);
	if (ret < 0)
		return gnutls_assert_val(ret);

	return ret;
}

static int gen_client_real_ext(gnutls_session_t session, ech_config_t *config,
			       const ech_hpke_suite_t *hpke_suite,
			       ech_ext_st *priv)
{
	if (!(config && hpke_suite)) {
		return gnutls_assert_val(-1);
	}

	int ret = 0;
	gnutls_buffer_st aad, encoded_inner, info;
	size_t enc_len = 0;
	uint8_t *pkr = config->pk;
	size_t pkr_len = config->pk_len;
	uint8_t *enc = NULL, *shared_secret = NULL;
	uint8_t *key = NULL, *base_nonce = NULL, *exporter_secret = NULL;
	const char *data = "tls ech\0";
	uint64_t seq_n = 0;
	uint8_t *ct = NULL;
	size_t ct_len;
	const size_t tag_len = 16;

	nettle_random_func *yarrow_rnd = (nettle_random_func *)yarrow256_random;
	struct yarrow256_ctx yarrow_ctx;
	uint8_t entropy[YARROW256_SEED_FILE_SIZE];
	gnutls_rnd(GNUTLS_RND_NONCE, entropy, YARROW256_SEED_FILE_SIZE);
	yarrow256_init(&yarrow_ctx, 0, NULL);
	yarrow256_seed(&yarrow_ctx, YARROW256_SEED_FILE_SIZE, entropy);

	const struct hpke_dhkem *dhkem = _gnutls_ech_get_dhkem(config->kem_id);
	if (!dhkem) {
		return gnutls_assert_val(-1);
	}

	const struct hpke_hkdf *hkdf = _gnutls_ech_get_hkdf(hpke_suite->kdf_id);
	if (!hkdf) {
		return gnutls_assert_val(-1);
	}

	const struct hpke_aead *aead =
		_gnutls_ech_get_aead(hpke_suite->aead_id);
	if (!aead) {
		return gnutls_assert_val(-1);
	}

	_gnutls_buffer_init(&info);
	_gnutls_buffer_init(&encoded_inner);
	_gnutls_buffer_init(&aad);

	ret = _gnutls_buffer_append_data(&info, data, 8);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	ret = _gnutls_buffer_append_data(&info, config->raw, config->raw_len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	ret = hpke_encap(pkr, pkr_len, &enc, &enc_len, &shared_secret, dhkem,
			 &yarrow_ctx, yarrow_rnd);
	if (ret == 0) {
		gnutls_assert();
		goto cleanup;
	}

	ret = hpke_key_schedule(NULL, 0, NULL, 0, (uint8_t *)info.data,
				info.length, shared_secret, dhkem, hkdf, aead,
				HPKE_MODE_BASE, &key, &base_nonce,
				&exporter_secret);
	if (ret == 0) {
		gnutls_assert();
		goto cleanup;
	}

	_gnutls_handshake_log(
		"\033[1;34mEXT[%p]: Generating ECH payload for Outer\033[0m\n",
		session);

	/* Generate client random data for clientHelloInner variant */
	ret = gen_client_inner_random(session);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* set encode argument to true, generate encoded inner */
	ret = gen_client_hello_variant(session, &encoded_inner,
				       ECH_GEN_ENCODED_INNER);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	session->internals.ech.outer_ech_payload_len =
		encoded_inner.length + tag_len;
	session->internals.ech.enc = enc;
	session->internals.ech.enc_len = enc_len;

	ret = gen_client_hello_variant(session, &aad, ECH_GEN_AAD);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	ret = gen_client_inner_handshake_hash_buffer(session);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	ret = hpke_seal(aad.data, aad.length, encoded_inner.data,
			encoded_inner.length, &ct, &ct_len, aead, key,
			base_nonce, &seq_n);
	if (ret == 0) {
		gnutls_assert();
		goto cleanup;
	}

	priv->type = OUTER;
	priv->config_id = config->config_id;
	priv->hpke_suite = (*hpke_suite);
	priv->enc = enc;
	priv->enc_len = enc_len;
	priv->payload = ct;
	priv->payload_len = ct_len;

	_gnutls_handshake_log(
		"\033[1;34mEXT[%p]: Successfully generated ECH payload for Outer\033[0m\n",
		session);

cleanup:
	gnutls_free(shared_secret);
	_gnutls_buffer_clear(&aad);
	_gnutls_buffer_clear(&info);
	return ret;
}

static int _gnutls_ech_send_params(gnutls_session_t session,
				   gnutls_buffer_st *extdata)
{
	if (!session->internals.ech_enabled) {
		return 0;
	}

	int ret = 0;
	ech_ext_st *priv = NULL;
	const version_entry_st *hver = _gnutls_version_max(session);

	if (!IS_SERVER(session)) {
		priv = (ech_ext_st *)gnutls_malloc(sizeof(ech_ext_st));
		if (priv == NULL)
			return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

		if (session->internals.ech.gen_ext == ECH_GEN_AAD) {
			priv->type = OUTER;
			priv->hpke_suite.kdf_id =
				session->internals.ech.hpke_suite->kdf_id;
			priv->hpke_suite.aead_id =
				session->internals.ech.hpke_suite->aead_id;

			size_t len =
				session->internals.ech.outer_ech_payload_len;
			uint8_t *data =
				(uint8_t *)gnutls_calloc(len, sizeof(uint8_t));
			if (!data) {
				ret = gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
				goto cleanup;
			}
			memset(data, 0, len);

			priv->config_id =
				session->internals.ech.config->config_id;
			priv->enc = session->internals.ech.enc;
			priv->enc_len = session->internals.ech.enc_len;
			priv->payload = data;
			priv->payload_len = len;
		} else if (session->internals.ech.gen_ext == ECH_GEN_INNER ||
			   session->internals.ech.gen_ext ==
				   ECH_GEN_ENCODED_INNER) {
			/* ClientHelloInnner */
			priv->type = INNER;
			ret = _gnutls_buffer_append_data(extdata, &priv->type,
							 1);
			if (ret < 0) {
				gnutls_assert();
				goto cleanup;
			}
			return 0;
		} else if (session->internals.ech.gen_ext == ECH_GEN_OUTER) {
			ech_config_t *config = session->internals.ech.config;
			const ech_hpke_suite_t *hpke_suite =
				session->internals.ech.hpke_suite;

			if (config && hpke_suite && hver->id > GNUTLS_TLS1_2 &&
			    hver->id < GNUTLS_DTLS_VERSION_MIN) {
				// Real ECH
				session->internals.ech.greased = false;

				_gnutls_debug_log(
					"ECH: using config [confid_id: %d] [public_name: %s]\n",
					config->config_id, config->public_name);
				_gnutls_debug_log(
					"ECH: using cipher suite [kem_id: %d][kdf_id: %d][aead_id: %d]\n",
					config->kem_id, hpke_suite->kdf_id,
					hpke_suite->aead_id);

				ret = gen_client_real_ext(session, config,
							  hpke_suite, priv);
				if (ret < 0) {
					gnutls_assert();
					goto cleanup;
				}
			} else {
				// Grease ECH
				ret = gen_client_grease_ext(session, priv);
				if (ret < 0) {
					gnutls_assert();
					goto cleanup;
				}
				//session->internals.ech.greased = true;
			}
		}

		ret = _gnutls_buffer_append_data(extdata, &priv->type, 1);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}

		ret = _gnutls_buffer_append_prefix(extdata, 16,
						   priv->hpke_suite.kdf_id);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
		ret = _gnutls_buffer_append_prefix(extdata, 16,
						   priv->hpke_suite.aead_id);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}

		ret = _gnutls_buffer_append_data(extdata, &priv->config_id, 1);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
		ret = _gnutls_buffer_append_data_prefix(extdata, 16, priv->enc,
							priv->enc_len);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}

		_gnutls_buffer_append_data_prefix(extdata, 16, priv->payload,
						  priv->payload_len);
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	} else {
		if (session->internals.ech.greased) {
			/* send back retry configs in response to ClientHelloOuter */
			/* TODO: how to get this retry config */
			/*NOTE: Currently it sends only one retry config */

			/* chosing one from server configs */
			ech_config_t *retry_config;
			gnutls_buffer_st res;

			_gnutls_buffer_init(&res);
			// TODO:
			retry_config =
				session->internals.ech.key_config_list[0]
					->config;
			if (retry_config) {
				ret = _gnutls_ech_marshal_config(retry_config,
								 &res);
				if (ret < 0) {
					_gnutls_buffer_clear(&res);
					return gnutls_assert_val(ret);
				}

				ret = _gnutls_buffer_append_data_prefix(
					extdata, 16, res.data, res.length);
				if (ret < 0) {
					_gnutls_buffer_clear(&res);
					return gnutls_assert_val(ret);
				}
				_gnutls_buffer_clear(&res);
				return 0;
			}
		} else {
			/* TODO: if it;s backend server */

			/* Sends HRR in reponse to the ClientHelloInner, later it gets update
		   with hrr_accept_confirmation */
			if (session->internals.handshake_state == STATE91) {
				uint8_t data[8];
				memset(data, 0, 8);
				ret = _gnutls_buffer_append_data(extdata, data,
								 8);
			}
			return 0;
		}
	}
	return 0;

cleanup:
	gnutls_free(priv->payload);
	gnutls_free(priv->enc);
	gnutls_free(priv);
	return ret;
}

static void _gnutls_ech_deinit_data(gnutls_ext_priv_data_t epriv)
{
	ech_ext_st *priv = epriv;

	gnutls_free(priv->enc);
	gnutls_free(priv);
}
