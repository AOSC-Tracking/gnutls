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

#include "ech.h"
#include "gnutls/gnutls.h"
#include "gnutls_int.h"
#include "str.h"
#include <ext/ech_utils.h>
#include "secrets.h"
#include <stdint.h>

const struct hpke_dhkem *_gnutls_ech_get_dhkem(const uint16_t dhkem)
{
	if (dhkem == HPKE_DHKEM_P256)
		return &nettle_hpke_dhkem_p256;
	else if (dhkem == HPKE_DHKEM_X25519)
		return &nettle_hpke_dhkem_x25519;
	else
		return NULL;
}

const struct hpke_hkdf *_gnutls_ech_get_hkdf(const uint16_t hkdf)
{
	if (hkdf == HPKE_HKDF_SHA256)
		return &nettle_hpke_hkdf_sha256;
	else
		return NULL;
}

const struct hpke_aead *_gnutls_ech_get_aead(const uint16_t aead)
{
	if (aead == HPKE_AEAD_AES_128_GCM)
		return &nettle_hpke_aead_aes128;
	else
		return NULL;
}

void _gnutls_ech_deinit_config(ech_config_t *config)
{
	gnutls_free(config->raw);
	gnutls_free(config->pk);
	gnutls_free(config->public_name);
	gnutls_free(config->hpke_suites);
	gnutls_free(config->exts);
	gnutls_free(config);
}

static bool is_valid_version(uint16_t ver)
{
	uint16_t versions[] = { 0xfe0d };

	size_t n = sizeof(versions) / sizeof(versions[0]);
	for (size_t i = 0; i < n; i++) {
		if (ver == versions[i])
			return true;
	}
	return false;
}

static bool is_valid_kem(uint16_t kem_id)
{
	uint16_t ech_supported_kem[] = { HPKE_DHKEM_P256, HPKE_DHKEM_P384,
					 HPKE_DHKEM_P521, HPKE_DHKEM_X25519,
					 HPKE_DHKEM_X448 };
	size_t n = sizeof(ech_supported_kem) / sizeof(ech_supported_kem[0]);
	for (size_t i = 0; i < n; i++) {
		if (kem_id == ech_supported_kem[i]) {
			return true;
		}
	}
	return false;
}

static bool is_valid_aead(uint16_t aead_id)
{
	uint16_t ech_supported_aead[] = { HPKE_AEAD_AES_128_GCM,
					  HPKE_AEAD_AES_256_GCM,
					  HPKE_AEAD_CHACHA20POLY1305 };

	size_t n = sizeof(ech_supported_aead) / sizeof(ech_supported_aead[0]);
	for (size_t i = 0; i < n; i++) {
		if (aead_id == ech_supported_aead[i]) {
			return true;
		}
	}
	return false;
}

static bool is_valid_kdf(uint16_t kdf_id)
{
	uint16_t ech_supported_kdf[] = { HPKE_HKDF_SHA256, HPKE_HKDF_SHA384,
					 HPKE_HKDF_SHA512 };
	size_t n = sizeof(ech_supported_kdf) / sizeof(ech_supported_kdf[0]);
	for (size_t i = 0; i < n; i++) {
		if (kdf_id == ech_supported_kdf[i]) {
			return true;
		}
	}
	return false;
}

int _gnutls_ech_marshal_config(const ech_config_t *config,
			       gnutls_buffer_t result)
{
	int ret = 0;
	uint8_t *ptr;
	size_t content_len;

	if (!config)
		return -1;

	ret = _gnutls_buffer_append_prefix(result, 16, config->version);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_prefix(result, 16, 0);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_prefix(result, 8, config->config_id);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_prefix(result, 16, config->kem_id);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_data_prefix(result, 16, config->pk,
						config->pk_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_prefix(result, 16,
					   config->hpke_suites_len * 4);
	if (ret < 0)
		return gnutls_assert_val(ret);

	for (size_t i = 0; i < config->hpke_suites_len; i++) {
		uint16_t aead_id, kdf_id;
		aead_id = config->hpke_suites->aead_id;
		kdf_id = config->hpke_suites->kdf_id;

		ret = _gnutls_buffer_append_prefix(result, 16, kdf_id);
		if (ret < 0)
			return gnutls_assert_val(ret);

		ret = _gnutls_buffer_append_prefix(result, 16, aead_id);
		if (ret < 0)
			return gnutls_assert_val(ret);
	}
	ret = _gnutls_buffer_append_prefix(result, 8, config->max_name_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_data_prefix(result, 8, config->public_name,
						strlen(config->public_name));
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_data_prefix(result, 16, config->exts,
						config->exts_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ptr = result->data;
	content_len = result->length - 4;
	_gnutls_write_uint16(content_len, ptr + 2);

	return 0;
}

/*
 @raw_config: pointer to start of a config in raw configs data
 @total_len: total length of raw configs data
 @config_ptr: pointer to a ech_config_t pointer type
 
 This function parse and deserialize only one config starting from *raw_config
*/
int _gnutls_ech_unmarshal_config(const uint8_t *raw_config, size_t total_len,
				 ech_config_t **config_ptr)
{
	assert(config_ptr);
	if (!raw_config)
		return -1;

	int ret = 0;
	size_t data_len = total_len;
	const uint8_t *p = raw_config;

	/* config version */
	DECR_LENGTH_COM(data_len, 2, return -1);

	ech_config_t *config;
	config = (ech_config_t *)gnutls_calloc(1, sizeof(*config));
	if (!config) {
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	}

	config->version = _gnutls_read_uint16(p);
	p += 2;

	/* content_len */
	DECR_LENGTH_COM(data_len, 2, goto exit);
	uint32_t content_len = _gnutls_read_uint16(p);
	p += 2;

	/* check total data length and decrement */
	DECR_LENGTH_COM(total_len, content_len + 2 + 2, goto exit);
	ret = content_len + 4;

	/* skip this config */
	if (!is_valid_version(config->version)) {
		gnutls_assert();
		goto cleanup;
	}

	/* raw config */
	ALLOCCPY(config->raw, p - 4, content_len + 4, uint8_t);
	config->raw_len = content_len + 4;

	/* config_id */
	DECR_LENGTH_COM(data_len, 1, goto exit);
	config->config_id = p[0];
	p += 1;

	/* kem_id */
	DECR_LENGTH_COM(data_len, 2, goto exit);
	config->kem_id = _gnutls_read_uint16(p);
	p += 2;

	/* skip this config */
	if (!is_valid_kem(config->kem_id)) {
		gnutls_assert();
		goto cleanup;
	}

	/* public key */
	DECR_LENGTH_COM(data_len, 2, goto exit);
	uint16_t pubk_len = _gnutls_read_uint16(p);
	p += 2;

	DECR_LENGTH_COM(data_len, pubk_len, goto exit);
	ALLOCCPY(config->pk, p, pubk_len, uint8_t);
	config->pk_len = pubk_len;
	p += pubk_len;

	/* cipher suites */
	DECR_LENGTH_COM(data_len, 2, goto exit);
	uint16_t _len = _gnutls_read_uint16(p);
	p += 2;

	if (_len % 4 != 0) {
		// Invalid configs, currupted ciphersuites
		gnutls_assert();
		goto cleanup;
	}

	config->hpke_suites =
		(ech_hpke_suite_t *)calloc(_len / 4, sizeof(ech_hpke_suite_t));
	if (config->hpke_suites == NULL) {
		ret = gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
		goto cleanup;
	}
	config->hpke_suites_len = _len / 4;

	for (int i = 0; i < _len / 4; i++) {
		DECR_LENGTH_COM(data_len, 2, goto exit);
		config->hpke_suites[i].kdf_id = _gnutls_read_uint16(p);
		p += 2;

		DECR_LENGTH_COM(data_len, 2, goto exit);
		config->hpke_suites[i].aead_id = _gnutls_read_uint16(p);
		p += 2;
	}

	/* public name */
	DECR_LENGTH_COM(data_len, 1, goto exit);
	config->max_name_len = (uint8_t)p[0];
	p += 1;

	DECR_LENGTH_COM(data_len, 1, goto exit);
	_len = p[0];
	p += 1;

	DECR_LENGTH_COM(data_len, _len, goto exit);
	ALLOCCPY(config->public_name, p, _len + 1, char);
	config->public_name[_len] = '\0';
	p += _len;

	/* extension */
	DECR_LENGTH_COM(data_len, 2, goto exit);
	_len = _gnutls_read_uint16(p);
	p += 2;

	DECR_LENGTH_COM(data_len, _len, goto exit);
	/* TODO: need to look for this `extension` in tls rfc */
	/* TODO: need to parse this data also, change in configs_st also */

	ALLOCCPY(config->exts, p, _len, uint8_t);
	config->exts_len = _len;
	p += _len;

	*config_ptr = config;
	return ret;

exit:
	ret = -1;

cleanup:
	gnutls_free(config->raw);
	gnutls_free(config->pk);
	gnutls_free(config->public_name);
	gnutls_free(config->hpke_suites);
	gnutls_free(config->exts);
	gnutls_free(config);
	return ret;
}

/*
  _gnutls_ech_unmarshal_config_list:
  @raw_data: contain serialized ech configs data
  Return: number of correctly parsed ech configs
*/

// TODO: REVIEW RETURN VALUE

int _gnutls_ech_unmarshal_config_list(ech_config_list_t *configs_l,
				      const gnutls_datum_t *raw_data)
{
	if (!raw_data->data || !configs_l)
		return 0;

	const uint8_t *data = raw_data->data;
	size_t len = raw_data->size;

	int j = 0;
	const uint8_t *p = data;
	ech_config_t *config;
	size_t total_len;

	DECR_LEN(len, 2);
	total_len = _gnutls_read_uint16(data);
	p += 2;

	// TODO: If data_len not match with total_len
	size_t data_len = total_len;

	while (data_len > 0 && j < ECH_MAX_CONFIGS) {
		config = NULL;
		int parsed_len =
			_gnutls_ech_unmarshal_config(p, data_len, &config);
		if (parsed_len < 0) {
			break;
		} else {
			p += parsed_len;
			data_len -= parsed_len;
			if (config)
				configs_l->arr[j++] = config;
		}
	}

	/* valid ech configs */
	configs_l->len = j;
	_gnutls_debug_log("Succesfully parsed ECH configs: %d\n", j);
	return j;
}

int _gnutls_ech_select_hpke_suite(ech_config_t *config,
				  ech_hpke_suite_t **hpke_suite)
{
	if (!config)
		return 0;

	int n = config->hpke_suites_len;
	for (int i = 0; i < n; i++) {
		if (is_valid_aead(config->hpke_suites[i].aead_id) &&
		    is_valid_kdf(config->hpke_suites[i].kdf_id)) {
			if (hpke_suite) {
				*hpke_suite = &config->hpke_suites[i];
			}
			return 1;
		}
	}
	return 0;
}

/* Returns: 0 if no supported ech config */
int _gnutls_ech_select_config(ech_config_list_t *configs_l,
			      ech_config_t **config,
			      ech_hpke_suite_t **hpke_suite)
{
	if (!configs_l) {
		return 0;
	}
	for (size_t i = 0; i < configs_l->len; i++) {
		ech_config_t *tmp = configs_l->arr[i];
		if (tmp && is_valid_version(tmp->version) &&
		    is_valid_kem(tmp->kem_id) &&
		    _gnutls_ech_select_hpke_suite(tmp, hpke_suite)) {
			*config = tmp;
			return 1;
		}
	}
	return 0;
}

/* return number of parsed key configs */
int _gnutls_ech_unmarshal_key_configs(const gnutls_datum_t *raw_data,
				      ech_key_config_t **key_config_list)
{
	int ret = 0;
	if (!raw_data->data || !raw_data->size)
		return ret;

	int j = 0;
	const uint8_t *p = raw_data->data;
	size_t data_len = raw_data->size;

	while (data_len > 0 && j < ECH_MAX_CONFIGS) {
		int parsed_len;
		ech_key_config_t *key_config;
		ech_config_t *config;

		DECR_LENGTH_COM(data_len, 2, break);

		key_config = (ech_key_config_t *)gnutls_malloc(
			sizeof(ech_key_config_t));
		if (!key_config)
			return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

		key_config->sk_len = _gnutls_read_uint16(p);
		p += 2;

		DECR_LENGTH_COM(data_len, key_config->sk_len, goto cleanup);
		ALLOCCPY(key_config->sk, p, key_config->sk_len, uint8_t);
		p += key_config->sk_len;

		DECR_LENGTH_COM(data_len, 2, goto cleanup);
		size_t config_len = _gnutls_read_uint16(p);
		p += 2;

		parsed_len =
			_gnutls_ech_unmarshal_config(p, config_len, &config);
		if (parsed_len < 0) {
			goto cleanup;
		} else {
			p += parsed_len;
			data_len -= parsed_len;
			if (config) {
				key_config->config = config;
				key_config_list[j++] = key_config;
			} else {
				/* REVIEW: config is not valid, skip */
				gnutls_assert();
				gnutls_free(key_config->sk);
				gnutls_free(key_config);
			}
		}
		continue;

	cleanup:
		gnutls_free(key_config->sk);
		gnutls_free(key_config->config);
		gnutls_free(key_config);
		break;
	}
	/* REVIEW: marks end of config keys */
	key_config_list[j] = NULL;
	_gnutls_buffers_log("Successfully parsed ECH key configs: %d\n", j);
	return j;
}

/* TODO: check if this needs to store in session */

/* return number of matched configs */
int _gnutls_ech_match_config_id(gnutls_session_t session, uint16_t config_id,
				uint16_t *matched_configs)
{
	size_t k = 0;
	ech_key_config_t **key_configs = session->internals.ech.key_config_list;

	for (int i = 0; i < ECH_MAX_CONFIGS; i++) {
		if (!key_configs[i])
			break;

		if (key_configs[i]->config->config_id == config_id) {
			matched_configs[k++] = i;
		}
	}
	return k;
}

/* return index for matched_config in matched_configs array */
int _gnutls_ech_match_suite(gnutls_session_t session, uint16_t *matched_configs,
			    size_t matched_configs_len, ech_hpke_suite_t suite)
{
	ech_key_config_t **key_configs = session->internals.ech.key_config_list;
	/* TODO: may be optimize this searching */
	for (size_t i = 0; i < matched_configs_len; i++) {
		if (!key_configs[matched_configs[i]]) {
			gnutls_assert_val(0);
		}
		int k = matched_configs[i];

		/* TODO: do i need to check if this suite even supported by server,
		   and not to rely on config keys data */

		for (size_t j = 0; j < key_configs[k]->config->hpke_suites_len;
		     j++) {
			ech_hpke_suite_t hpke_suite =
				key_configs[k]->config->hpke_suites[j];
			if (hpke_suite.aead_id == suite.aead_id &&
			    hpke_suite.kdf_id == suite.kdf_id) {
				return k;
			}
		}
	}
	return 0;
}

int _gnutls_ech_decrypt_payload(gnutls_session_t session, gnutls_datum_t *outer,
				uint8_t *enc, size_t enc_len,
				ech_hpke_suite_t suite,
				ech_key_config_t *key_config, uint8_t *ct,
				size_t ct_len, uint8_t **pt, size_t *pt_len)
{
	int ret = 0;
	uint8_t *shared_secret = NULL, *exporter_secret = NULL;
	uint8_t *key = NULL, *base_nonce = NULL;
	gnutls_buffer_st info, aad;
	const char *data = "tls ech\0";
	uint64_t seq_n = 0;

	_gnutls_buffer_init(&info);
	_gnutls_buffer_init(&aad);

	ret = _gnutls_buffer_append_data(&info, data, 8);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}
	ret = _gnutls_buffer_append_data(&info, key_config->config->raw,
					 key_config->config->raw_len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	const struct hpke_dhkem *dhkem =
		_gnutls_ech_get_dhkem(key_config->config->kem_id);
	const struct hpke_aead *aead = _gnutls_ech_get_aead(suite.aead_id);
	const struct hpke_hkdf *hkdf = _gnutls_ech_get_hkdf(suite.kdf_id);

	ret = hpke_decap(enc, enc_len, key_config->config->pk,
			 key_config->config->pk_len, key_config->sk,
			 key_config->sk_len, dhkem, &shared_secret);
	if (!ret) {
		ret = gnutls_assert_val(-1);
		goto cleanup;
	}

	ret = hpke_key_schedule(NULL, 0, NULL, 0, info.data, info.length,
				shared_secret, dhkem, hkdf, aead,
				HPKE_MODE_BASE, &key, &base_nonce,
				&exporter_secret);
	if (!ret) {
		ret = gnutls_assert_val(-1);
		goto cleanup;
	}

	/* generate clientHelloOuterAAD */

	size_t pos, payload_len;
	ret = _gnutls_buffer_append_data(&aad, outer->data, outer->size);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* ech ext payload postion in outer */
	pos = _gnutls_ech_get_ext_data_offset(session, GNUTLS_EXTENSION_ECH);
	if (pos == 0) {
		ret = gnutls_assert_val(-1);
		goto cleanup;
	}

	/* TODO: Alternate FIX */
	if (session->internals.hsk_flags & HSK_HRR_SENT) {
		enc_len = 0;
	}

	pos += enc_len + 10;
	payload_len = _gnutls_read_uint16(&aad.data[pos - 2]);

	/* ClientHelloOuterAAD had ech ext payload data as all zeroes*/
	for (size_t i = 0; i < payload_len; i++) {
		aad.data[pos + i] = 0;
	}

	ret = hpke_open(aad.data, aad.length, ct, ct_len, pt, pt_len, aead, key,
			base_nonce, &seq_n);
	if (!ret) {
		ret = gnutls_assert_val(-1);
		goto cleanup;
	}

cleanup:
	_gnutls_buffer_clear(&info);
	_gnutls_buffer_clear(&aad);

	gnutls_free(shared_secret);
	gnutls_free(base_nonce);
	gnutls_free(key);
	return ret;
}
