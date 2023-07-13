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

#include <ext/ech_utils.h>
#include "secrets.h"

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

/* This function determine if server has accepted the ech or not */
int _gnutls_ech_check_acceptance(gnutls_session_t session,
				 size_t hsk_header_size)
{
	int ret = 0;
	gnutls_buffer_st hash_buffer_inner_mod;
	void *data = NULL;
	uint8_t out[MAX_HASH_SIZE], transcript_ech_conf[MAX_HASH_SIZE];
	uint8_t accept_confirmation[8];
	size_t len, prev_len;
	const char *label = "ech accept confirmation";

	_gnutls_buffer_init(&hash_buffer_inner_mod);
	data = session->internals.handshake_hash_buffer_inner.data;
	len = session->internals.handshake_hash_buffer_inner.length;
	prev_len = session->internals.handshake_hash_buffer_inner_prev_len;
	ret = gnutls_buffer_append_data(&hash_buffer_inner_mod, data, len);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	/* set the last 8bytes of server.random to zero */
	prev_len += hsk_header_size + 2 + GNUTLS_RANDOM_SIZE - 8;
	for (size_t i = prev_len; i < prev_len + 8; i++) {
		hash_buffer_inner_mod.data[i] = 0;
	}
	prev_len -= GNUTLS_RANDOM_SIZE - 8;

	ret = gnutls_hash_fast(
		(gnutls_digest_algorithm_t)session->security_parameters.prf->id,
		hash_buffer_inner_mod.data, hash_buffer_inner_mod.length,
		transcript_ech_conf);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	ret = _tls13_init_secret2(
		session->security_parameters.prf,
		session->security_parameters.client_inner_random,
		GNUTLS_RANDOM_SIZE, out);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	ret = _tls13_expand_secret(
		session, label, strlen(label), transcript_ech_conf,
		session->security_parameters.prf->output_size, out, 8,
		accept_confirmation);
	if (ret < 0) {
		gnutls_assert();
		goto cleanup;
	}

	session->internals.ech.accepted = true;
	for (int i = 0; i < 8; i++) {
		if (accept_confirmation[i] !=
		    session->security_parameters.server_random[24 + i]) {
			session->internals.ech.accepted = false;
			break;
		}
	}

cleanup:
	_gnutls_buffer_clear(&hash_buffer_inner_mod);
	return ret;
}
