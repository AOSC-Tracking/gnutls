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

#ifndef GNUTLS_LIB_EXT_ECH_H
#define GNUTLS_LIB_EXT_ECH_H

#include "hello_ext.h"
#include "nettle/hpke/hpke.h"

extern const hello_ext_entry_st ext_mod_ech;

#define ECH_MAX_CONFIGS 64
#define ECH_EXTENSION_TLS_ID 65037
#define KEY_SHARE_EXTENSION_TLS_ID 51
#define ECH_OUTER_EXTS_TLS_ID 64768

typedef struct ech_hpke_suite_st {
	uint16_t kdf_id;
	uint16_t aead_id;
} ech_hpke_suite_t;

typedef struct ech_config_st {
	size_t raw_len;
	uint8_t *raw;

	uint16_t version;
	size_t length;
	/* If version is 0xfe0d else this field will be empty */

	uint8_t config_id;
	uint16_t kem_id;
	size_t pk_len;
	uint8_t *pk;
	size_t hpke_suites_len;
	ech_hpke_suite_t *hpke_suites;

	size_t max_name_len;
	char *public_name;

	size_t exts_len;
	uint8_t *exts;
} ech_config_t;

/* front facing server key */
typedef struct ech_key_st {
	size_t sk_len;
	uint8_t *sk;
	ech_config_t *config;
} ech_key_t;

/* server key storage */
typedef struct ech_server_vault_st {
	size_t size;
	struct {
		uint8_t len;
		uint8_t config_ids[ECH_MAX_CONFIGS];
	} retry_configs;
	struct {
		ech_key_t **keys;
		size_t count;
	} locker[ECH_MAX_CONFIGS];
} ech_keys_vault_t;

typedef enum {
	OUTER = 0,
	INNER
} ech_client_hello_t;

typedef struct {
	uint8_t type;
	/* if type is outer */
	ech_hpke_suite_t hpke_suite;
	uint8_t config_id;
	size_t enc_len;
	uint8_t *enc;
	size_t payload_len;
	uint8_t *payload;
} ech_ext_st;

/* TODO: may be move this somewhere else */
inline static size_t _gnutls_ech_get_ext_data_offset(gnutls_session_t session,
						     uint16_t tls_id,
						     bool unseen_check)
{
	ech_ext_offset_t *offsets_array;
	int pos = -1;
	offsets_array = &session->internals.offsets_array;

	for (size_t i = 0; i < offsets_array->length; i++) {
		if (offsets_array->offset[i].tls_id == tls_id) {
			pos = offsets_array->offset[i].pos;
			if (!unseen_check)
				return offsets_array->offset[i].pos;

			if (offsets_array->offset[i].unseen)
				offsets_array->offset[i].unseen = false;
			else
				pos = gnutls_assert_val(
					GNUTLS_E_ILLEGAL_PARAMETER);
			break;
		}
	}
	return pos;
}
#endif /* GNUTLS_LIB_EXT_ECH_H */
