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

#ifndef GNUTLS_LIB_EXT_ECH_UTILS_H
#define GNUTLS_LIB_EXT_ECH_UTILS_H

#include <ext/ech.h>

#define ALLOCCPY(DEST, SRC, LEN, TYPE)                                   \
	do {                                                             \
		if (LEN > 0) {                                           \
			DEST = (TYPE *)gnutls_calloc(LEN, sizeof(TYPE)); \
			if (!DEST) {                                     \
				ret = gnutls_assert_val(                 \
					GNUTLS_E_MEMORY_ERROR);          \
				goto cleanup;                            \
			}                                                \
			memcpy(DEST, SRC, LEN * sizeof(TYPE));           \
		}                                                        \
	} while (0)

const struct hpke_dhkem *_gnutls_ech_get_dhkem(const uint16_t dhkem);
const struct hpke_hkdf *_gnutls_ech_get_hkdf(const uint16_t hkdf);
const struct hpke_aead *_gnutls_ech_get_aead(const uint16_t aead);

void _gnutls_ech_deinit_config(ech_config_t *config);
int _gnutls_ech_unmarshal_config(const uint8_t *raw_config, size_t total_len,
				 ech_config_t **config_ptr);
int _gnutls_ech_marshal_config(const ech_config_t *config,
			       gnutls_buffer_t result);
size_t _gnutls_ech_unmarshal_config_list(ech_config_t **configs_l,
					 const gnutls_datum_t *raw_data);

int _gnutls_ech_select_config(ech_config_t **configs_l, size_t len,
			      ech_config_t **config,
			      ech_hpke_suite_t **hpke_suite);

int _gnutls_ech_select_hpke_suite(ech_config_t *config,
				  ech_hpke_suite_t **hpke_suite);

/* facilitate server side */
int _gnutls_ech_unmarshal_key_configs(const gnutls_datum_t *raw_data,
				      ech_key_config_t **key_config_list);

int _gnutls_ech_match_config_id(gnutls_session_t session, uint16_t config_id,
				uint16_t *matched_configs);
int _gnutls_ech_match_suite(gnutls_session_t session, uint16_t *matched_configs,
			    size_t matched_configs_len, ech_hpke_suite_t suite);

int _gnutls_ech_decrypt_payload(gnutls_session_t session, gnutls_datum_t *outer,
				uint8_t *enc, size_t enc_len,
				ech_hpke_suite_t suite,
				ech_key_config_t *key_config, uint8_t *ct,
				size_t ct_len, uint8_t **pt, size_t *pt_len);

#endif /* GNUTLS_LIB_EXT_ECH_UTILS_H */
