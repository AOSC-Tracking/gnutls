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

#ifndef GNUTLS_LIB_EXT_ECH_CONFIG_H
#define GNUTLS_LIB_EXT_ECH_CONFIG_H

#include "gnutls_int.h"
#include "nettle/hpke/hpke.h"

#define ECH_MAX_CONFIGS 64

// TODO: REMOVE THIS FILE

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
	size_t pubkey_len;
	uint8_t *pubkey;
	size_t hpke_suites_len;
	ech_hpke_suite_t *hpke_suites;

	size_t max_name_len;
	char *public_name;

	size_t exts_len;
	uint8_t *exts;
} ech_config_t;

typedef struct ech_config_list_st {
	ech_config_t **arr;
	size_t len; /* number of different ech config */
} ech_config_list_t;

#endif /* GNUTLS_LIB_EXT_ECH_CONFIG_H */
