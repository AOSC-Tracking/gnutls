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

#include "datum.h"
#include <ext/ech.h>
#include <gnutls_int.h>
#include <gnutls/gnutls.h>
#include <ext/ech_utils.h>
#include <stdint.h>
#include <string.h>

/**
 * gnutls_ech_enable:
 * @session: is a #gnutls_session_t type
 * @enable: enables ech if 1, else disables
 *
**/
void gnutls_ech_enable(gnutls_session_t session, unsigned enable)
{
	session->internals.ech_enabled = enable == 1 ? true : false;
}

/**
 * gnutls_ech_set1_config:
 * @session: gnutls_session_t type
 * @raw_configs: serialized data of ech configs
 * @public_name: Null terminated string, front-facing server's public name
 *
 * returns: 0 if success, <0 on error
 * This function selects a valid ech config and cipher suite, and set it for
 * session
 **/
int gnutls_ech_set1_config(gnutls_session_t session,
			   const gnutls_datum_t *raw_configs, char *public_name)
{
	int ret = 0;
	ech_config_t *config_list[ECH_MAX_CONFIGS];
	size_t configs_count = 0;

	ech_hpke_suite_t *selected_hpke_suite = NULL;
	ech_config_t *selected_config = NULL;
	ech_config_t *conf = NULL;
	gnutls_datum_t *name = NULL;
	size_t i = 0;

	session->internals.ech.greased = true;

	/* copy front facing server public_name to session internals */
	name = &session->internals.ech.public_name;
	if (public_name) {
		ret = _gnutls_set_strdatum(name, public_name,
					   strlen(public_name));
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	}

	if (!raw_configs->data)
		return 0;

	configs_count =
		_gnutls_ech_unmarshal_config_list(config_list, raw_configs);
	if (configs_count == 0) {
		_gnutls_debug_log(
			"ECH: No valid configs, proceeding with grease ECH\n");
		return ret;
	}

	ret = _gnutls_ech_select_config(config_list, configs_count,
					&selected_config, &selected_hpke_suite);
	if (!ret) {
		_gnutls_debug_log(
			"ECH: No valid configs, proceeding with grease ECH\n");

		/* Try to get the public_name from unsupported configs for use of
		   GREASE ECH in case it doesn't have any */
		if (config_list[0]->public_name && !public_name) {
			ret = _gnutls_set_strdatum(
				name, config_list[0]->public_name,
				strlen(config_list[0]->public_name));
			if (ret < 0) {
				gnutls_assert();
				goto cleanup;
			}
		}

		goto exit;
	}

	/* in case if we wish select cipher suite explicitly */
	/* 	ret = _gnutls_ech_select_hpke_suite(selected_config, hpke_suite); */
	/* 	if (!ret) { */
	/* 		return 0; */
	/* 	} */

	/* copy the selected config in session */
	conf = (ech_config_t *)gnutls_calloc(1, sizeof(ech_config_t));
	if (!conf)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	conf->raw_len = selected_config->raw_len;
	ALLOCCPY(conf->raw, selected_config->raw, conf->raw_len, uint8_t);

	conf->version = selected_config->version;
	conf->length = selected_config->length;
	conf->config_id = selected_config->config_id;
	conf->kem_id = selected_config->kem_id;

	conf->pk_len = selected_config->pk_len;
	ALLOCCPY(conf->pk, selected_config->pk, conf->pk_len, uint8_t);

	conf->hpke_suites_len = selected_config->hpke_suites_len;
	ALLOCCPY(conf->hpke_suites, selected_config->hpke_suites,
		 conf->hpke_suites_len, ech_hpke_suite_t);

	conf->max_name_len = selected_config->max_name_len;

	conf->public_name = gnutls_strdup(selected_config->public_name);

	conf->exts_len = selected_config->exts_len;
	ALLOCCPY(conf->exts, selected_config->exts, conf->exts_len, uint8_t);

	session->internals.ech.config = conf;

	/* copy selected hpke ciphersuite in session */
	ALLOCCPY(session->internals.ech.hpke_suite, selected_hpke_suite, 1,
		 ech_hpke_suite_t);

	/* copy public_name from selected config */
	if (!public_name) {
		ret = _gnutls_set_strdatum(name, conf->public_name,
					   strlen(conf->public_name));
		if (ret < 0) {
			gnutls_assert();
			goto cleanup;
		}
	}
	/* valid config selected, disable grease ech */
	session->internals.ech.greased = false;
	goto exit;

cleanup:
	_gnutls_ech_deinit_config(conf);

exit:
	for (i = 0; i < configs_count; i++) {
		_gnutls_ech_deinit_config(config_list[i]);
	}
	return ret;
}

/**
* gnutls_ech_get_status:
* @session: a gnutls_sesion_t type
* @status: pointer to ech_status_t, ech connection status
*
**/
void gnutls_ech_get_status(gnutls_session_t session, ech_status_t *status)
{
	status->ech_enabled = session->internals.ech_enabled;
	status->greased = session->internals.ech.greased;
	status->retry_configs = &session->internals.ech.retry_configs;
	status->ech_accepted = session->internals.ech.accepted;
	status->public_name = session->internals.ech.public_name.data;
}

/**
* gnutls_ech_init_keys_vault:
* @session: a gnutls_sesson_t type
*
* returns: 0 on success, < 0 on error
**/
int gnutls_ech_init_keys_vault(gnutls_session_t session)
{
	int ret = 0;
	ech_keys_vault_t *vault;

	vault = (ech_keys_vault_t *)gnutls_malloc(sizeof(ech_keys_vault_t));
	if (!vault)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	vault->size = 0;
	
	for (size_t i = 0; i < ECH_MAX_CONFIGS; i++) {
		vault->locker[i].count = 0;
		vault->locker[i].keys = NULL;
	}

	vault->retry_configs.len = 0;
	session->internals.ech.vault = vault;
	return ret;
}

/**
 * gnutls_ech_add1_key:
 * @session: gnutls_session_t type
 * @raw_data: serialized key configs data
 * @is_retry_configs: if true, adds config to send back to client for retry
 *
 * returns: 0 on success, < 0 on error
 * This function deserilize the raw_data and store the key and associated
 * config in vault.
**/
int gnutls_ech_add1_key(gnutls_session_t session,
			const gnutls_datum_t *raw_data,
			unsigned is_retry_configs)
{
	int ret = 0;
	ech_key_t *key = NULL;
	ech_keys_vault_t *vault = NULL;
	size_t index = 0;

	vault = session->internals.ech.vault;

	ret = _gnutls_ech_unmarshal_key(raw_data, &key);
	if (ret <= 0) {
		/* no valid key_configs, disable ech*/
		_gnutls_debug_log("Server disabling ECH\n");
		session->internals.ech_enabled = false;
	}

	index = key->config->config_id % ECH_MAX_CONFIGS;

	vault->locker[index].keys = _gnutls_reallocarray_fast(
		vault->locker[index].keys, vault->locker[index].count + 1,
		sizeof(ech_key_t *));
	if (!vault->locker[index].keys) {
		gnutls_assert();
		goto cleanup;
	}

	/* TODO: use of linked list */
	vault->locker[index].keys[vault->locker[index].count] = key;
	vault->locker[index].count++;

	vault->size++;

	/* retry configs aren't frequently accesed as inidividual except while
	   deletion */
	if (is_retry_configs == 1) {
		vault->retry_configs.config_ids[vault->retry_configs.len++] =
			key->config->config_id;
	}

	return ret;
cleanup:
	_gnutls_ech_deinit_config(key->config);
	gnutls_free(key->sk);
	gnutls_free(key);
	return ret;
}

/*
void gnutls_ech_delete1_key(gnutls_session_t session, uint8_t config_id) {
	int ret = 0;
	size_t index, len;
	ech_keys_vault_t *vault;

		ech_key_t *key;


	vault =  session->internals.ech.vault;	
	index = config_id % ECH_MAX_CONFIGS;

	len = vault->locker[index].count;
	for(size_t i=0; i< len; i++){
		key = vault->locker[index].keys[i];
		if(!key){
			return;
		}

		if(key->config->config_id == config_id){
			vault->locker[index].keys[i] = vault->locker[index].keys[len-1];
			vault->locker[index].keys[len-1] =  NULL;
	
			_gnutls_ech_deinit_config(key->config);
			gnutls_free(key->sk);
			gnutls_free(key);
		}

	}
	return;
}
*/

/**
* gnutls_ech_deinit_keys_vault:
* @session: a gnutls_session_t type
**/
void gnutls_ech_deinit_keys_vault(gnutls_session_t session)
{
	ech_keys_vault_t *vault;
	ech_key_t **keys;
	vault = session->internals.ech.vault;

	for (size_t i = 0; i < vault->size; i++) {
		keys = vault->locker[i].keys;
		for (size_t j = 0; j < vault->locker[i].count; j++) {
			_gnutls_ech_deinit_config(keys[i]->config);
			gnutls_free(keys[j]->sk);
			gnutls_free(keys[j]);
		}
	}

	return;
}
