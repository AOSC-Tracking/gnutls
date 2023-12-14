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

#include <ext/ech.h>
#include <gnutls_int.h>
#include <gnutls/gnutls.h>
#include <ext/ech_utils.h>
/**
 * gnutls_ech_config_list_init:
 * @configs: pointer to gnutls_ech_config_list_t
 *
 * returns: 0 on sucess
 * this function intialize the configs 
 **/
int gnutls_ech_config_list_init(gnutls_ech_config_list_t *configs)
{
	if (!configs)
		return -1;

	*configs =
		(ech_config_list_t *)gnutls_malloc(sizeof(ech_config_list_t));
	if (!*configs) {
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	}
	(*configs)->arr = (ech_config_t **)gnutls_calloc(
		ECH_MAX_CONFIGS, sizeof(ech_config_t *));
	if (!(*configs)->arr) {
		gnutls_free(*configs);
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	}
	return 0;
}

/**
 * gnutls_ech_config_list_parse:
 * @configs: pointer to deserialized list of ech config
 * @raw_data: serialized list of ech config
 *
 * returns: number of successfully deserialized valid ech configs
**/
int gnutls_ech_config_list_parse(gnutls_ech_config_list_t configs,
				 const gnutls_datum_t *raw_data)
{
	int ret = 0;
	ret = _gnutls_ech_unmarshal_config_list(configs, raw_data);
	return ret;
}

/**
 * gnutls_session_set_ech_config:
 * @session: gnutls_session_t type of
 * @configs: pointer to deserialized list of ech config
 *
 * returns: 0 if success
 * This function selects a valid ech config and cipher suite and keep it in 
 * session
 **/
int gnutls_session_set_ech_config(gnutls_session_t session,
				  const gnutls_ech_config_list_t configs)
{
	int ret = 0;
	ech_hpke_suite_t *selected_hpke_suite = NULL;
	ech_config_t *selected_config = NULL;
	ech_config_t *conf = NULL;

	/* this will help to indicates a empty config in case no valid config selected */
	session->internals.ech.config = NULL;

	/* select both ech config and hpke_suite */
	ret = _gnutls_ech_select_config(configs, &selected_config,
					&selected_hpke_suite);
	if (!ret) {
		_gnutls_debug_log(
			"ECH: No valid configs, proceeding with grease ECH\n");
		return 0;
	}

	/* in case if we select cipher suite explicitly */
	/* 	ret = _gnutls_ech_select_hpke_suite(selected_config, hpke_suite); */
	/* 	if (!ret) { */
	/* 		return 0; */
	/* 	} */

	if (!selected_config || !selected_hpke_suite) {
		return 0;
	}

	/* copy the selected config in session */
	conf = (ech_config_t *)gnutls_malloc(sizeof(ech_config_t));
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
	ALLOCCPY(session->internals.ech.hpke_suite, selected_hpke_suite,
		 sizeof(ech_hpke_suite_t), ech_hpke_suite_t);

	/* valid config selected, disable grease ech */
	session->internals.ech.greased = false;

	return ret;

cleanup:
	gnutls_free(conf->raw);
	gnutls_free(conf->pk);
	gnutls_free(conf->public_name);
	gnutls_free(conf->hpke_suites);
	gnutls_free(conf->exts);
	gnutls_free(conf);
	return ret;
}

/**
 * gnutls_ech_configs_deinit:
 * @configs: pointer to deserialized list of ech config
 *
 * This function deallocates all allocated memory for configs
 **/
void gnutls_ech_config_list_deinit(gnutls_ech_config_list_t configs)
{
	for (size_t i = 0; i < configs->len; i++) {
		gnutls_free(configs->arr[i]->raw);
		gnutls_free(configs->arr[i]->pk);
		gnutls_free(configs->arr[i]->public_name);
		gnutls_free(configs->arr[i]->hpke_suites);
		gnutls_free(configs->arr[i]->exts);
		gnutls_free(configs->arr[i]);
	}
	gnutls_free(configs);
}

/**
 * gnutls_ech_enable:
 * @session: is a #gnutls_session_t type
 * @type: not used
 *
**/
void gnutls_ech_enable(gnutls_session_t session, unsigned int type)
{
	session->internals.ech_enabled = true;
}

/**
 * gnutls_ech_disable:
 * @session: is a #gnutls_session_t type
 *
**/
void gnutls_ech_disable(gnutls_session_t session)
{
	session->internals.ech_enabled = false;
}

/**
 * gnutls_ech_load_key_configs:
 * @session: gnutls_session_t type
 * @raw_data: serialized key configs data
 *
 * This function deserialize key and associated configs, and puts it in session
**/
int gnutls_ech_load_key_configs(gnutls_session_t session,
				const gnutls_datum_t *raw_data)
{
	int ret = 0;
	ech_key_config_t **key_config_list;

	key_config_list = session->internals.ech.key_config_list;
	ret = _gnutls_ech_unmarshal_key_configs(raw_data, key_config_list);
	if (ret <= 0) {
		/* TODO: no valid key_configs, disable ech*/
		_gnutls_debug_log("Server disabling ECH\n");
		session->internals.ech_enabled = false;
	}
	return ret;
}
