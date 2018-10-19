/*
 * Copyright (C) 2018 Red Hat, Inc.
 *
 * Author: Daiki Ueno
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
 * along with this program.  If not, see <http://www.gnu.org/licenses/>
 *
 */

#include "gnutls_int.h"
#include "locks.h"
#include "tls13/anti_replay.h"
#include "tls13/siphash.h"
#include <system.h>

/* The number of ClientHello recorded in within the time window, used
 * by the default functions. */
#define MAX_CLIENT_HELLO_RECORDED 10000

/* The size of Bloom filter, chosen so that the filter allows 10%
 * false-positives.  The actual formula in PARI/GP is:
 * (-MAX_CLIENT_HELLO_RECORDED/log(1-sqrt(sqrt(0.10))))/8
 */
#define BLOOM_FILTER_SIZE 6051

/* The default time window in milliseconds; RFC8446 suggests the order
 * of ten seconds is sufficient for the clients on the Internet. */
#define DEFAULT_WINDOW_MS 10000

struct gnutls_anti_replay_st {
	uint32_t window;
	struct timespec start_time;
	gnutls_anti_replay_add_func add_func;
	gnutls_anti_replay_check_func check_func;
	gnutls_anti_replay_clear_func clear_func;
	void *ptr;
	void *mutex;

	/* The storage used by the default add, check, and clear functions */
	gnutls_datum_t *storage;
	size_t storage_size;
	uint8_t filter[BLOOM_FILTER_SIZE];
};

static int
default_add_func(void *ptr, const gnutls_datum_t *key)
{
	gnutls_anti_replay_t anti_replay = ptr;
	int ret;
	size_t i;

	/* If the maximum number of ClientHello exceeded, reject early
	 * data until next time.
	 */
	if (unlikely(anti_replay->storage_size == MAX_CLIENT_HELLO_RECORDED)) {
		_gnutls_handshake_log("anti_replay: maximum recording count exceeded\n");
		return gnutls_assert_val(GNUTLS_E_EARLY_DATA_REJECTED);
	}

	/* Set the bit in the Bloom filter. */
	for (i = 0; i < 4; i++) {
		uint64_t hash;
		uint32_t index;

		hash = _gnutls_siphash_2_4(key->data, key->size, 0, i);

		/* Rescale from [0, UINT64_MAX] to [0, BLOOM_FILTER_SIZE*8) */
		index = hash % (BLOOM_FILTER_SIZE * 8);

		anti_replay->filter[index / 8] |= 1 << (index % 8);
	}

	anti_replay->storage = gnutls_realloc(anti_replay->storage,
					      sizeof(gnutls_datum_t) *
					      (anti_replay->storage_size + 1));
	if (!anti_replay->storage)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	ret = _gnutls_set_datum(&anti_replay->storage[anti_replay->storage_size],
				key->data, key->size);
	if (ret < 0) {
		gnutls_assert ();
		return ret;
	}

	anti_replay->storage_size++;

	return 0;
}

static unsigned
default_check_func(void *ptr, const gnutls_datum_t *key)
{
	gnutls_anti_replay_t anti_replay = ptr;
	size_t i;

	/* Check the bit in the Bloom filter. */
	for (i = 0; i < 4; i++) {
		uint64_t hash;
		uint32_t index;

		hash = _gnutls_siphash_2_4(key->data, key->size, 0, i);

		/* Rescale from [0, UINT32_MAX] to [0, BLOOM_FILTER_SIZE*8) */
		index = hash % (BLOOM_FILTER_SIZE * 8);

		if (anti_replay->filter[index / 8] & (1 << (index % 8)))
			break;
	}
	if (i == 4)
		return 0;

	for (i = 0; i < anti_replay->storage_size; i++)
		if (key->size == anti_replay->storage[i].size &&
		    safe_memcmp(anti_replay->storage[i].data, key->data, key->size) == 0)
			return 1;

	return 0;
}

static void
default_clear_func(void *ptr)
{
	gnutls_anti_replay_t anti_replay = ptr;
	size_t i;

	for (i = 0; i < anti_replay->storage_size; i++)
		gnutls_free(anti_replay->storage[i].data);
	gnutls_free(anti_replay->storage);
	anti_replay->storage = NULL;
	anti_replay->storage_size = 0;
	memset(anti_replay->filter, 0, sizeof(anti_replay->filter));
}

/**
 * gnutls_anti_replay_init:
 * @anti_replay: is a pointer to #gnutls_anti_replay_t type
 *
 * This function will allocate and initialize the @anti_replay context
 * to be usable for detect replay attacks. The context can then be
 * attached to a @gnutls_session_t with
 * gnutls_session_enable_anti_replay().
 *
 * Returns: Zero or a negative error code on error.
 *
 * Since: 3.6.5
 **/
int
gnutls_anti_replay_init(gnutls_anti_replay_t *anti_replay)
{
	int ret;

	*anti_replay = gnutls_calloc(1, sizeof(struct gnutls_anti_replay_st));
	if (!*anti_replay)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	(*anti_replay)->window = DEFAULT_WINDOW_MS;
	(*anti_replay)->add_func = default_add_func;
	(*anti_replay)->check_func = default_check_func;
	(*anti_replay)->clear_func = default_clear_func;
	(*anti_replay)->ptr = (*anti_replay);

	ret = gnutls_mutex_init(&(*anti_replay)->mutex);
	if (ret < 0) {
		gnutls_free (*anti_replay);
		return gnutls_assert_val(ret);
	}

	gnutls_gettime(&(*anti_replay)->start_time);

	return 0;
}

/**
 * gnutls_anti_replay_set_window:
 * @anti_replay: is a #gnutls_anti_replay_t type.
 * @window: is the time window recording ClientHello, in milliseconds
 *
 * Sets the time window used for ClientHello recording.
 *
 * Since: 3.6.5
 */
void
gnutls_anti_replay_set_window(gnutls_anti_replay_t anti_replay,
			      unsigned int window)
{
	anti_replay->window = window;
}

/**
 * gnutls_anti_replay_set_functions:
 * @anti_replay: is a #gnutls_anti_replay_t type.
 * @add_func: is the add function.
 * @check_func: is the check function.
 * @clear_func: is the clear function.
 * @ptr: is the data provided to those functions.
 *
 * Sets the functions that will be used to add, check or clear entries
 * from the anti-replay database.
 *
 * Since: 3.6.5
 */
void
gnutls_anti_replay_set_functions(gnutls_anti_replay_t anti_replay,
				 gnutls_anti_replay_add_func add_func,
				 gnutls_anti_replay_check_func check_func,
				 gnutls_anti_replay_clear_func clear_func,
				 void *ptr)
{
	anti_replay->add_func = add_func;
	anti_replay->check_func = check_func;
	anti_replay->clear_func = clear_func;
	anti_replay->ptr = ptr;
}

/**
 * gnutls_anti_replay_deinit:
 * @anti_replay: is a #gnutls_anti_replay type
 *
 * This function will deinitialize all resources occupied by the given
 * anti-replay context.
 *
 * Since: 3.6.5
 **/
void
gnutls_anti_replay_deinit(gnutls_anti_replay_t anti_replay)
{
	int ret;

	if (!anti_replay)
		return;

	ret = gnutls_mutex_lock(&anti_replay->mutex);
	if (ret < 0)
		return;

	anti_replay->clear_func(anti_replay->ptr);

	gnutls_mutex_unlock(&anti_replay->mutex);
	gnutls_mutex_deinit(&anti_replay->mutex);
	gnutls_free(anti_replay);
}

/**
 * gnutls_anti_replay_enable:
 * @session: is a #gnutls_session_t type.
 * @anti_replay: is a #gnutls_anti_replay_t type.
 *
 * Request that the server should use anti-replay mechanism.
 *
 * Returns: On success, %GNUTLS_E_SUCCESS (0) is returned, or an
 * error code.
 *
 * Since: 3.6.5
 **/
int
gnutls_anti_replay_enable(gnutls_session_t session,
			  gnutls_anti_replay_t anti_replay)
{
	if (session->security_parameters.entity != GNUTLS_SERVER)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	session->internals.anti_replay = anti_replay;

	return 0;
}

int
_gnutls_anti_replay_check(gnutls_anti_replay_t anti_replay,
			  uint32_t client_ticket_age,
			  struct timespec *ticket_creation_time,
			  gnutls_datum_t *id)
{
	struct timespec now;
	uint32_t server_ticket_age, diff;
	int ret = 0;

	gnutls_gettime(&now);
	server_ticket_age = timespec_sub_ms(&now, ticket_creation_time);

	/* It shouldn't be possible that the server's view of ticket
	 * age is smaller than the client's view.
	 */
	if (unlikely(server_ticket_age < client_ticket_age))
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	ret = gnutls_mutex_lock(&anti_replay->mutex);
	if (ret < 0)
		return ret;

	/* If ticket is created before recording has started, discard
	 * reject early data.
	 */
	if (_gnutls_timespec_cmp(ticket_creation_time,
				 &anti_replay->start_time) < 0) {
		_gnutls_handshake_log("anti_replay: ticket is created before recording has started\n");
		ret = gnutls_assert_val(GNUTLS_E_EARLY_DATA_REJECTED);
		goto out;
	}

	/* If certain amount of time (window) has elapsed, rollover
	 * the recording.
	 */
	diff = timespec_sub_ms(&now, &anti_replay->start_time);
	if (diff > anti_replay->window) {
		gnutls_gettime(&anti_replay->start_time);
		anti_replay->clear_func(anti_replay->ptr);
	}

	/* If expected_arrival_time is out of window, reject early
	 * data.
	 */
	if (server_ticket_age - client_ticket_age > anti_replay->window) {
		_gnutls_handshake_log("anti_replay: server ticket age: %u, client ticket age: %u\n",
				      server_ticket_age,
				      client_ticket_age);
		ret = gnutls_assert_val(GNUTLS_E_EARLY_DATA_REJECTED);
		goto out;
	}

	/* If the ClientHello is found in the cache, reject early data.
	 */
	if (anti_replay->check_func(anti_replay->ptr, id)) {
		_gnutls_handshake_log("anti_replay: duplicate ClientHello found\n");
		ret = gnutls_assert_val(GNUTLS_E_EARLY_DATA_REJECTED);
		goto out;
	}

	/* Record ClientHello in the storage. */
	ret = anti_replay->add_func(anti_replay->ptr, id);
	if (ret < 0) {
		gnutls_assert();
		goto out;
	}

 out:
	gnutls_mutex_unlock(&anti_replay->mutex);
	return ret;
}
