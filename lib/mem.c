/*
 * Copyright (C) 2001-2012 Free Software Foundation, Inc.
 *
 * Author: Nikos Mavrogiannopoulos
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

#include "gnutls_int.h"
#include "errors.h"
#include "num.h"
#include "xalloc-oversized.h"

#ifdef __ELF__
/* Memory functions provided as a regular function symbol */
__asm__(".symver gnutls_secure_malloc_fn,gnutls_secure_malloc@@GNUTLS_3_8_11");
__asm__(".symver gnutls_malloc_fn,gnutls_malloc@@GNUTLS_3_8_11");
__asm__(".symver gnutls_free_fn,gnutls_free@@GNUTLS_3_8_11");
__asm__(".symver gnutls_realloc_fn,gnutls_realloc@@GNUTLS_3_8_11");
__asm__(".symver gnutls_calloc_fn,gnutls_calloc@@GNUTLS_3_8_11");
__asm__(".symver gnutls_strdup_fn,gnutls_strdup@@GNUTLS_3_8_11");

/* Memory functions previously provided as a pointer indirection */
__asm__(".symver gnutls_secure_malloc_ind,gnutls_secure_malloc@GNUTLS_3_4");
__asm__(".symver gnutls_malloc_ind,gnutls_malloc@GNUTLS_3_4");
__asm__(".symver gnutls_free_ind,gnutls_free@GNUTLS_3_4");
__asm__(".symver gnutls_realloc_ind,gnutls_realloc@GNUTLS_3_4");
__asm__(".symver gnutls_calloc_ind,gnutls_calloc@GNUTLS_3_4");
__asm__(".symver gnutls_strdup_ind,gnutls_strdup@GNUTLS_3_4");
#else /* __ELF__ */
#define gnutls_secure_malloc_ind gnutls_secure_malloc
#define gnutls_malloc_ind gnutls_malloc
#define gnutls_free_ind gnutls_free
#define gnutls_realloc_ind gnutls_realloc

#define gnutls_calloc_ind gnutls_calloc
#define gnutls_strdup_ind gnutls_strdup
#endif /* !__ELF__ */

extern void *gnutls_secure_malloc_fn(size_t s);
extern void *gnutls_malloc_fn(size_t s);
extern void gnutls_free_fn(void *ptr);
extern void *gnutls_realloc_fn(void *ptr, size_t s);
extern void *gnutls_calloc_fn(size_t nmemb, size_t size);
extern char *gnutls_strdup_fn(const char *str);

gnutls_alloc_function gnutls_secure_malloc_ind = malloc;
gnutls_alloc_function gnutls_malloc_ind = malloc;
gnutls_free_function gnutls_free_ind = free;
gnutls_realloc_function gnutls_realloc_ind = realloc;

void *(*gnutls_calloc_ind)(size_t, size_t) = calloc;
char *(*gnutls_strdup_ind)(const char *) = _gnutls_strdup;

/* This realloc will free ptr in case realloc
 * fails.
 */
void *gnutls_realloc_fast(void *ptr, size_t size)
{
	void *ret;

	if (size == 0)
		return ptr;

	ret = gnutls_realloc(ptr, size);
	if (ret == NULL) {
		gnutls_free(ptr);
	}

	return ret;
}

/* This will free ptr in case reallocarray fails.
 */
void *_gnutls_reallocarray_fast(void *ptr, size_t nmemb, size_t size)
{
	void *ret;

	if (size == 0)
		return ptr;

	ret = _gnutls_reallocarray(ptr, nmemb, size);
	if (ret == NULL) {
		gnutls_free(ptr);
	}

	return ret;
}

char *_gnutls_strdup(const char *str)
{
	size_t siz;
	char *ret;

	if (unlikely(!str))
		return NULL;

	siz = strlen(str) + 1;

	ret = gnutls_malloc(siz);
	if (ret != NULL)
		memcpy(ret, str, siz);
	return ret;
}

void *_gnutls_reallocarray(void *ptr, size_t nmemb, size_t size)
{
	return xalloc_oversized(nmemb, size) ?
		       NULL :
		       gnutls_realloc(ptr, nmemb * size);
}

void *gnutls_secure_malloc_fn(size_t s)
{
	return malloc(s);
}

/**
 * gnutls_malloc:
 * @s: size to allocate in bytes
 *
 * This function will allocate @s bytes data, and
 * return a pointer to memory.
 *
 * This function should not be used in application code.
 *
 * Returns: a pointer to allocated memory block, or %NULL upon failure
 **/
void *gnutls_malloc_fn(size_t s)
{
	return malloc(s);
}

/**
 * gnutls_free:
 * @ptr: pointer to memory
 *
 * This function will free data pointed by ptr.
 *
 * This function should be used to deallocate memory if the library
 * allocate it.
 **/
void gnutls_free_fn(void *ptr)
{
	return free(ptr);
}

/**
 * gnutls_realloc:
 * @ptr: pointer to memory
 * @s: size to allocate in bytes
 *
 * This function will changes the size of memory block pointed by @ptr
 * to @s bytes.
 *
 * This function should not be used in application code.
 *
 * Returns: a pointer to allocated memory block, or %NULL upon failure
 **/
void *gnutls_realloc_fn(void *ptr, size_t s)
{
	return realloc(ptr, s);
}

/**
 * gnutls_calloc:
 * @nmemb: size to each member
 * @size: count of members
 *
 * This function will allocate @nmemb elements of @size bytes, and
 * return a pointer to memory.
 *
 * This function should not be used in application code.
 *
 * Returns: a pointer to allocated memory block, or %NULL upon failure
 **/
void *gnutls_calloc_fn(size_t nmemb, size_t size)
{
	return calloc(nmemb, size);
}

/**
 * gnutls_strdup:
 * @str: a string to be copied
 *
 * This function will create a copy of @str on an allocated memory
 * block.
 *
 * This function should not be used in application code.
 *
 * Returns: a pointer to allocated memory block, or %NULL upon failure
 **/
char *gnutls_strdup_fn(const char *str)
{
	return _gnutls_strdup(str);
}

/* Returns 1 if the provided buffer is all zero.
 * It leaks no information via timing.
 */
unsigned _gnutls_mem_is_zero(const uint8_t *ptr, unsigned size)
{
	unsigned i;
	uint8_t res = 0;

	for (i = 0; i < size; i++) {
		res |= ptr[i];
	}

	return ((res == 0) ? 1 : 0);
}
