/*
 * Copyright (C) 2005-2015 Free Software Foundation, Inc.
 * Copyright (C) 2015 Nikos Mavrogiannopoulos, Inc.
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
#include <file.h>
#include <read-file.h>
#include <errno.h>

typedef void *(malloc_fn_t)(size_t);

/* __unix or __unix__ not defined by all compilers on all unix-like platforms
 * (e.g. gcc 4.7.0 defines __unix on _AIX but not earlier gcc
 *  http://gcc.gnu.org/bugzilla/show_bug.cgi?id=39950)
 */
#if defined(__unix) || defined(__unix__) \
 || (defined(__APPLE__) && defined(__MACH__)) || defined(_AIX)

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h> /* pread() requires POSIX.1-2001 _XOPEN_SOURCE >= 500 */

#ifndef O_BINARY
#define O_BINARY 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_LARGEFILE
#define O_LARGEFILE 0
#endif
#ifndef O_NOCTTY
#define O_NOCTTY 0
#endif

/*
 * gnutls_load_fd:
 * @fd: the file descriptor to an open file
 * @sz: input: max file size; output: actual file size
 * @malloc_fn: function use to allocate memory buffer to hold data
 *
 * This function will load data from open file fd into a buffer in memory.
 * The returned data are allocated using malloc_fn().  Data from the entire
 * file is loaded into memory, regardless of current fd offset in file.
 * The data are zero terminated but the terminating null is not included in
 * length.  The maximum size of the file to be loaded into memory must be
 * < UINT_MAX (<= UINT_MAX-1) to allow for trailing null.  This routine is
 * not intended for use on huge files, or anywhere near 4 GB, so sz
 * param is an unsigned int.
 *
 * Returns: On success, file data in (unsigned char *) memory buffer
 *   allocated with malloc_fn().  Data must be freed by caller.
 *   NULL is returned on error, and errno is set.  It is responsibility
 *   of caller to close fd, e.g. with close() or fclose(), as appropriate,
 *   depending on how the file was opened.
 *
 * specialized for unix-like OS
 *
 * This function takes a file descriptor to an open file to give the caller
 * the opportunity to control how file is opened, e.g. O_NOFOLLOW or via
 * openat().
 *
 * This implementation is safer and more efficient than the previous, generic
 * gnutls_load_file() (further below) which employed read_binary_file().
 * (The recent change to use read_file() with an updated interface for flags
 *  is an improvement that resulted from my report of these issues)
 * This implementation wipes data in memory upon any error and recovers from
 * short reads due to signal interruption.  Since the entire file is being
 * read, system stdio is bypassed here, eliding unnecessary (double) buffering
 * performed by system stdio.  Bypassing system stdio also avoids having the
 * system stdio layer potentially release (without wiping) temporary memory
 * containing sensitive file data.  Reading the data here directly into
 * returned buffers allocated with gnutls_malloc() avoids additional data copy
 * when gnutls_malloc != malloc
 *
 * Contributed by gstrauss()gluelogic.com
 **/
static
unsigned char * gnutls_load_fd(const int fd, off_t *sz, malloc_fn_t malloc_fn)
{
	char *buf = NULL;
	do {
		struct stat st;
		if (0 != fstat(fd, &st))
			break;
		if (*sz > 0	/* do not impose limit if (*sz <= 0) */
		    && (st.st_size > *sz || (off_t)(((uint64_t)*sz)+1) < *sz)) {
			errno = EOVERFLOW;
			break;
		}

		*sz = st.st_size;
		buf = malloc_fn(*sz+1);	/*(+1 for trailing '\0') */
		if (NULL == buf)
			break;

		if (*sz) {
			ssize_t rd = 0;
			off_t off = 0;
			do {
				rd = pread(fd, buf+off, (size_t)(*sz-off), off);
			} while (rd > 0 ? (off += rd) != *sz : errno == EINTR);
			if (off != *sz) {	/*(file truncated?) */
				if (rd >= 0)
					errno = EIO;
				break;
			}
		}

		buf[*sz] = '\0';
		return (unsigned char *)buf;

	} while (0);

	if (buf) {
		explicit_bzero(buf, *sz);
		free(buf);
	}
	*sz = 0;
	return NULL;
}

#endif

static
unsigned char * gnutls_load_fn(const char *fn, off_t *sz, malloc_fn_t malloc_fn)
{
#if defined(__unix) || defined(__unix__) \
 || (defined(__APPLE__) && defined(__MACH__)) || defined(_AIX)
	int flags = O_BINARY | O_CLOEXEC | O_LARGEFILE | O_NOCTTY | O_NONBLOCK;
	int fd = open(fn, O_RDONLY | flags, 0);
	if (fd < 0) {
		*sz = 0;
		return NULL;
	}
	unsigned char *buf = gnutls_load_fd(fd, sz, malloc_fn);
	int errnum = 0;
	if (buf == NULL) errnum = errno;
	close(fd);
	if (buf == NULL) errno = errnum;
	return buf;
#else
	/* XXX: routines underlying read_file() should be extended
	 * to take argument for max size and should check size before
	 * allocating memory */
	size_t len;
	int flags = RF_BINARY | RF_SENSITIVE;
	unsigned char *buf = (void *) read_file(fn, flags, &len);
	if (buf == NULL) {
		*sz = 0;
		return NULL;
	}
	if ((off_t)len < 0) {
		errno = EOVERFLOW;
		explicit_bzero(buf, len);
		free(buf);
		return NULL;
	}
	*sz = (off_t)len;

	if (malloc != malloc_fn) {
		void *tmp = malloc_fn(len+1);
		if (tmp)
			memcpy(tmp, buf, len+1);
		explicit_bzero(buf, len);
		free(buf);
		buf = tmp;
		if (buf == NULL)
			*sz = 0;
	}

	return buf;
#endif
}


#if defined(__unix) || defined(__unix__) \
 || (defined(__APPLE__) && defined(__MACH__)) || defined(_AIX)
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
int _gnutls_file_exists(const char *file)
{
	struct stat st;
	return stat(file, &st);
}
#else
int _gnutls_file_exists(const char *file)
{
	FILE *fp;

	fp = fopen(file, "re");
	if (fp == NULL)
		return -1;

	fclose(fp);
	return 0;
}
#endif

/**
 * gnutls_load_file:
 * @filename: the name of the file to load
 * @data: Where the file will be stored
 *
 * This function will load a file into a datum. The data are
 * zero terminated but the terminating null is not included in length.
 * The returned data are allocated using gnutls_malloc().
 *
 * Returns: On success, %GNUTLS_E_SUCCESS (0) is returned, otherwise
 *   an error code is returned.
 *
 * Since 3.1.0
 **/
int gnutls_load_file(const char *filename, gnutls_datum_t * data)
{
	off_t sz = (off_t)UINT_MAX > 0 ? UINT_MAX-1 : INT_MAX-1;
	data->data = gnutls_load_fn(filename, &sz, gnutls_malloc);
	if (data->data == NULL)
		return GNUTLS_E_FILE_ERROR;
	data->size = (unsigned int)sz;
	return 0;
}

