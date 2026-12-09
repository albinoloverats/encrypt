/*
 * encrypt ~ a simple, multi-OS encryption utility
 * Copyright © 2005-2026, albinoloverats ~ Software Development
 * email: encrypt@albinoloverats.net
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <errno.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <fcntl.h>

#include <pthread.h>

#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include <sys/stat.h>

#if !defined _WIN32
	#include <netinet/in.h>
#endif

#include <gcrypt.h>

/* submodule includes */

#include "src/common.h"
#include "src/non-gnu.h"
#include "src/error.h"
#include "src/mem.h"
#include "src/ccrypt.h"

/* project includes */

#include "crypt.h"
#include "crypt_io.h"

static const char *STATUS_MESSAGE[] =
{
	/* TODO Add translation support for these */
	/* success and running states */
	"Success",
	"Initialisation",
	"Running",
	"Cancelled",
	/* failures - decryption did not complete */
	"Failed: Invalid initialisation parameters!",
	"Failed: Unsupported version!",
	"Failed: Unsupported cipher algorithm!",
	"Failed: Unsupported hash algorithm!",
	"Failed: Unsupported cipher mode!",
	"Failed: Unsupported MAC algorithm!",
	"Failed: Library gcrypt initialisation error",
	"Failed: Cipher mode incompatible with cipher algorithm",
	"Failed: Decryption failure! (Invalid password)",
	"Failed: Unsupported feature!",
	"Failed: Read/Write error!",
	"Failed: LZMA decompression error!",
	"Failed: Key generation error!",
	"Failed: Invalid or conflicting output target!",
	"Failed: An unknown error has occurred!",
	/* warnings - decryption finished but with possible errors */
	"Warning: Bad checksum! (Possible data corruption)",
	"Warning: Could not extract all files! (Links are unsupported)"
};

static bool read_exact_fd(int fd, void *buffer, size_t length)
{
	uint8_t *bytes = buffer;
	size_t offset = 0;
	while (offset < length)
	{
		ssize_t received = read(fd, bytes + offset, length - offset);
		if (received < 0 && errno == EINTR)
			continue;
		if (received <= 0)
			return false;
		offset += (size_t)received;
	}
	return true;
}

extern bool read_key_file(const char *path, uint8_t **data, size_t *size)
{
	*data = NULL;
	*size = 0;
	int fd = open(path, O_RDONLY | O_BINARY);
	if (fd < 0)
		return false;
	struct stat info;
	if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode))
	{
		close(fd);
		return false;
	}
	off_t end = lseek(fd, 0, SEEK_END);
	if (end <= 0 || (uint64_t)end > SIZE_MAX || lseek(fd, 0, SEEK_SET) != 0)
	{
		close(fd);
		return false;
	}

	size_t length = (size_t)end;
	uint8_t *key = m_gcry_malloc_secure(length);
	bool success = read_exact_fd(fd, key, length);
	if (close(fd) < 0)
		success = false;
	if (!success)
	{
		gcry_free(key);
		return false;
	}
	*data = key;
	*size = length;
	return true;
}

typedef struct
{
	const char string[8];
	uint64_t id;
}
version_s;

static const version_s VERSIONS[] =
{
	{ "Unknown", 0 },
	{ "2011.08", 0x72761df3e497c983llu },
	{ "2011.10", 0xbb116f7d00201110llu },
	{ "2012.11", 0x51d28245e1216c45llu },
	{ "2013.02", 0x5b7132ab5abb3c47llu },
	{ "2013.11", 0xf1f68e5f2a43aa5fllu },
	{ "2014.06", 0x8819d19069fae6b4llu },
	{ "2015.01", 0x63e7d49566e31bfbllu },
	{ "2015.10", 0x0dae4a923e4ae71dllu },
	{ "2017.09", 0x323031372e303921llu },
	{ "2020.01", 0x323032302e30312ellu },
	{ "2022.01", 0x323032312e30312ellu },
	{ "2024.01", 0x2e4155524f52412ellu },
	{ "2025.05", 0x323032352e30352ellu },
	{ "2027.01", 0x4e4154414c49452ellu },
	{ "CURRENT", 0x323032352e30352ellu }
};

extern void execute(crypto_s *c)
{
#if !defined __DEBUG__
	pthread_t *t = m_gcry_calloc_secure(1, sizeof( pthread_t ));
	pthread_attr_t a;
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_JOINABLE);
	pthread_create(t, &a, c->process, c);
	c->thread = t;
	pthread_attr_destroy(&a);
#else
	c->process(c);
#endif
	return;
}

extern const char *status(const crypto_s * const restrict c)
{
	return STATUS_MESSAGE[c->status];
}

extern void deinit(crypto_s **c)
{
	crypto_s *z = *c;

	z->status = STATUS_CANCELLED;
	if (z->thread)
	{
		pthread_join(*z->thread, NULL);
		gcry_free(z->thread);
	}
	if (z->path)
		gcry_free(z->path);
	if (z->name)
		gcry_free(z->name);
	if (z->source)
		io_close(z->source);
	if (z->output)
		io_close(z->output);
	if (z->key)
		gcry_free(z->key);
	if (z->misc)
		gcry_free(z->misc);
	gcry_free(z);
	z = NULL;
	*c = NULL;
	return;
}

#if 0
extern void key_gcry_free(raw_key_s **key)
{
	memset((*key)->data, 0x00, (*key)->length);
	gcry_free((*key)->data);
	(*key)->length = 0;
	gcry_free(*key);
	key = NULL;
	return;
}
#endif

extern version_e is_encrypted_aux(bool b, const char *n, char **c, char **h, char **m, char **a, uint64_t *k)
{
	int64_t f = open(n, O_RDONLY | F_RDLCK | O_BINARY, S_IRUSR | S_IWUSR);
	if (f < 0)
		return VERSION_UNKNOWN;
	struct stat st;
	if (fstat(f, &st) < 0)
		return close(f), VERSION_UNKNOWN;
	if (S_ISDIR(st.st_mode))
	{
		close(f);
		return VERSION_UNKNOWN;
	}

	uint64_t head[3] = { 0x0 };
	if (!read_exact_fd(f, head, sizeof head))
		return close(f) , VERSION_UNKNOWN;
	if (head[0] != htonll(HEADER_0) || head[1] != htonll(HEADER_1))
		return close(f) , VERSION_UNKNOWN;

	version_e version = check_version(ntohll(head[2]));
	if (version == VERSION_UNKNOWN)
		return close(f), VERSION_UNKNOWN;
	if (b)
	{
		if (version >= VERSION_2015_10)
		{
			/* skips past ECC length byte */
			uint8_t eb;
			if (!read_exact_fd(f, &eb, sizeof eb))
				return close(f), VERSION_UNKNOWN;
		}
		uint8_t l;
		if (!read_exact_fd(f, &l, sizeof l) || !l)
			return close(f), VERSION_UNKNOWN;
		char *z = m_gcry_calloc_secure(l + sizeof( char ), sizeof( char ));
		if (!read_exact_fd(f, z, l))
		{
			gcry_free(z);
			return close(f), VERSION_UNKNOWN;
		}
		char *s = strchr(z, '/');
		if (!s || s == z || !s[1])
		{
			gcry_free(z);
			return close(f), VERSION_UNKNOWN;
		}
		*s = '\0';
		s++;
		char *d = strchr(s, '/');
		char *g = NULL;
		char *i = NULL;
		if (d == s)
		{
			gcry_free(z);
			return close(f), VERSION_UNKNOWN;
		}
		/* see if there's a cipher mode */
		if (d)
		{
			*d = '\0';
			d++;
			if (!*d || *d == '/')
			{
				gcry_free(z);
				return close(f), VERSION_UNKNOWN;
			}
			/* see if there’s a MAC */
			if ((g = strchr(d, '/')))
			{
				*g = '\0';
				g++;
				if (!*g || *g == '/')
				{
					gcry_free(z);
					return close(f), VERSION_UNKNOWN;
				}
				/* see if there’s a KDF iterations value */
				if ((i = strchr(g, '/')))
				{
					*i = '\0';
					i++;
					if (!*i || strchr(i, '/'))
					{
						gcry_free(z);
						return close(f), VERSION_UNKNOWN;
					}
					for (const char *digit = i; *digit; digit++)
						if (!((*digit >= '0' && *digit <= '9') ||
						      (*digit >= 'a' && *digit <= 'f') ||
						      (*digit >= 'A' && *digit <= 'F')))
						{
							gcry_free(z);
							return close(f), VERSION_UNKNOWN;
						}
					char *end = NULL;
					errno = 0;
					(void)strtoull(i, &end, 0x10);
					if (errno == ERANGE || end == i || *end)
					{
						gcry_free(z);
						return close(f), VERSION_UNKNOWN;
					}
				}
			}
			else
				g = DEFAULT_MAC;
		}
		else
		{
			d = "CBC";
			g = DEFAULT_MAC;
		}
		if (*c)
			*c = strdup(z);
		if (*h)
			*h = strdup(s);
		if (*m)
			*m = strdup(d);
		if (*a)
			*a = strdup(g);
		if (k && i)
			*k = strtoull(i, NULL, 0x10);
		gcry_free(z);
	}
	close(f);

	return version;
}

extern version_e check_version(uint64_t m)
{
	for (version_e v = VERSION_CURRENT; v > VERSION_UNKNOWN; v--)
		if (m == VERSIONS[v].id)
			return v;
	return VERSION_UNKNOWN;
}

extern uint64_t get_version(version_e v)
{
	return VERSIONS[v].id;
}

extern const char *get_version_string(version_e v)
{
	return VERSIONS[v].string;
}

extern version_e parse_version(const char *v)
{
	if (!v)
		return VERSION_CURRENT;
	for (version_e i = VERSION_CURRENT; i > VERSION_UNKNOWN; i--)
		if (!strcmp(v, VERSIONS[i].string))
			return i;
	return VERSION_CURRENT;
}
