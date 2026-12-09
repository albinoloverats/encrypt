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
#include <sys/stat.h>
#include <dirent.h>

#include <pthread.h>

#include <ctype.h>
#include <inttypes.h> /* used instead of stdint as this defines the PRI… format placeholders (include <stdint.h> itself) */
#include <stdbool.h>
#include <string.h>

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
#include "src/tlv.h"
#include "src/dir.h"

/* project includes */

#include "crypt.h"
#include "encrypt.h"
#include "crypt_io.h"

static void *process(void *);

static inline void write_header(crypto_s *);
static inline void write_verification_sum(crypto_s *);
static inline void write_metadata(crypto_s *);
static inline void write_random_data(crypto_s *);

static int64_t count_entries(crypto_s *, const char *);
static void encrypt_directory(crypto_s *, const char *);
static char *encrypt_link(crypto_s *, char *, struct stat);
static int output_is_inside_source_directory(const char *, const char *);
#if !defined _WIN32
static char *read_link_target(const char *, size_t *);
#endif
static void encrypt_stream(crypto_s *);
static void encrypt_file(crypto_s *);

static int comp_links(const void *a, const void *b);

typedef struct
{
	dev_t dev;
	ino_t inode;
	char *path;
}
link_count_s;

static void free_link(void *l)
{
	free(((link_count_s *)l)->path);
	free(l);
}

extern crypto_s *encrypt_init(const char * const restrict i,
                              const char * const restrict o,
                              const char * const restrict c,
                              const char * const restrict h,
                              const char * const restrict m,
                              const char * const restrict a,
                              const void * const restrict k,
                              size_t l, uint64_t n, bool r, bool x, bool f, version_e v)
{
	init_crypto();

	crypto_s *z = m_gcry_calloc_secure(1, sizeof( crypto_s ));

	z->status = STATUS_INIT;

	z->path = NULL;
	z->directory = false;
	if (i)
	{
		struct stat s;
		if (stat(i, &s) < 0)
			return z->status = STATUS_FAILED_IO , z;
		z->name = dir_get_name(i);
		if (S_ISDIR(s.st_mode))
		{
			z->source = IO_UNINITIALISED;
			z->path = strdup(i);
			z->directory = true;
		}
		else
		{
			if (!(z->source = io_open(i, O_RDONLY | F_RDLCK | O_BINARY, S_IRUSR | S_IWUSR)))
				return z->status = STATUS_FAILED_IO , z;
		}
	}
	else
		z->source = IO_STDIN_FILENO;

	if (o)
	{
		struct stat s;
		errno = 0;
		int output_stat = stat(o, &s);
		if (output_stat < 0 && errno != ENOENT)
			return z->status = STATUS_FAILED_IO , z;
		char *op = NULL;
		if (output_stat < 0 || S_ISREG(s.st_mode))
			op = strdup(o);
		else if (S_ISDIR(s.st_mode))
		{
			char *p = dir_get_path(i);
			if (!strcmp(p, i))
				m_asprintf(&op, "%s.X", z->name);
			else
				m_asprintf(&op, "%s%s%s.X", o, o[strlen(o) - 1] == DIR_SEPARATOR_CHAR ? "" : DIR_SEPARATOR, z->name);
			gcry_free(p);
		}
		else
			return z->status = STATUS_FAILED_OUTPUT_MISMATCH , z;
		if (z->directory)
		{
			int inside = output_is_inside_source_directory(i, op);
			if (inside != 0)
			{
				gcry_free(op);
				return z->status = inside > 0 ? STATUS_FAILED_OUTPUT_MISMATCH : STATUS_FAILED_IO , z;
			}
		}
		if (io_same_file(z->source, op))
		{
			gcry_free(op);
			return z->status = STATUS_FAILED_OUTPUT_MISMATCH , z;
		}
#if defined _WIN32
		long fa = GetFileAttributes(op);
		switch (fa)
		{
			case FILE_ATTRIBUTE_DIRECTORY:
				return z->status = STATUS_FAILED_OUTPUT_MISMATCH , z;
			case INVALID_FILE_ATTRIBUTES:
				break; /* file doesn’t exist; that’s okay */
			default:
				chmod(op, 0600); /* this seems to work */
		}
#endif
		z->output = io_open(op, O_CREAT | O_TRUNC |  O_WRONLY | O_BINARY, S_IRUSR | S_IWUSR);
		gcry_free(op);
		if (!z->output)
			return z->status = STATUS_FAILED_OUTPUT_MISMATCH , z;
	}
	else
		z->output = IO_STDOUT_FILENO;

	if (l)
	{
		z->key = m_gcry_malloc_secure(l);
		memcpy(z->key, k, l);
		z->length = l;
	}
	else
	{
		if (!read_key_file((const char *)k, &z->key, &z->length))
			return z->status = STATUS_FAILED_IO , z;
	}

	z->process = process;

	if ((z->cipher = cipher_id_from_name(c)) == GCRY_CIPHER_NONE)
		return z->status = STATUS_FAILED_UNKNOWN_CIPHER_ALGORITHM , z;
	if ((z->hash = hash_id_from_name(h)) == GCRY_MD_NONE)
		return z->status = STATUS_FAILED_UNKNOWN_HASH_ALGORITHM , z;
	if ((z->mode = mode_id_from_name(m)) == GCRY_CIPHER_MODE_NONE)
		return z->status = STATUS_FAILED_UNKNOWN_CIPHER_MODE , z;
	if ((z->mac = mac_id_from_name(a)) == GCRY_MAC_NONE)
		return z->status = STATUS_FAILED_UNKNOWN_MAC_ALGORITHM , z;

	if (!mode_valid_for_cipher(z->cipher, z->mode))
		return z->status = STATUS_FAILED_CIPHER_MODE_MISMATCH, z;

	z->blocksize = BLOCK_SIZE;
	z->compressed = x;
	z->follow_links = f;

	/* if the user wants to skip the header information then they either
	 * know what they’re doing, or they’re an idiot; either way it will
	 * override almost everything else
	 */
	if ((z->raw = r))
		v = VERSION_CURRENT;

	z->version = v ? : VERSION_CURRENT;
	/*
	 * determine which settings are valid for the given version
	 */
	switch (z->version)
	{
		case VERSION_2011_08:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2011_10:
			/*
			 * single file only; if we don’t split the plaintext into
			 * blocks or compress it then both versions are identical
			 */
			z->version = VERSION_2011_08;
			z->compressed = false;
			__attribute__((fallthrough)); /* allow fall-through to check for directories */
		case VERSION_2012_11:
			/* allow compression, but not directories */
			if (!io_is_initialised(z->source))
				return z->status = STATUS_FAILED_OUTPUT_MISMATCH , z;
				//die(_("Compatibility with version %s does not allow encrypting directories"), get_version_string(z->version));
			/* if not compressing, fallback even more */
			if (!z->compressed)
				z->version = VERSION_2011_08;
			z->mode = mode_id_from_name("CBC");
			break;
		case VERSION_2013_02:
			z->follow_links = true;
			__attribute__((fallthrough)); /* allow fall-through to force CBC mode */
		case VERSION_2013_11:
			z->mode = mode_id_from_name("CBC");
			break;
		case VERSION_2014_06:
			/* fall back if using CBC */
			if (z->mode == GCRY_CIPHER_MODE_CBC)
				z->version = VERSION_2013_11;
			break;
		case VERSION_2015_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2015_10:
			break;
		case VERSION_2017_09:
			z->kdf_iterations = KEY_ITERATIONS_201709;
			break;
		case VERSION_2020_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2022_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2024_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2025_05:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2027_01:
			z->kdf_iterations = n ? : KEY_ITERATIONS_DEFAULT;
		// case VERSION_CURRENT:
			/*
			 * do nothing, all options are available; not falling back
			 * allows extra padding at beginning of file
			 */
			break;
		default:
			die(_("We’ve reached an unreachable location in the code @ %s:%d:%s"), __FILE__, __LINE__, __func__);
	}
	return z;
}

static void *process(void *ptr)
{
	crypto_s *c = (crypto_s *)ptr;

	if (!c || c->status != STATUS_INIT)
		return NULL;

	if (!c->raw)
		write_header(c);
	if (io_error(c->output))
		return (c->status = STATUS_FAILED_IO, (void *)c->status);

	bool pre_random = true;
	x_iv_e iv_type = IV_RANDOM;
	switch (c->version)
	{
		case VERSION_2011_08:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2011_10:
			iv_type = IV_BROKEN;
			__attribute__((fallthrough)); /* allow fall-through for broken IV compatibility */
		case VERSION_2012_11:
			pre_random = false;
			break;
		case VERSION_2013_02:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2013_11:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2014_06:
			iv_type = IV_SIMPLE;
			__attribute__((fallthrough)); /* allow fall-through for broken key derivation */
		case VERSION_2015_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2015_10:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2017_09:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2020_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2022_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2024_01:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2025_05:
			__attribute__((fallthrough)); /* allow fall-through */
		case VERSION_2027_01:
			__attribute__((fallthrough)); /* allow fall-through */
		default:
			/* no changes */
			break;
	}

	/*
	 * all data written from here on is encrypted (with the exception
	 * of the IV and salt, both of which are auto-generated during
	 * the encryption initialisation)
	 */
	io_extra_s iox = { iv_type, true };
	if (!io_encryption_init(c->output, c->cipher, c->hash, c->mode, c->mac, c->kdf_iterations, c->key, c->length, iox))
		return (c->status = io_error(c->output) ? STATUS_FAILED_IO : STATUS_FAILED_GCRYPT_INIT , (void *)c->status);

	c->status = STATUS_RUNNING;
	gcry_free(c->key);
	c->key = NULL;

	if (!c->raw)
	{
		if (pre_random)
			write_random_data(c);
		write_verification_sum(c);
		write_random_data(c);
	}
	write_metadata(c);
	if (c->status != STATUS_RUNNING)
		return (void *)c->status;

	if (pre_random && !c->raw)
		write_random_data(c);

	/*
	 * main encryption loop; if we’re compressing the output then
	 * everything from here will be compressed (if necessary)
	 */
	if (c->compressed)
		io_compression_init(c->output);

	io_encryption_checksum_init(c->output, c->hash);

	if (c->directory)
	{
		io_write(c->output, &((file_type_e){FILE_DIRECTORY}), sizeof( byte_t ));
		/*
		 * strip leading directories and trailing /
		 */
		char *ps = c->path + (strlen(c->path) - 1);
		if (*ps == '/')
			*ps = '\0';
		char *cwd = NULL;
#if !defined _WIN32
		char *dir = strrchr(c->path, '/');
#else
		char *dir = strrchr(c->path, '\\');
#endif
		if (dir)
		{
			*dir = '\0';
			dir++;
			char *root = m_strdup(dir);
			cwd = getcwd(NULL, 0);
			chdir(c->path);
			free(c->path);
			c->path = root;
		}
		uint64_t l = htonll(strlen(c->path));
		io_write(c->output, &l, sizeof l);
		io_write(c->output, c->path, strlen(c->path));
		c->total.offset = 1;
		c->misc = list_init(comp_links, false, false);
		encrypt_directory(c, c->path);
		c->current.display = FINISHING_UP;
		list_deinit(c->misc, free_link);
		c->misc = NULL;
		if (cwd)
		{
			chdir(cwd);
			gcry_free(cwd);
		}
	}
	else
	{
		c->current.size = c->total.size;
		c->total.size = 1;
		c->blocksize ? encrypt_stream(c) : encrypt_file(c);
	}

	if (c->status != STATUS_RUNNING)
		return (void *)c->status;

	c->current.offset = c->current.size;
	c->total.offset = c->total.size;

	/*
	 * write checksum
	 */
	if (!c->raw)
	{
		uint8_t *cs = NULL;
		size_t cl = 0;
		io_encryption_checksum(c->output, &cs, &cl);
		io_write(c->output, cs, cl);
		gcry_free(cs);

		write_random_data(c);
	}

	if (c->kdf_iterations)
	{
		/*
		 * using a key derivation function also gives a MAC
		 */
		uint8_t *mac = NULL;
		size_t mac_length = 0;
		io_encryption_mac(c->output, &mac, &mac_length);
		io_write(c->output, mac, mac_length);
		gcry_free(mac);
	}

	/*
	 * done
	 */
	int sync_result = io_sync(c->output);
	int close_result = io_close(c->output);
	c->output = NULL;
	if (sync_result < 0 || close_result < 0)
		c->status = STATUS_FAILED_IO;
	if (c->status == STATUS_RUNNING)
		c->status = STATUS_SUCCESS;

#if !defined __DEBUG__
	pthread_exit((void *)c->status);
#endif

#if defined _WIN32 || defined __sun || defined __clang__ || defined __DEBUG__
	return (void *)c->status;
#endif
}

static inline void write_header(crypto_s *c)
{
	uint64_t head[3] = { htonll(HEADER_0), htonll(HEADER_1), htonll(get_version(c->version)) };
	io_write(c->output, head, sizeof head);
	if (c->version >= VERSION_2015_10 && !c->raw) /* only since 2015_10 do we support ecc (and only when not in raw mode) */
		io_correction_init(c->output);
	char *algos = NULL;
	const char *u_cipher = cipher_name_from_id(c->cipher);
	const char *u_hash = hash_name_from_id(c->hash);
	const char *u_mode = mode_name_from_id(c->mode);
	const char *u_mac = mac_name_from_id(c->mac);
	if (c->version >= VERSION_2020_01)
		/*
		 * NB KDF iters doesn't need htonll because it's displayed
		 * as a string (albeit in hex)
		 */
		m_asprintf(&algos, "%s/%s/%s/%s/%016" PRIX64, u_cipher, u_hash, u_mode, u_mac, c->kdf_iterations);
	else if (c->version >= VERSION_2017_09)
		m_asprintf(&algos, "%s/%s/%s/%s", u_cipher, u_hash, u_mode, u_mac);
	else if (c->version >= VERSION_2014_06)
		m_asprintf(&algos, "%s/%s/%s", u_cipher, u_hash, u_mode);
	else
		m_asprintf(&algos, "%s/%s", u_cipher, u_hash);
	uint8_t h = (uint8_t)strlen(algos);
	io_write(c->output, &h, sizeof h);
	io_write(c->output, algos, h);
	gcry_free(algos);
	return;
}

static inline void write_verification_sum(crypto_s *c)
{
	/*
	 * write simple addition (x ^ y = z) where x, y are random 64 bit
	 * signed integers
	 */
	uint64_t x;
	uint64_t y;
	gcry_create_nonce(&x, sizeof x);
	gcry_create_nonce(&y, sizeof y);
	uint64_t z = x ^ y;
	x = htonll(x);
	y = htonll(y);
	z = htonll(z);
	io_write(c->output, &x, sizeof x);
	io_write(c->output, &y, sizeof y);
	io_write(c->output, &z, sizeof z);
	return;
}

static inline void write_metadata(crypto_s *c)
{
	if (c->directory)
		c->total.size = count_entries(c, c->path);
	else
	{
		off_t source_size = io_seek(c->source, 0, SEEK_END);
		if (source_size < 0 || io_seek(c->source, 0, SEEK_SET) < 0)
		{
			c->status = STATUS_FAILED_IO;
			return;
		}
		c->total.size = (uint64_t)source_size;
	}

	tlv_t tlv = tlv_init();
	if (io_is_stdin(c->source))
	{
		uint64_t i = htonll(c->blocksize);
		tlv_entry_s t = { TAG_BLOCKED, sizeof i, &i };
		tlv_append(tlv, t);
	}
	else
	{
		c->blocksize = 0;
		uint64_t i = htonll(c->total.size);
		tlv_entry_s t = { TAG_SIZE, sizeof i, &i };
		tlv_append(tlv, t);
	}
	if (c->compressed)
	{
		bool b = c->compressed;
		tlv_entry_s t = { TAG_COMPRESSED, sizeof b, &b };
		tlv_append(tlv, t);
	}
	if (c->directory)
	{
		bool b = c->directory;
		tlv_entry_s t = { TAG_DIRECTORY, sizeof b, &b };
		tlv_append(tlv, t);
	}
	if (!c->directory && c->name && c->version >= VERSION_2015_01)
	{   /* Filename metadata is supported from 2015.01; older readers may ignore this tag. */
		tlv_entry_s t = { TAG_FILENAME, strlen(c->name), c->name };
		tlv_append(tlv, t);
	}
	uint8_t h = tlv_size(tlv);
	io_write(c->output, &h, sizeof h);
	io_write(c->output, tlv_export(tlv), tlv_length(tlv));
	tlv_deinit(tlv);
	return;
}

static inline void write_random_data(crypto_s *c)
{
	uint8_t l;
#if !defined __DEBUG__
	do
	{
		gcry_create_nonce(&l, sizeof l);
	}
	while (!l);
#else
	l = 1; /* keep the same structure (include this junk) but limit it */
#endif
	uint8_t *b = m_gcry_malloc_secure(l);
	gcry_create_nonce(b, l);
	io_write(c->output, &l, sizeof l);
	io_write(c->output, b, l);
	gcry_free(b);
	return (void)c;
}

static int64_t count_entries(crypto_s *c, const char *path)
{
	int64_t e = 1;
	errno = 0;

	DIR_SCAN_TOP;

	struct stat s;
	c->follow_links ? stat(file, &s) : lstat(file, &s);
	if (S_ISDIR(s.st_mode))
		e += count_entries(c, file);
	else if (S_ISREG(s.st_mode))
		e++;
#if !defined _WIN32
	else if (!c->follow_links && S_ISLNK(s.st_mode))
		e++;
#endif

	DIR_SCAN_END;

	return e;
}

static void encrypt_directory(crypto_s *c, const char *path)
{
	DIR_SCAN_TOP;

	uint64_t l = strlen(eps[dxxi]->d_name);

	c->current.display = file;
	file_type_e tp;
	struct stat s;
	c->follow_links ? stat(file, &s) : lstat(file, &s);
#if !defined _WIN32
	char *ln = NULL;
	char *sl = NULL;
	size_t sl_length = 0;
#else
	char *ln = NULL;
#endif
	switch (s.st_mode & S_IFMT)
	{
		case S_IFDIR:
			tp = FILE_DIRECTORY;
			break;
#if !defined _WIN32
		case S_IFLNK:
			tp = (ln = encrypt_link(c, file, s)) ? FILE_LINK : FILE_SYMLINK;
			break;
#endif
		case S_IFREG:
			tp = (ln = encrypt_link(c, file, s)) ? FILE_LINK : FILE_REGULAR;
			break;
		default:
			gcry_free(file);
			continue;
	}
#if !defined _WIN32
	if (tp == FILE_SYMLINK && !(sl = read_link_target(file, &sl_length)))
	{
		c->status = STATUS_FAILED_IO;
		c->current.display = NULL;
		free(file);
		break;
	}
#endif
	io_write(c->output, &tp, sizeof( byte_t ));
	l = htonll(strlen(file));
	io_write(c->output, &l, sizeof l);
	io_write(c->output, file, strlen(file));
	switch (tp)
	{
		case FILE_DIRECTORY:
			/*
			 * recurse into each directory as necessary
			 */
			encrypt_directory(c, file);
			break;
		case FILE_SYMLINK:
#if !defined _WIN32
			l = htonll(sl_length);
			io_write(c->output, &l, sizeof l);
			io_write(c->output, sl, sl_length);
#endif
			break;
		case FILE_LINK:
#if !defined _WIN32
			/*
			 * store a hard link; it’s basically the same as a
			 * symlink at this point, but will be handled
			 * differently upon decryption
			 */
			l = htonll(strlen(ln));
			io_write(c->output, &l, sizeof l);
			io_write(c->output, ln, strlen(ln));
#endif
			break;
		case FILE_REGULAR:
			/*
			 * when we have a file:
			 */
			if (c->source)
			{
				if (io_close(c->source) < 0)
					c->status = STATUS_FAILED_IO;
				c->source = NULL;
			}
			if (c->status != STATUS_RUNNING)
				break;
			c->source = io_open(file, O_RDONLY | F_RDLCK | O_BINARY, S_IRUSR | S_IWUSR);
			if (!c->source)
			{
				c->status = STATUS_FAILED_IO;
				break;
			}
			c->current.offset = 0;
			off_t source_size = io_seek(c->source, 0, SEEK_END);
			if (source_size < 0 || io_seek(c->source, 0, SEEK_SET) < 0)
			{
				c->status = STATUS_FAILED_IO;
				io_close(c->source);
				c->source = NULL;
				break;
			}
			c->current.size = (uint64_t)source_size;
			uint64_t z = htonll(c->current.size);
			io_write(c->output, &z, sizeof z);
			encrypt_file(c);
			c->current.offset = c->current.size;
			if (io_close(c->source) < 0 && c->status == STATUS_RUNNING)
				c->status = STATUS_FAILED_IO;
			c->source = NULL;
			break;
	}
#if !defined _WIN32
	if (sl)
		gcry_free(sl);
#endif
	c->total.offset++;
	c->current.display = NULL;

	DIR_SCAN_END;

	return;
}

#if !defined _WIN32
static char *read_link_target(const char *path, size_t *length)
{
	size_t capacity = 128;
	char *target = m_gcry_malloc_secure(capacity + 1);

	for (;;)
	{
		ssize_t n = readlink(path, target, capacity);
		if (n < 0)
		{
			gcry_free(target);
			return NULL;
		}
		if ((size_t)n < capacity)
		{
			target[n] = '\0';
			*length = (size_t)n;
			return target;
		}
		if (capacity > SIZE_MAX / 2 - 1)
		{
			gcry_free(target);
			errno = EOVERFLOW;
			return NULL;
		}
		capacity *= 2;
		target = m_gcry_realloc(target, capacity + 1);
	}
}
#endif

static char *canonicalize_path(const char *path)
{
#if defined _WIN32
	return _fullpath(NULL, path, 0);
#else
	return realpath(path, NULL);
#endif
}

static char *canonicalize_output_path(const char *path)
{
	char *canonical = canonicalize_path(path);
	if (canonical || errno != ENOENT)
		return canonical;

	char *copy = strdup(path);
	char *separator = strrchr(copy, DIR_SEPARATOR_CHAR);
#if defined _WIN32
	char *alternate_separator = strrchr(copy, '/');
	if (alternate_separator && (!separator || alternate_separator > separator))
		separator = alternate_separator;
#endif

	char *name = strdup(separator ? separator + 1 : copy);
	const char *parent = ".";
	if (separator)
	{
		if (separator == copy)
			separator[1] = '\0';
#if defined _WIN32
		else if (separator == copy + 2 && copy[1] == ':')
			separator[1] = '\0';
#endif
		else
			*separator = '\0';
		parent = copy;
	}

	char *canonical_parent = canonicalize_path(parent);
	if (!canonical_parent)
	{
		free(name);
		free(copy);
		return NULL;
	}

	canonical = m_strdupf("%s%s%s", canonical_parent,
	                      canonical_parent[strlen(canonical_parent) - 1] == DIR_SEPARATOR_CHAR ? "" : DIR_SEPARATOR,
	                      name);
	free(canonical_parent);
	free(name);
	free(copy);
	return canonical;
}

static int output_is_inside_source_directory(const char *source, const char *output)
{
	char *canonical_source = canonicalize_path(source);
	char *canonical_output = canonicalize_output_path(output);
	if (!canonical_source || !canonical_output)
	{
		free(canonical_source);
		free(canonical_output);
		return -1;
	}

	size_t root_length = strlen(canonical_source);
	size_t output_length = strlen(canonical_output);
#if defined _WIN32
	if (root_length > 3 && canonical_source[root_length - 1] == DIR_SEPARATOR_CHAR)
#else
	if (root_length > 1 && canonical_source[root_length - 1] == DIR_SEPARATOR_CHAR)
#endif
		root_length--;

	bool prefix_matches = output_length >= root_length;
	for (size_t i = 0; i < root_length && prefix_matches; i++)
	{
		unsigned char root_char = (unsigned char)canonical_source[i];
		unsigned char output_char = (unsigned char)canonical_output[i];
#if defined _WIN32
		if (root_char == '/' || root_char == '\\')
			root_char = DIR_SEPARATOR_CHAR;
		if (output_char == '/' || output_char == '\\')
			output_char = DIR_SEPARATOR_CHAR;
		root_char = (unsigned char)tolower(root_char);
		output_char = (unsigned char)tolower(output_char);
#endif
		if (root_char != output_char)
		{
			prefix_matches = false;
			break;
		}
	}

	char boundary = canonical_output[root_length];
	bool inside = prefix_matches &&
	              (canonical_source[root_length] == '\0' ||
	               canonical_source[root_length - 1] == DIR_SEPARATOR_CHAR ||
	               boundary == '\0' ||
	               boundary == DIR_SEPARATOR_CHAR
#if defined _WIN32
	               || boundary == '/'
#endif
	              );
	free(canonical_source);
	free(canonical_output);
	return inside;
}

static char *encrypt_link(crypto_s *c, char *filename, struct stat s)
{
	list_t links = c->misc;
	link_count_s *link = m_calloc(1, sizeof (link_count_s));
	link->dev   = s.st_dev;
	link->inode = s.st_ino;
	link->path  = strdup(filename);
#if !defined _WIN32
	link_count_s *existing = NULL;
	if ((existing = (link_count_s *)list_contains(links, link)))
	{
		free(link->path);
		free(link);
		return existing->path;
	}
#endif
	list_add(links, link);
	return NULL;
}

static void encrypt_stream(crypto_s *c)
{
	bool b = true;
	uint8_t *buffer = m_gcry_malloc_secure(c->blocksize + sizeof b);
	do
	{
		errno = EXIT_SUCCESS;
		/*
		 * read plaintext file, write encrypted data
		 */
		memset(buffer, 0x00, c->blocksize);
		int64_t r = io_read(c->source, buffer + sizeof b, c->blocksize);
		if (r < 0)
		{
			c->status = STATUS_FAILED_IO;
			break;
		}
		else if ((uint64_t)r != c->blocksize)
			b = false;
		memcpy(buffer, &b, sizeof b);
		io_write(c->output, buffer, c->blocksize + sizeof b);
		if (!b)
		{
			r = htonll(r);
			io_write(c->output, &r, sizeof r);
		}
		c->current.offset += c->blocksize;
	}
	while (b && c->status == STATUS_RUNNING);
	gcry_free(buffer);
	return;
}

static void encrypt_file(crypto_s *c)
{
	uint8_t buffer[BLOCK_SIZE];
	for (c->current.offset = 0; c->current.offset < c->current.size && c->status == STATUS_RUNNING;)
	{
		errno = EXIT_SUCCESS;
		size_t length = c->current.size - c->current.offset < BLOCK_SIZE
			? (size_t)(c->current.size - c->current.offset) : BLOCK_SIZE;
		/*
		 * read plaintext file, write encrypted data
		 */
		if (!io_read_exact(c->source, buffer, length))
		{
			c->status = STATUS_FAILED_IO;
			break;
		}
		if (io_write(c->output, buffer, length) != (ssize_t)length)
		{
			c->status = STATUS_FAILED_IO;
			break;
		}
		c->current.offset += length;
	}
	return;
}

static int comp_links(const void *a, const void *b)
{
	const link_count_s *x = a;
	const link_count_s *y = b;
	if (x->dev != y->dev)
		return x->dev - y->dev;
	return x->inode - y->inode;
}
