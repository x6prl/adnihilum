/*
 * Copyright (C) 2026 adnihilum authors
 *
 * This file is part of adnihilum.
 *
 * adnihilum is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * adnihilum is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with adnihilum.  If not, see <https://www.gnu.org/licenses/>.
 */
// SPDX-License-Identifier: GPL-3.0-or-later
// adnihilum server

#include "types.h"
#include <sys/types.h>
#define _GNU_SOURCE
#include <microhttpd.h>

#if SIMD_X86
#include <immintrin.h>
#endif

#if SIMD_ARM
#include <arm_neon.h>
#endif

#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "version.h"
#include "log.h"
#include "balloc.h"
#include "storage.h"
#include "translations.h"
#if DEBUG
#include "debug_stuff.h"
#endif
#if ASSEMBLED_HTML
#include "csp_hashes.h"
#endif
#if DEBOUNCER
#include "debouncer.h"
#endif

#ifdef TRACY_ENABLE
#include "tracy/TracyC.h"
#endif

// ---------------- Config ----------------
#define DEFAULT_PORT (8443)
#define BLOB_SIZE_MIN (12 + 16 + 2 + 16) // nonce + salt + marker + GCM tag

#define REAPER_INTERVAL_S (5)
#define EPOLL_EVENTS_MAX (2)
#define REQUESTS_MAX (1024 * 8)
#define CONNECTION_INACTIVITY_TIMEOUT_S (10)
#if DEBOUNCER && !TAILSCALE
#define PER_IP_CONN_LIMIT (8)
#endif

#define STORAGE_BLOBS_MAX (2 * 131072)
#define ID_LENGTH (32)
#define BLOB_TTL_S (60 * 60)
#define UPLOAD_DEADLINE_S (60) // timelimit for uploading

// NOTE: be careful
#define REPLACE_SIZE (16)
#define REPLACE_UPTIME_CH ('U')
#define REPLACE_VERSION_CH ('V')

static struct {
	// used to count uptime
	monotonic_time_t start_time;
#if STATISTICS
	uint total_served;
	uint64_t req_ctx_total_created;
	uint64_t req_ctx_alive_current;
	uint64_t req_ctx_alive_max;
	uint64_t connections_total;
	uint64_t connections_unknown;
	uint64_t connections_debounced;
	uint64_t page_root_total;
	uint64_t page_simple_total;
	uint64_t page_receive_total;
	uint64_t lang_en;
	uint64_t lang_ru;
	uint64_t lang_de;
	uint64_t lang_zh;
	uint64_t lang_uk;
	uint64_t lang_es;
	uint64_t lang_hi;
	uint64_t lang_bn;
	uint64_t lang_pt;
	uint64_t lang_ja;
	uint64_t lang_ar;
	uint64_t lang_kk;
#endif
} statistics;

float app_uptime_hours()
{
	return (float)(monotonic_now_s() - statistics.start_time) / 60.f / 60.f;
}

#if TAILSCALE
/*
 * NOTE: for nginx use:
 * proxy_set_header X-Forwarded-For $remote_addr;
 */
static bool tailscale_forwarded_addr(struct MHD_Connection *conn,
				     struct sockaddr_storage *out)
{
	const char *xff = MHD_lookup_connection_value(conn, MHD_HEADER_KIND,
						      "X-Forwarded-For");
	if (!xff || !*xff)
		return false;

	char buf[INET6_ADDRSTRLEN];
	size_t len = strcspn(xff, ",");
	if (len == 0)
		return false;
	if (len >= sizeof(buf))
		len = sizeof(buf) - 1;
	memcpy(buf, xff, len);
	buf[len] = '\0';

	memset(out, 0, sizeof(*out));

	struct sockaddr_in *v4 = (struct sockaddr_in *)out;
	if (inet_pton(AF_INET, buf, &v4->sin_addr) == 1) {
		v4->sin_family = AF_INET;
		return true;
	}

	struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)out;
	if (inet_pton(AF_INET6, buf, &v6->sin6_addr) == 1) {
		v6->sin6_family = AF_INET6;
		return true;
	}

	return false;
}
#endif

static const struct sockaddr *
connection_peer_addr([[maybe_unused]] struct MHD_Connection *conn,
		     const union MHD_ConnectionInfo *ci,
		     [[maybe_unused]] struct sockaddr_storage *storage,
		     bool *forwarded)
{
	if (forwarded)
		*forwarded = false;
#if TAILSCALE
	if (tailscale_forwarded_addr(conn, storage)) {
		if (forwarded)
			*forwarded = true;
		return (const struct sockaddr *)storage;
	}
#endif
	return ci ? ci->client_addr : NULL;
}

enum URL_PATH {
	URL_PATH_INVALID = -1,
	URL_PATH_ROOT = 0,
	URL_PATH_SIMPLE,
	URL_PATH_RECEIVE,
	URL_PATH_BLOB,
	URL_PATH_STATUS,
	URL_PATH_OTHER,
	URL_PATH_COUNT,
};

enum HTTP_METHOD {
	HTTP_METHOD_GET = 0,
	HTTP_METHOD_POST,
	HTTP_METHOD_OTHER,
	HTTP_METHOD_COUNT,
};

enum HEADER_PROFILE {
	HP_OTHER,
	HP_HTML_VIEWER,
	HP_STATIC_ASSET,
	HP_API_BLOB,
	HP_COUNT
};

#define _CONTENT_TYPE_STRING_MAX_SIZE (38)
#define _CONTENT_TYPE_HTML "text/html; charset=utf-8"
#define _CONTENT_TYPE_CSS "text/css; charset=utf-8"
#define _CONTENT_TYPE_JS "application/javascript; charset=utf-8"
#define _CONTENT_TYPE_PNG "image/png"

/*
 * STATIC ASSETS
 */

typedef struct {
	uint8_t *data;
	size_t size;
	const char content_type[_CONTENT_TYPE_STRING_MAX_SIZE];
} asset_t;

enum assets_id_t {
#if ASSEMBLED_HTML
	ASSET_CLIENT_ASSEMBLED_HTML = 0,
	ASSET_CLIENT_SIMPLE_ASSEMBLED_HTML,
	ASSET_CLIENT_RECEIVE_ASSEMBLED_HTML,
#else
	ASSET_CLIENT_HTML = 0,
	ASSET_CLIENT_SIMPLE_HTML,
	ASSET_CLIENT_RECEIVE_HTML,
	ASSET_CLIENT_CSS,
	ASSET_CLIENT_SIMPLE_CSS,
	ASSET_CLIENT_SHARED_JS,
	ASSET_CLIENT_SEND_JS,
	ASSET_CLIENT_RECEIVE_JS,
	ASSET_CLIENT_JS,
	ASSET_QRCODE_JS,
#endif
	ASSET_ADNIHILUM128_PNG,
	ASSET_OG_IMAGE_PNG,
	ASSETS_COUNT,
};

#if ASSEMBLED_HTML
#define ASSET_CLIENT_HTML (ASSET_CLIENT_ASSEMBLED_HTML)
#define ASSET_CLIENT_SIMPLE_HTML (ASSET_CLIENT_SIMPLE_ASSEMBLED_HTML)
#define ASSET_CLIENT_RECEIVE_HTML (ASSET_CLIENT_RECEIVE_ASSEMBLED_HTML)
#endif

static uint8_t *assets_memory;

static asset_t assets[lang_COUNT][ASSETS_COUNT] = { {
	[ASSET_CLIENT_HTML] = { .content_type = _CONTENT_TYPE_HTML },
	[ASSET_CLIENT_SIMPLE_HTML] = { .content_type = _CONTENT_TYPE_HTML },
	[ASSET_CLIENT_RECEIVE_HTML] = { .content_type = _CONTENT_TYPE_HTML },
#if !ASSEMBLED_HTML
	[ASSET_CLIENT_CSS] = { .content_type = _CONTENT_TYPE_CSS },
	[ASSET_CLIENT_SIMPLE_CSS] = { .content_type = _CONTENT_TYPE_CSS },
	[ASSET_CLIENT_SHARED_JS] = { .content_type = _CONTENT_TYPE_JS },
	[ASSET_CLIENT_SEND_JS] = { .content_type = _CONTENT_TYPE_JS },
	[ASSET_CLIENT_RECEIVE_JS] = { .content_type = _CONTENT_TYPE_JS },
	[ASSET_CLIENT_JS] = { .content_type = _CONTENT_TYPE_JS },
	[ASSET_QRCODE_JS] = { .content_type = _CONTENT_TYPE_JS },
#endif
	[ASSET_ADNIHILUM128_PNG] = { .content_type = _CONTENT_TYPE_PNG },
	[ASSET_OG_IMAGE_PNG] = { .content_type = _CONTENT_TYPE_PNG },
} };

static const char *asset_file_paths[ASSETS_COUNT] = {
#if ASSEMBLED_HTML
	[ASSET_CLIENT_ASSEMBLED_HTML] = "assets/client_assembled.html",
	[ASSET_CLIENT_SIMPLE_ASSEMBLED_HTML] =
		"assets/client-simple_assembled.html",
	[ASSET_CLIENT_RECEIVE_ASSEMBLED_HTML] =
		"assets/client-receive_assembled.html",
#else
	[ASSET_CLIENT_HTML] = "assets/client.html",
	[ASSET_CLIENT_SIMPLE_HTML] = "assets/client-simple.html",
	[ASSET_CLIENT_RECEIVE_HTML] = "assets/client-receive.html",
	[ASSET_CLIENT_CSS] = "assets/client.css",
	[ASSET_CLIENT_SIMPLE_CSS] = "assets/client-simple.css",
#if JS_MINIFY
	[ASSET_CLIENT_SHARED_JS] = "assets/client-shared.min.js",
	[ASSET_CLIENT_SEND_JS] = "assets/client-send.min.js",
	[ASSET_CLIENT_RECEIVE_JS] = "assets/client-receive.min.js",
	[ASSET_CLIENT_JS] = "assets/client.min.js",
	[ASSET_QRCODE_JS] = "assets/qrcode.min.js",
#else
	[ASSET_CLIENT_SHARED_JS] = "assets/client-shared.js",
	[ASSET_CLIENT_SEND_JS] = "assets/client-send.js",
	[ASSET_CLIENT_RECEIVE_JS] = "assets/client-receive.js",
	[ASSET_CLIENT_JS] = "assets/client.js",
	[ASSET_QRCODE_JS] = "assets/qrcode.js",
#endif // JS_MINIFY
#endif // ASSEMBLED_HTML
	[ASSET_ADNIHILUM128_PNG] = "assets/adnihilum128.png",
	[ASSET_OG_IMAGE_PNG] = "assets/og-image.png",
};

#define ASSET_PATH_STRING_MAX_SIZE 32
static const char asset_paths[ASSETS_COUNT][ASSET_PATH_STRING_MAX_SIZE] = {
	[ASSET_CLIENT_HTML] = "/",
	[ASSET_CLIENT_SIMPLE_HTML] = "/simple",
	[ASSET_CLIENT_RECEIVE_HTML] = "/receive",
#if !ASSEMBLED_HTML
	[ASSET_CLIENT_CSS] = "/client.css",
	[ASSET_CLIENT_SIMPLE_CSS] = "/client-simple.css",
	[ASSET_CLIENT_SHARED_JS] = "/client-shared.js",
	[ASSET_CLIENT_SEND_JS] = "/client-send.js",
	[ASSET_CLIENT_RECEIVE_JS] = "/client-receive.js",
	[ASSET_CLIENT_JS] = "/client.js",
	[ASSET_QRCODE_JS] = "/qrcode.js",
#endif
	[ASSET_ADNIHILUM128_PNG] = "/adnihilum128.png",
	[ASSET_OG_IMAGE_PNG] = "/og-image.png",
};

/*
 * In case of errors server will not start, thus we do not care of closing fds — OS will do it automatically
 */
ssize_t open_file_and_get_size(const char *file_path, int *fd_out)
{
	int fd = open(file_path, O_RDONLY);
	if (fd < 0) {
		LOGE("Failed to open file %s", file_path);
		return -1;
	}
	*fd_out = fd;
	struct stat statbuf = { 0 };
	if (fstat(fd, &statbuf) < 0) {
		LOGE("Failed to get the size of file %s", file_path);
		return -1;
	}
	if (!S_ISREG(statbuf.st_mode)) {
		LOGE("%s is not a regular file", file_path);
		return -1;
	}
	ssize_t file_size = statbuf.st_size;
	if (file_size <= 0) {
		LOGE("Unacceptable size of file %s (%ld bytes)", file_path,
		     file_size);
		return -1;
	}
	return file_size;
}

bool read_and_close_file(int fd, uint8_t *out, ssize_t size)
{
	for (ssize_t offset = 0; offset < size;) {
		ssize_t bytes_read = read(fd, out + offset, size - offset);
		if (0 == bytes_read) {
			LOGE("File is shorter than expected (%ld vs %ld)",
			     offset, size);
			return false;
		}
		if (-1 == bytes_read) {
			LOGE("Error while reading %s", strerror(errno));
			return false;
		}
		offset += bytes_read;
	}
	close(fd);
	return true;
}

blk_size_t get_translated_file_size(uint8_t *file_data, blk_size_t file_size,
				    const TranslationEntry *entries,
				    int entries_size)
{
	constexpr uint8_t TR_KEY_MARKER = '@';
	blk_size_t ret = file_size;
	for (auto ptr = file_data; ptr < file_data + file_size; ++ptr) {
		if (*ptr == TR_KEY_MARKER) {
			for (auto entry = entries;
			     entry < entries + entries_size; ++entry) {
				if (0 == memcmp(ptr, entry->key.data,
						entry->key.size)) {
					ret -= entry->key.size;
					ret += entry->value.size;
					ptr += entry->key.size;
					break;
				}
			}
		}
	}
	return ret;
}

blk_size_t translate_file(uint8_t *file_data, blk_size_t file_size,
			  const TranslationEntry *entries, int entries_size,
			  uint8_t *out_ptr)
{
	constexpr uint8_t TR_KEY_MARKER = '@';
	blk_size_t ret = file_size;
	for (auto in_ptr = file_data; in_ptr < file_data + file_size;
	     ++in_ptr) {
		if (*in_ptr == TR_KEY_MARKER) {
			for (auto entry = entries;
			     entry < entries + entries_size; ++entry) {
				if (0 == memcmp(in_ptr, entry->key.data,
						entry->key.size)) {
					in_ptr += entry->key.size;
					memcpy(out_ptr, entry->value.data,
					       entry->value.size);
					ret -= entry->key.size;
					ret += entry->value.size;
					out_ptr += entry->value.size;
					LOGD("%s -> %s\n", entry->key.data,
					     entry->value.data);
					break;
				}
				// LOG("%.*s", (int)entry->key.size, in_ptr);
			}
		}
		*out_ptr = *in_ptr;
		++out_ptr;
	}
	return ret;
}

/*
 * In case of errors server will not start, thus we do not care of closing fds — OS will do it automatically
 */
bool assets_load()
{
	int file_descriptors[ASSETS_COUNT] = {};
	ssize_t asset_sizes[ASSETS_COUNT] = {}, assets_size_total = 0;
	// open assets and calculate size
	for (size_t i = 0; i < ASSETS_COUNT; ++i) {
		ssize_t asset_size = open_file_and_get_size(
			asset_file_paths[i], &file_descriptors[i]);
		if (asset_size < 0) {
			return false;
		}
		asset_sizes[i] = asset_size;
		assets_size_total += asset_size;
	}

	// allocate memory
	assets_memory = (uint8_t *)malloc(assets_size_total);
	if (!assets_memory) {
		LOGE("Failed to allocate %zu bytes", assets_size_total);
		return false;
	}

	// read files
	uint8_t *current_ptr = assets_memory;
	for (size_t i = 0; i < ASSETS_COUNT; ++i) {
		size_t asset_size = asset_sizes[i];

		if (!read_and_close_file(file_descriptors[i], current_ptr,
					 asset_size)) {
			LOGE("Failed to read file %s", asset_file_paths[i]);
			return false;
		}

		assets[0][i].data = current_ptr;
		assets[0][i].size = asset_size;
		current_ptr += asset_size;
	}
	LOG("%u static assets loaded for paths:", ASSETS_COUNT);
	for (size_t i = 0; i < ASSETS_COUNT; ++i) {
		LOG("%s", asset_paths[i]);
		LOGD("%s\t%.1fKiB\n", asset_file_paths[i],
		     (float)assets[0][i].size / 1024.f);
	}
	LOGD("total size %zu bytes\n", assets_size_total);
	return true;
}

bool translate_assets()
{
	size_t translated_assets_memory_size = 0;
	for (Lang i = 0; i < lang_COUNT; ++i) {
		for (size_t j = 0; j < ASSETS_COUNT; ++j) {
			// NOTE: we are touching only first language
			auto asset = &assets[0][j];
			auto translated_size = get_translated_file_size(
				asset->data, asset->size, translations[i],
				translation_COUNT);
			translated_assets_memory_size += translated_size;
		}
	}

	uint8_t *translated_assets_memory =
		malloc(translated_assets_memory_size);
	if (!translated_assets_memory) {
		return false;
	}
	uint8_t *data_ptr = translated_assets_memory;

	for (Lang i = 0; i < lang_COUNT; ++i) {
		for (size_t j = 0; j < ASSETS_COUNT; ++j) {
			auto asset = &assets[i][j];
			auto translated_size = translate_file(
				asset->data, asset->size, translations[i],
				translation_COUNT, data_ptr);
			asset->data = data_ptr;
			asset->size = translated_size;
			data_ptr += translated_size;
		}
	}

	free(assets_memory);
	assets_memory = translated_assets_memory;
	return true;
}

bool asset_find(Lang language, const char *url, asset_t **asset)
{
	for (size_t i = 0; i < ASSETS_COUNT; ++i) {
		if (0 ==
		    strncmp(url, asset_paths[i], ASSET_PATH_STRING_MAX_SIZE)) {
			*asset = &assets[language][i];
			return true;
		}
	}
	*asset = NULL;
	return false;
}

static uint8_t *tls_key_and_cert_memory;
static size_t tls_key_and_cert_memory_size;
static uint8_t *tls_cert, *tls_key;
void tls_data_zero()
{
	if (!tls_key_and_cert_memory)
		return;
	secure_zero(tls_key_and_cert_memory, tls_key_and_cert_memory_size);
}

/*
 * TLS helpers
 * In case of errors server will not start, thus we do not care of closing fds — OS will do it automatically
  */
bool tls_data_load(const char *cert_path, const char *key_path)
{
	int cert_file = -1;
	int key_file = -1;

	ssize_t cert_size = open_file_and_get_size(cert_path, &cert_file);
	if (cert_size < 0) {
		return false;
	}

	ssize_t key_size = open_file_and_get_size(key_path, &key_file);
	if (key_size < 0) {
		return false;
	}

	tls_key_and_cert_memory_size = cert_size + key_size + 2; // 2 for \0
	tls_key_and_cert_memory =
		(uint8_t *)malloc(tls_key_and_cert_memory_size);
	if (!tls_key_and_cert_memory) {
		LOGE("Failed to allocate %zu bytes for certificate the and the key",
		     tls_key_and_cert_memory_size);
	}
	tls_key = tls_key_and_cert_memory;
	tls_cert = tls_key_and_cert_memory + key_size + 1;

	if (!read_and_close_file(cert_file, tls_cert, cert_size)) {
		LOGE("Error while reading %s", cert_path);
		return false;
	}
	tls_cert[cert_size] = '\0';

	if (!read_and_close_file(key_file, tls_key, key_size)) {
		LOGE("Error while reading %s", cert_path);
		return false;
	}
	tls_key[key_size] = '\0';

	return true;
}

static bool all16_eq_byte_scalar(const uint8_t *data, size_t remaining,
				 uint8_t ch)
{
	if (remaining < REPLACE_SIZE)
		return false;
	for (size_t i = 0; i < REPLACE_SIZE; ++i) {
		if (data[i] != ch)
			return false;
	}
	return true;
}

static bool all16_eq_byte(const uint8_t *data, size_t remaining, uint8_t ch)
{
	if (remaining < REPLACE_SIZE)
		return false;
#if SIMD_X86
	if (remaining >= 16) {
		__m128i v = _mm_loadu_si128((const __m128i *)data);
		__m128i c = _mm_set1_epi8((char)ch);
		__m128i eq = _mm_cmpeq_epi8(v, c);
		unsigned int mask = (unsigned int)_mm_movemask_epi8(eq);
		const unsigned int full = (REPLACE_SIZE == 32) ?
						  0xFFFFFFFFu :
						  ((1u << REPLACE_SIZE) - 1u);
		return (mask & full) == full;
	}
#elif SIMD_ARM
	if (remaining >= 16) {
		uint8x16_t v = vld1q_u8(data);
		uint8x16_t c = vdupq_n_u8(ch);
		uint8x16_t eq = vceqq_u8(v, c);
		uint8_t mask[16];
		vst1q_u8(mask, eq);
		for (size_t i = 0; i < REPLACE_SIZE; ++i) {
			if (mask[i] != 0xFF)
				return false;
		}
		return true;
	}
#endif
	return all16_eq_byte_scalar(data, remaining, ch);
}

static char *html_uptime_ptr[lang_COUNT], *html_version_ptr[lang_COUNT];

static uint8_t *find_16_scalar(const uint8_t *data, size_t size, uint8_t ch)
{
	if (size < REPLACE_SIZE)
		return NULL;
	for (size_t i = 0; i <= size - REPLACE_SIZE; ++i) {
		if (data[i] == ch &&
		    all16_eq_byte_scalar(data + i, size - i, ch))
			return (uint8_t *)(data + i);
	}
	return NULL;
}

static uint8_t *find_16(const uint8_t *data, size_t size, const char ch)
{
	// although it is five times faster, we are talking
	// about few microseconds, twice for the lifetime
	[[maybe_unused]] const uint8_t *end = data + size;
#if SIMD_X86 && defined(__AVX2__)
	__m256i target = _mm256_set1_epi8(ch);
	while ((size_t)(end - data) >= 32) {
		__m256i v = _mm256_loadu_si256((const __m256i *)data);
		__m256i eq = _mm256_cmpeq_epi8(v, target);
		if (!_mm256_testz_si256(eq, eq)) {
			uint8_t mask[32];
			_mm256_storeu_si256((__m256i *)mask, eq);
			for (size_t i = 0; i < 32; ++i) {
				size_t remaining = (size_t)(end - (data + i));
				if (mask[i] == 0xFF &&
				    all16_eq_byte(data + i, remaining,
						  (uint8_t)ch))
					return (uint8_t *)(data + i);
			}
		}
		data += 32;
	}
	return find_16_scalar(data, (size_t)(end - data), (uint8_t)ch);
#elif SIMD_ARM
	uint8x16_t target = vdupq_n_u8((uint8_t)ch);
	while ((size_t)(end - data) >= 16) {
		uint8x16_t v = vld1q_u8(data);
		uint8x16_t eq = vceqq_u8(v, target);
		uint8_t mask[16];
		vst1q_u8(mask, eq);
		for (size_t i = 0; i < 16; ++i) {
			size_t remaining = (size_t)(end - (data + i));
			if (mask[i] == 0xFF &&
			    all16_eq_byte(data + i, remaining, (uint8_t)ch))
				return (uint8_t *)(data + i);
		}
		data += 16;
	}
	return find_16_scalar(data, (size_t)(end - data), (uint8_t)ch);
#else
	return find_16_scalar(data, size, (uint8_t)ch);
#endif
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverride-init"
static const int HEXVAL[256] = {
	/* default -1 (0xFF) -> we’ll treat high bit as “invalid” */
	[0 ... 255] = (signed char)0x80,
	['0'] = 0,
	['1'] = 1,
	['2'] = 2,
	['3'] = 3,
	['4'] = 4,
	['5'] = 5,
	['6'] = 6,
	['7'] = 7,
	['8'] = 8,
	['9'] = 9,
	['A'] = 10,
	['B'] = 11,
	['C'] = 12,
	['D'] = 13,
	['E'] = 14,
	['F'] = 15,
	['a'] = 10,
	['b'] = 11,
	['c'] = 12,
	['d'] = 13,
	['e'] = 14,
	['f'] = 15
};
#pragma GCC diagnostic pop

bool id_hex_to_bytes(const char *restrict in, uint8_t *restrict out)
{
	const unsigned char *s = (const unsigned char *)in;
	size_t o = 0;
	for (size_t i = 0; i < ID_LENGTH; i += 2) {
		unsigned a = (unsigned)HEXVAL[s[i + 0]];
		unsigned b = (unsigned)HEXVAL[s[i + 1]];
		if ((a | b) & 0x80)
			return false;
		out[o++] = (unsigned char)((a << 4) | b);
	}
	return true;
}

static bool parse_content_length(const char *s, size_t *out)
{
	size_t value = 0;

	if (!*s) {
		return false;
	}

	for (; *s; ++s) {
		unsigned char c = (unsigned char)*s;

		if (c < '0' || c > '9') {
			return false;
		}

		size_t digit = c - '0';

		if (value > (SIZE_MAX - digit) / 10) {
			return false;
		}

		value = value * 10 + digit;
	}

	*out = value;
	return true;
}

// ---------------- HTTP helpers ----------------
// Helper to centralize queueing logic and Content-Type headers.
static enum MHD_Result send_response(struct MHD_Connection *c, unsigned code,
				     const void *data, size_t len,
				     const char *content_type,
				     enum MHD_ResponseMemoryMode mode,
				     enum HEADER_PROFILE header_profile)
{
	LOGD("responding %zu bytes of %s\n", len,
	     content_type ? content_type : "~");
	struct MHD_Response *resp =
		MHD_create_response_from_buffer(len, (void *)data, mode);
	if (!resp)
		return MHD_NO;
	MHD_add_response_header(resp, "X-Content-Type-Options", "nosniff");
	if (content_type)
		MHD_add_response_header(resp, "Content-Type", content_type);
	// TODO: think about moving headers to the nginx side
	MHD_add_response_header(resp, "Strict-Transport-Security",
				"max-age=31536000");

	switch (header_profile) {
	case HP_HTML_VIEWER:
		MHD_add_response_header(resp, "Referrer-Policy", "no-referrer");
		MHD_add_response_header(resp, "X-Frame-Options", "DENY");
#if ASSEMBLED_HTML
		MHD_add_response_header(
			resp, "Content-Security-Policy",
			"default-src 'self'; "
			"script-src 'self' " ADN_CSP_SCRIPT_HASHES "; "
			"style-src 'self' " ADN_CSP_STYLE_HASHES "; "
			"img-src 'self' data:; "
			"connect-src 'self'; "
			"object-src 'none'; "
			"base-uri 'none'; "
			"frame-ancestors 'none'; "
			"form-action 'self'");
#else
		MHD_add_response_header(resp, "Content-Security-Policy",
					"default-src 'self'; "
					"script-src 'self'; "
					"style-src 'self'; "
					"img-src 'self' data:; "
					"connect-src 'self'; "
					"object-src 'none'; "
					"base-uri 'none'; "
					"frame-ancestors 'none'; "
					"form-action 'self'");
#endif
		MHD_add_response_header(resp, "Cross-Origin-Opener-Policy",
					"same-origin");
		MHD_add_response_header(resp, "Cross-Origin-Resource-Policy",
					"same-site");

		break;
	case HP_STATIC_ASSET:
		MHD_add_response_header(resp, "Referrer-Policy", "no-referrer");
		MHD_add_response_header(resp, "X-Frame-Options", "DENY");
		MHD_add_response_header(resp, "Cross-Origin-Opener-Policy",
					"same-origin");
		break;
	case HP_OTHER:
	case HP_API_BLOB:
		MHD_add_response_header(resp, "Cache-Control", "no-store");
		MHD_add_response_header(resp, "Referrer-Policy", "no-referrer");
		{
			const char *origin = MHD_lookup_connection_value(
				c, MHD_HEADER_KIND, "Origin");
			if (origin && 0 == memcmp(origin, "null", 5)) {
				MHD_add_response_header(
					resp, "Access-Control-Allow-Origin",
					"null");
				MHD_add_response_header(resp, "Vary", "Origin");
			}
		}
		MHD_add_response_header(resp, "Cross-Origin-Resource-Policy",
					"same-origin");
		break;
	default:
		unreachable();
		break;
	}

	enum MHD_Result res = MHD_queue_response(c, code, resp);
	MHD_destroy_response(resp);
	return res;
}

// Emit plain text; convenience wrapper around send_response.
static enum MHD_Result send_text(struct MHD_Connection *c, unsigned code,
				 const char *s)
{
	return send_response(c, code, s, strlen(s), "text/plain; charset=utf-8",
			     MHD_RESPMEM_MUST_COPY, HP_OTHER);
}

enum DEFERRED_ERROR_CODE {
	DEFERRED_ERROR_CODE_NO_ERROR = 0,
	DEFERRED_ERROR_CODE_OOM,
	DEFERRED_ERROR_CODE_DUP,
	DEFERRED_ERROR_CODE_COUNT,
};

static struct {
	uint32_t response_code;
	const char *response_msg;
} deferred_error_responses[DEFERRED_ERROR_CODE_COUNT] = {
	[DEFERRED_ERROR_CODE_OOM] = { MHD_HTTP_INTERNAL_SERVER_ERROR, "OOM!" },
	[DEFERRED_ERROR_CODE_DUP] = { MHD_HTTP_BAD_REQUEST, "Duplicate!" },
};

typedef struct req_ctx_t {
	blk_t post_body; // allocation that receives an in-flight POST body
	blk_t blob_send; // blob fetched for GET replies; freed after send
	blk_size_t expected; // advertised Content-Length for the current POST
	blk_size_t read; // bytes already written into post_body->data
	/*
	 * blob identifier associated with this request
     * for GET means actual htable key, for POST — keyed blob id, which we use to generate actual htable key
     */
	htable_key_t id_from_url;
	htable_key_t generated_id; // htable key, generated from blob keyed id
	bool is_have_keyed_id; // guards POST request against mid-stream ID changes
	// NOTE: because we cannot form a response too early, we need to have an error state
	// see handling of POST /blob/*
	uint8_t deferred_error;
	monotonic_time_t
		upload_deadline; // deadline to finish uploading; set on first chunk
#if DEBOUNCER
	bool rate_checked; // ensures we only rate-limit once per connection
#endif
} req_ctx_t;

#include "ctxalloc.h"

static ctxalloc_t *req_ctxalloc;

// Main application handler invoked by libmicrohttpd for each HTTP exchange.
// Handles rate limiting, static asset serving, blob POST/GET, and health
// checks.
static enum MHD_Result ahc(void *cls, struct MHD_Connection *conn,
			   const char *url_path_str, const char *http_method_str,
			   const char *ver, const char *upload_data,
			   size_t *upload_data_size, void **con_cls)
{
	(void)cls;
	(void)ver;
#ifdef TRACY_ENABLE
	static _Thread_local bool tracy_named = false;
	if (!tracy_named) {
		TracyCSetThreadName("http-handler");
		tracy_named = true;
	}
	TracyCZoneN(ahc_zone, "ahc", 1);
#define AHC_RETURN(value)                \
	{                                \
		TracyCZoneEnd(ahc_zone); \
		return (value);          \
	}
#else
#define AHC_RETURN(value) return (value)
#endif
// NOTE: to drop the connection use AHC_RETURN(MHD_NO)
#define AHC_POST_DEFER_ERROR(error_code)            \
	{                                           \
		ctx->deferred_error = (error_code); \
		*upload_data_size = 0;              \
		AHC_RETURN(MHD_YES);                \
	}

	const union MHD_ConnectionInfo *ci = MHD_get_connection_info(
		conn, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
#ifdef DEBUG
	LOGD("====== REQ %s ======\n", now_local_iso8601());
	LOGD("%s %s %s\n", http_method_str, url_path_str, ver);

	MHD_get_connection_values(conn, MHD_COOKIE_KIND, &log_cookie_cb, NULL);
	MHD_get_connection_values(conn, MHD_GET_ARGUMENT_KIND, &log_query_cb,
				  NULL);

	const char *ctype = MHD_lookup_connection_value(
		conn, MHD_HEADER_KIND, MHD_HTTP_HEADER_CONTENT_TYPE);
	const char *clen = MHD_lookup_connection_value(
		conn, MHD_HEADER_KIND, MHD_HTTP_HEADER_CONTENT_LENGTH);
	if (ctype) {
		LOGD("-- Body plan -- Content-Type: %s | Content-Length: %s\n",
		     ctype, clen ? clen : "(unknown)");
	}
#endif
	// First call: allocate per-request ctx
	struct req_ctx_t *ctx = *con_cls;
	bool new_ctx = false;
	if (!ctx) {
#ifdef TRACY_ENABLE
		TracyCZoneN(req_ctx_alloc_zone, "req_ctx_alloc", 1);
#endif
		ctx = ctxa_alloc(req_ctxalloc);
#ifdef TRACY_ENABLE
		TracyCZoneEnd(req_ctx_alloc_zone);
#endif
		if (!ctx)
			AHC_RETURN(MHD_NO);
#if STATISTICS
		statistics.req_ctx_total_created += 1;
		statistics.req_ctx_alive_current += 1;
		if (statistics.req_ctx_alive_current >
		    statistics.req_ctx_alive_max) {
			statistics.req_ctx_alive_max =
				statistics.req_ctx_alive_current;
		}
#endif
		*con_cls = ctx;
		new_ctx = true;
	}

	struct sockaddr_storage peer_storage;
#if STATISTICS
	bool forwarded = false;
#endif
	const struct sockaddr *peer = connection_peer_addr(conn, ci,
							   &peer_storage,
#if STATISTICS
							   &forwarded
#else
							   NULL
#endif
	);

	Lang language = lang_en;
	{ // parsing language header
		const char *language_header = MHD_lookup_connection_value(
			conn, MHD_HEADER_KIND, "Accept-Language");
		if (language_header) {
			LOGD("Accept-Language: %s\n", language_header);
			if (language_header[0] != '\0' &&
			    language_header[1] != '\0') {
				// we have 2 symbols
				language = lang_from_str(language_header);
			}
			// language = lang_ru;
		} else {
			LOGD("no language header\n");
		}
	}

	enum HTTP_METHOD http_method = HTTP_METHOD_OTHER;
	{ // parsing http method
		switch (http_method_str[0]) {
		case 'G':
			if (http_method_str[1] == 'E' && http_method_str[2] == 'T' &&
			    http_method_str[3] == '\0')
				http_method = HTTP_METHOD_GET;
			break;
		case 'P':
			if (http_method_str[1] == 'O' && http_method_str[2] == 'S' &&
			    http_method_str[3] == 'T' && http_method_str[4] == '\0')
				http_method = HTTP_METHOD_POST;
			break;
		}
	}

	enum URL_PATH url_path = URL_PATH_INVALID;
	// parsing url path
	if (*url_path_str == '/') {
		url_path = URL_PATH_OTHER;
		switch (url_path_str[1]) {
		case '\0':
			url_path = URL_PATH_ROOT;
			break;
		case 's':
			if (url_path_str[2] == 'i' && url_path_str[3] == 'm' &&
			    url_path_str[4] == 'p' && url_path_str[5] == 'l' &&
			    url_path_str[6] == 'e' && url_path_str[7] == '\0') {
				url_path = URL_PATH_SIMPLE;
			} else if (url_path_str[2] == 't' && url_path_str[3] == 'a' &&
				   url_path_str[4] == 't' && url_path_str[5] == 'u' &&
				   url_path_str[6] == 's' && url_path_str[7] == '\0') {
				url_path = URL_PATH_STATUS;
			}
			break;
		case 'r':
			if (url_path_str[2] == 'e' && url_path_str[3] == 'c' &&
			    url_path_str[4] == 'e' && url_path_str[5] == 'i' &&
			    url_path_str[6] == 'v' && url_path_str[7] == 'e' &&
			    url_path_str[8] == '\0') {
				url_path = URL_PATH_RECEIVE;
			}
			break;
		case 'b':
			if (url_path_str[2] == 'l' && url_path_str[3] == 'o' &&
			    url_path_str[4] == 'b' && url_path_str[5] == '/') {
				url_path = URL_PATH_BLOB;
			}
			break;
		}
	}

	bool is_html_requested = HTTP_METHOD_GET == http_method &&
				 (URL_PATH_ROOT == url_path ||
				  URL_PATH_SIMPLE == url_path ||
				  URL_PATH_RECEIVE == url_path);

	// TODO: set for HTMLs above, while path checking
	// or even merge path checking and asset finding in one function
	asset_t *asset = NULL;
	// any of static assets, including client htmls
	bool is_get_path_static_asset = false;
	if (HTTP_METHOD_GET == http_method) {
		is_get_path_static_asset =
			asset_find(language, url_path_str, &asset);
	}

#if STATISTICS
	if (new_ctx) {
		statistics.connections_total += 1;
		if (!peer)
			statistics.connections_unknown += 1;
	}
#endif

#if DEBOUNCER
	// Per-IP debounce
	if (!ctx->rate_checked) {
		ctx->rate_checked = true;
		bool should_limit = !is_get_path_static_asset;
		if (should_limit && !debouncer_allow_addr(peer)) {
			LOGD("Request debounced (429 Too Many Requests).\n");
#if STATISTICS
			statistics.connections_debounced += 1;
#endif
			AHC_RETURN(send_text(conn, MHD_HTTP_TOO_MANY_REQUESTS,
					     "Too Many Requests"));
		}
	}
#endif

	if (new_ctx)
		AHC_RETURN(MHD_YES);

	if (URL_PATH_BLOB == url_path &&
	    ID_LENGTH == strnlen(url_path_str + 6, 1 + ID_LENGTH)) {
		// path is '/blob/*'
		htable_key_t id_from_url;
		if (!id_hex_to_bytes(url_path_str + 6, id_from_url.bytes) ||
		    (!id_from_url.h && !id_from_url.l)) {
			LOGD("%s Bad or Null id!\n", url_path_str);
			AHC_RETURN(MHD_NO);
		}
		if (HTTP_METHOD_GET == http_method) {
			// GET /blob/*
			blk_t blob = storage_blob_get(id_from_url);
			if (!blob.size) {
				LOGD("%s Not found!\n", url_path_str);
				AHC_RETURN(send_text(conn, MHD_HTTP_NOT_FOUND,
						     "Not Found"));
			}
			ctx->blob_send = blob;
			AHC_RETURN(send_response(
				conn, MHD_HTTP_OK, blob.data, blob.size,
				"application/octet-stream",
				MHD_RESPMEM_PERSISTENT, HP_API_BLOB));
		} else if (HTTP_METHOD_POST == http_method) {
			// POST /blob/*
			// NOTE: AHC_POST_DEFER_ERROR is used to response with an error, direct AHC_RETURN will cause a response fail:
			/* https://libmicrohttpd.gnu.narkive.com/NXKkd49x/mhd-queue-response-failing
			 * Yes, the access handler being called 3+ times is normal for an upload/POST:
			 *
			 * 1st time, you have the chance to override 100 CONTINUE (i.e. with a
			 * 40x-message to prevent the browser from doing an upload at all). So here
			 * queueing a reply is OK, but it will prevent the upload.
			 *
			 * 2nd-N-1th time, you get the upload data (in fact, the upload data may be
			 * given to you many times, so this can be called repeatedly with more
			 * data, depending on the upload size). Queueing here is NOT ok,
			 * upload-size is non-zero.
			 *
			 * N-th time (often 3rd for small data), you are supposed to generate the
			 * 'normal' response to the browser, that the upload is done is indicated
			 * by upload-size being (again) zero.
			 *
			 * As I said, slightly goofy API (and pretty much the only thing I'd likely
			 * do differently if backwards-compatibility didn't matter, but it is not
			 * so bad that I'd break compatibility to fix it).
			 */
			if (!ctx->is_have_keyed_id) {
				ctx->id_from_url.h = id_from_url.h;
				ctx->id_from_url.l = id_from_url.l;
				{ // generating actual blob ID
					ctx->generated_id.h = id_from_url.h;
					/*
					 * first 64 bits are the same: client would check those
					 * but last 64 bits are filled randomly
					 * to prevent attacs on our hash table;
					 */
					arc4random_buf(
						&ctx->generated_id.l,
						sizeof(ctx->generated_id.l));
				}
				ctx->is_have_keyed_id = true;
			} else if (ctx->id_from_url.h != id_from_url.h ||
				   ctx->id_from_url.l != id_from_url.l) {
				LOGD("%s request was initially for another ID!\n",
				     url_path_str);
				AHC_RETURN(MHD_NO);
			}

			// if we have something to read
			if (*upload_data_size) {
				// if an error is set, skipping data chunks to properly queue the response
				if (ctx->deferred_error != 0) {
					*upload_data_size = 0;
					AHC_RETURN(MHD_YES);
				}

				// get the blob size via header
				if (0 == ctx->expected) {
					// NOTE: we require Content-Length header
					const char *content_length_str =
						MHD_lookup_connection_value(
							conn, MHD_HEADER_KIND,
							"Content-Length");
					if (!content_length_str) {
						LOGD("%s no content header!\n",
						     url_path_str);
						AHC_RETURN(MHD_NO);
					}
					size_t content_length = 0;
					if (!parse_content_length(
						    content_length_str,
						    &content_length)) {
						LOGD("%s invalid content header!\n",
						     url_path_str);
						AHC_RETURN(MHD_NO);
					}

					// is size ok?
					bool is_too_large = content_length >
							    BLOB_SIZE_MAX;
					bool is_too_small = content_length <
							    BLOB_SIZE_MIN;

					if (is_too_large || is_too_small) {
						LOGD("%s the blob is %s (%.2f)KiB!\n",
						     url_path_str,
						     is_too_large ?
							     "too large" :
							     "too small",
						     (double)content_length /
							     1024.0);
						AHC_RETURN(MHD_NO);
					}
					ctx->expected = content_length;
				}

				size_t incoming = *upload_data_size;
				LOGD("content lenght %llu, already read %llu"
				     "\nincoming data: %zu(%.2fKiB)\n",
				     (unsigned long long)ctx->expected,
				     (unsigned long long)ctx->read, incoming,
				     (double)incoming / 1024.0);

				if (0 == ctx->upload_deadline) {
					ctx->upload_deadline =
						monotonic_now_s() +
						UPLOAD_DEADLINE_S;
				} else if (monotonic_now_s() >=
					   ctx->upload_deadline) {
					LOGD("%s connection is too slow, closing it!\n",
					     url_path_str);
					AHC_RETURN(MHD_NO);
				}

				if (!ctx->post_body.size) {
					// storage CREATE
					if (storage_blob_is_already_taken(
						    ctx->generated_id)) {
						LOGD("%s trying to put a duplicate!\n",
						     url_path_str);
						AHC_POST_DEFER_ERROR(
							DEFERRED_ERROR_CODE_DUP);
					}
					ctx->post_body = storage_blob_create(
						ctx->generated_id,
						ctx->expected);
					if (!ctx->post_body.size) {
						LOGD("%s cannot get the chunk for the blob!\n",
						     url_path_str);
						AHC_POST_DEFER_ERROR(
							DEFERRED_ERROR_CODE_OOM);
					}
				}
				if (ctx->read + incoming > ctx->expected) {
					LOGD("%s payload overflow: read=%llu incoming=%zu size=%llu\n",
					     url_path_str,
					     (unsigned long long)ctx->read,
					     incoming,
					     (unsigned long long)
						     ctx->post_body.size);
					AHC_RETURN(MHD_NO);
				}
				memcpy(ctx->post_body.data + ctx->read,
				       upload_data, incoming);
				*upload_data_size = 0;
				ctx->read += incoming;
				AHC_RETURN(MHD_YES);
			}
			// and when it is nothing to read
			else {
				// deferred errors
				if (DEFERRED_ERROR_CODE_NO_ERROR !=
				    ctx->deferred_error) {
					auto response_code =
						deferred_error_responses
							[ctx->deferred_error]
								.response_code;
					auto response_msg =
						deferred_error_responses
							[ctx->deferred_error]
								.response_msg;

					LOGD("%s sending the error response: %u %s\n",
					     url_path_str, response_code,
					     response_msg);
					AHC_RETURN(send_text(conn,
							     response_code,
							     response_msg));
				}
				// incomplete payload
				if (!ctx->post_body.size ||
				    ctx->read != ctx->expected) {
					LOGD("%s bad blob!\n", url_path_str);
					AHC_RETURN(send_text(
						conn, MHD_HTTP_BAD_REQUEST,
						"Bad blob"));
				}

				// commit
				monotonic_time_t valid_until =
					monotonic_now_s() + BLOB_TTL_S;
				if (!storage_blob_publish(ctx->generated_id,
							  valid_until)) {
					AHC_RETURN(send_text(
						conn,
						MHD_HTTP_INTERNAL_SERVER_ERROR,
						"Internal error, cannot publish the blob"));
				}
#if STATISTICS
				statistics.total_served += 1;
#endif
				// blob is commited, forbid aborting it in req_done
				ctx->post_body = (blk_t){ 0 };
				// everything ok
				// sending back generated blob ID
				AHC_RETURN(send_response(
					conn, MHD_HTTP_OK, &ctx->generated_id,
					sizeof(ctx->generated_id),
					"application/octet-stream",
					MHD_RESPMEM_MUST_COPY, HP_API_BLOB));
			}
		}
	} else {
		// NOTE url path is NOT /blob/*
		if (*upload_data_size) {
			LOGD("%s requested, but contains body, closing the connection\n",
			     url_path_str);
			AHC_RETURN(MHD_NO);
		} else {
			LOGD("%s requested…\n", url_path_str);
		}
		if (is_get_path_static_asset) {
#if STATISTICS
			if (is_html_requested) {
				switch (url_path) {
				case URL_PATH_ROOT:
					statistics.page_root_total += 1;
					*(&(statistics.lang_en) + language) +=
						1; // TODO: rewrite to switch
					break;
				case URL_PATH_SIMPLE:
					statistics.page_simple_total += 1;
					*(&(statistics.lang_en) + language) +=
						1; // TODO: rewrite to switch
					break;
				case URL_PATH_RECEIVE:
					statistics.page_receive_total += 1;
					*(&(statistics.lang_en) + language) +=
						1; // TODO: rewrite to switch
					break;
				default:
					break;
				}
			}
#endif
			if (URL_PATH_ROOT == url_path) {
				// NOTE: be careful
				snprintf(html_uptime_ptr[language],
					 REPLACE_SIZE, "%-14.1fH",
					 app_uptime_hours());
				html_uptime_ptr[language][REPLACE_SIZE - 1] =
					' ';
				// NOTE: be careful
				snprintf(html_version_ptr[language],
					 REPLACE_SIZE, "%-15.15s",
					 AD_NIHILUM_VERSION);
				html_version_ptr[language][REPLACE_SIZE - 1] =
					' ';
			}
			AHC_RETURN(send_response(
				conn, MHD_HTTP_OK, asset->data, asset->size,
				asset->content_type, MHD_RESPMEM_PERSISTENT,
				is_html_requested ? HP_HTML_VIEWER :
						    HP_STATIC_ASSET));
		} else if (URL_PATH_STATUS == url_path) {
			storage_status_t stats = storage_status();
			size_t blobs_in_use = 0;
			for (size_t j = 0;
			     j < sizeof(stats.in_use) / sizeof(stats.in_use[0]);
			     ++j) {
				blobs_in_use += stats.in_use[j];
			}

			char payload[384];
#if STATISTICS
			int written = snprintf(
				payload, sizeof(payload),
				"{\"uptime_hours\":%.1f,\"total_served\":%u,"
				"\"blobs_in_use\":%zu,\"connections\":{"
				"\"total\":%zu,\"unknown\":%zu,"
				"\"debounced\":%zu},\"pages\":{"
				"\"/\":%llu,\"/simple\":%llu,\"/receive\":%llu},\"langs\":{"
				"\"en\":%llu,\"ru\":%llu,\"de\":%llu,\"zh\":%llu,"
				"\"uk\":%llu,\"es\":%llu,\"hi\":%llu,\"bn\":%llu,"
				"\"pt\":%llu,\"ja\":%llu,\"ar\":%llu,\"kk\":%llu}}",
				app_uptime_hours(), statistics.total_served,
				blobs_in_use, statistics.connections_total,
				statistics.connections_unknown,
				statistics.connections_debounced,
				(unsigned long long)statistics.page_root_total,
				(unsigned long long)statistics.page_simple_total,
				(unsigned long long)
					statistics.page_receive_total,
				(unsigned long long)statistics.lang_en,
				(unsigned long long)statistics.lang_ru,
				(unsigned long long)statistics.lang_de,
				(unsigned long long)statistics.lang_zh,
				(unsigned long long)statistics.lang_uk,
				(unsigned long long)statistics.lang_es,
				(unsigned long long)statistics.lang_hi,
				(unsigned long long)statistics.lang_bn,
				(unsigned long long)statistics.lang_pt,
				(unsigned long long)statistics.lang_ja,
				(unsigned long long)statistics.lang_ar,
				(unsigned long long)statistics.lang_kk);
#else
			int written = snprintf(payload, sizeof(payload),
					       "{\"uptime_hours\":%.1f,"
					       "\"blobs_in_use\":%zu}",
					       app_uptime_hours(),
					       blobs_in_use);
#endif
			if (written < 0 || (size_t)written >= sizeof(payload)) {
				AHC_RETURN(send_text(
					conn, MHD_HTTP_INTERNAL_SERVER_ERROR,
					"Status error"));
			}

			AHC_RETURN(send_response(
				conn, MHD_HTTP_OK, payload, (size_t)written,
				"application/json; charset=utf-8",
				MHD_RESPMEM_MUST_COPY, HP_OTHER));
		}
	}

	if (*upload_data_size) {
		LOGD("%s requested, but not found AND contains body, closing the connection\n",
		     url_path_str);
		AHC_RETURN(MHD_NO);
	}
	LOGD("path not found %s\n", url_path_str);
	AHC_RETURN(send_text(conn, MHD_HTTP_NOT_FOUND, "Not Found"));
#undef AHC_RETURN
#undef AHC_POST_DEFER_ERROR
}

static void req_done(void *cls, struct MHD_Connection *c, void **con_cls,
		     enum MHD_RequestTerminationCode toe)
{
	(void)toe;
	LOGD("_______-----------=====---------______\n");
#ifdef TRACY_ENABLE
	TracyCZoneN(req_done_zone, "req_done", 1);
#endif
	(void)cls;
	(void)c;
	if (*con_cls) {
		struct req_ctx_t *ctx = (struct req_ctx_t *)(*con_cls);

		// NOTE: in ahc(), ctx->post_body should be cleared on succesfull post request handling
		if (ctx->post_body.size) {
			storage_blob_abort(ctx->generated_id);
		}
		if (ctx->blob_send.size) {
			storage_blob_free(ctx->blob_send);
		}
		secure_zero(ctx->id_from_url.bytes,
			    sizeof(ctx->id_from_url.bytes));
#if STATISTICS
		if (statistics.req_ctx_alive_current > 0) {
			statistics.req_ctx_alive_current -= 1;
		}
#endif
		ctxa_free(req_ctxalloc, ctx);
		*con_cls = NULL;
	}
#ifdef TRACY_ENABLE
	TracyCZoneEnd(req_done_zone);
#endif
}

static volatile sig_atomic_t stop_main_loop = 0;
// Set by signal handlers to break the request loop.
static void on_sigint(int sig)
{
	LOG("received signal %s", strsignal(sig));
	stop_main_loop = 1;
}

int main(int argc, char **argv)
{
	const char *cert_path = "cert.pem";
	const char *key_path = "key.pem";
	uint port = DEFAULT_PORT;
	bool use_tls = true;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--port") && i + 1 < argc)
			port = (unsigned short)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--cert") && i + 1 < argc)
			cert_path = argv[++i];
		else if (!strcmp(argv[i], "--key") && i + 1 < argc)
			key_path = argv[++i];
		else if (!strcmp(argv[i], "--http")) {
			use_tls = false;
		} else if (!strcmp(argv[i], "--version")) {
			printf("adnihilum %s\n", AD_NIHILUM_VERSION);
			return EXIT_SUCCESS;
		} else if (!strcmp(argv[i], "--help")) {
			fprintf(stderr,
				"Usage: %s [--port N] [--cert cert.pem] [--key key.pem]"
				" [--http] [--version]\n",
				argv[0]);
			return EXIT_SUCCESS;
		}
	}
	log_init();
	LOG("Ad Nihilum init. Version %s", AD_NIHILUM_VERSION);

	storage_init(STORAGE_BLOBS_MAX);

	struct MHD_Daemon *d = NULL;
	void *req_ctx_memory = NULL;
	ctxalloc_size_t req_ctx_memory_size = 0;
	int exit_code = EXIT_FAILURE;
	int efd = -1;
	int reaper_tfd = -1;

#if TAILSCALE
	struct sockaddr_in listen_addr = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
#endif // TAILSCALE

	// TLS
	if (use_tls) {
		if (!MHD_is_feature_supported(MHD_FEATURE_TLS)) {
			LOGE("libmicrohttpd built without TLS; use --http or install "
			     "TLS-enabled build.");
			goto cleanup;
		}
		if (!tls_data_load(cert_path, key_path)) {
			LOGE("Failed to read TLS cert/key (cert=%s, key=%s)",
			     cert_path, key_path);
			goto cleanup;
		}
	}

	if (!assets_load()) {
		LOGE("Failed to load assets.");
		goto cleanup;
	}

	{ // finish assets array init: we have index 0 initialized
		for (Lang i = 1; i < lang_COUNT; ++i) {
			memcpy(assets + i, assets, sizeof(assets[0]));
		}
	}

	if (!translate_assets()) {
		LOGE("Failed to translate assets.");
		goto cleanup;
	}

	for (Lang i = 0; i < lang_COUNT; ++i) {
		html_uptime_ptr[i] = (char *)find_16(assets[i][0].data,
						     assets[i][0].size,
						     REPLACE_UPTIME_CH);
		if (!html_uptime_ptr[i]) {
			LOGE("Cannot find the point of uptime setting in HTML.");
			goto cleanup;
		}
		html_version_ptr[i] = (char *)find_16(assets[i][0].data,
						      assets[i][0].size,
						      REPLACE_VERSION_CH);
		if (!html_version_ptr[i]) {
			LOGE("Cannot find the point of version setting in HTML.");
			goto cleanup;
		}
	}

	req_ctx_memory_size = ctxa_footprint(REQUESTS_MAX);
	req_ctx_memory = malloc(req_ctx_memory_size);
	if (!req_ctx_memory) {
		LOGE("Failed to allocate %.2f KiB of memory for requests.",
		     (float)req_ctx_memory_size / 1024.f);
		goto cleanup;
	}
	req_ctxalloc = ctxa_init(req_ctx_memory, REQUESTS_MAX);

	statistics.start_time = monotonic_now_s();

	unsigned int daemon_flags = MHD_USE_EPOLL_LINUX_ONLY |
				    (use_tls ? MHD_USE_TLS : 0);

	d = use_tls ? MHD_start_daemon(
			      daemon_flags, port, NULL, NULL, &ahc, NULL,
			      MHD_OPTION_HTTPS_MEM_KEY, tls_key,
			      MHD_OPTION_HTTPS_MEM_CERT, tls_cert,
			      MHD_OPTION_CONNECTION_TIMEOUT,
			      (unsigned int)CONNECTION_INACTIVITY_TIMEOUT_S,
			      MHD_OPTION_NOTIFY_COMPLETED, req_done, NULL,
			      MHD_OPTION_LISTENING_ADDRESS_REUSE, 1,
			      MHD_OPTION_CONNECTION_LIMIT,
			      (unsigned int)REQUESTS_MAX,
#if DEBOUNCER && !TAILSCALE
			      MHD_OPTION_PER_IP_CONNECTION_LIMIT,
			      (unsigned int)PER_IP_CONN_LIMIT,
#endif
			      MHD_OPTION_END) :
		      MHD_start_daemon(
			      daemon_flags, port, NULL, NULL, &ahc, NULL,
			      MHD_OPTION_CONNECTION_TIMEOUT,
			      (unsigned int)CONNECTION_INACTIVITY_TIMEOUT_S,
			      MHD_OPTION_NOTIFY_COMPLETED, req_done, NULL,
			      MHD_OPTION_LISTENING_ADDRESS_REUSE, 1,
			      MHD_OPTION_CONNECTION_LIMIT,
			      (unsigned int)REQUESTS_MAX,
#if DEBOUNCER && !TAILSCALE
			      MHD_OPTION_PER_IP_CONNECTION_LIMIT,
			      (unsigned int)PER_IP_CONN_LIMIT,
#endif
#if TAILSCALE
			      MHD_OPTION_SOCK_ADDR,
			      (struct sockaddr *)&listen_addr,
#endif // TAILSCALE
			      MHD_OPTION_END);

	if (!d) {
		LOGE("MHD_start_daemon");
		LOGE("Failed to start daemon on port %u. Hints:\n"
		     "  - Port busy? try --port 9000\n"
		     "  - TLS disabled in libmicrohttpd? use --http\n"
		     "  - Invalid cert/key? regenerate dev certs",
		     port);
		goto cleanup;
	}

	LOG("%s adnihilum server on :%u (max=%d, %.1f KiB/blob)",
	    use_tls ? "HTTPS" : "HTTP", port, STORAGE_BLOBS_MAX,
	    ((float)BLOB_SIZE_MAX / 1024.0f));

	signal(SIGINT, on_sigint);
	signal(SIGTERM, on_sigint);

	const union MHD_DaemonInfo *di =
		MHD_get_daemon_info(d, MHD_DAEMON_INFO_EPOLL_FD);
	if (!di) {
		LOGE("MHD_get_daemon_info");
		goto cleanup;
	}
	int mhd_epfd = di->epoll_fd;
	if (mhd_epfd < 0) {
		LOGE("Invalid epoll fd from MHD daemon");
		goto cleanup;
	}

	efd = epoll_create1(EPOLL_CLOEXEC);
	reaper_tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	if (efd < 0 || reaper_tfd < 0) {
		LOGE("epoll_create1: %s, %i %i", strerror(errno), efd,
		     reaper_tfd);
		goto cleanup;
	}
	struct itimerspec reaper_timer_spec = {
		.it_interval = { .tv_sec = REAPER_INTERVAL_S, .tv_nsec = 0 }
	};
	reaper_timer_spec.it_value = reaper_timer_spec.it_interval;
	if (timerfd_settime(reaper_tfd, 0, &reaper_timer_spec, NULL) < 0) {
		LOGE("timerfd_settime: %s", strerror(errno));
		goto cleanup;
	}

	struct epoll_event mhd_ev = {
		.events = EPOLLIN,
		.data.fd = mhd_epfd,
	};
	struct epoll_event reaper_ev = { .events = EPOLLIN,
					 .data.fd = reaper_tfd };
	if (epoll_ctl(efd, EPOLL_CTL_ADD, mhd_epfd, &mhd_ev) < 0 ||
	    epoll_ctl(efd, EPOLL_CTL_ADD, reaper_tfd, &reaper_ev) < 0) {
		LOGE("epoll_ctl: %s", strerror(errno));
		goto cleanup;
	}

	struct epoll_event events[EPOLL_EVENTS_MAX];
	for (; !stop_main_loop;) {
		uint64_t mhd_timeout = 0;
		int epoll_timeout = -1;
		if (MHD_YES == MHD_get_timeout64(d, &mhd_timeout)) {
			epoll_timeout = (mhd_timeout > INT_MAX) ? INT_MAX :
								  mhd_timeout;
		}
		int events_num = epoll_wait(efd, events, EPOLL_EVENTS_MAX,
					    epoll_timeout);

		if (events_num < 0) {
			if (errno == EINTR)
				continue;

			LOGE("epoll_wait failed: %s", strerror(errno));
			goto cleanup;
		}

		if (MHD_NO == MHD_run(d)) {
			LOGE("MHD_run failed");
			goto cleanup;
		}

		for (int i = 0; i < events_num; ++i) {
			if (events[i].data.fd == mhd_epfd) {
				// NOTE: already has been run
				continue;
			}

			if (events[i].data.fd == reaper_tfd) {
				uint64_t dummy;
				(void)!read(reaper_tfd, &dummy, sizeof(dummy));

				LOGD("reaper\n");
				storage_reaper();
			}
		}
	}

	exit_code = EXIT_SUCCESS;

cleanup:
	if (d) {
		MHD_stop_daemon(d);
	}
	// we do not need to free memory, just to zero the sensitive one
	tls_data_zero();
	storage_zero();

	if (req_ctx_memory) {
		secure_zero(req_ctx_memory, req_ctx_memory_size);
	}
#if STATISTICS
	LOG("req_ctx_t statistics: total created=%zu, peak alive=%zu, alive now=%zu",
	    statistics.req_ctx_total_created, statistics.req_ctx_alive_max,
	    statistics.req_ctx_alive_current);
	LOG("connection statistics: total=%zu, unknown=%zu",
	    statistics.connections_total, statistics.connections_unknown);
	LOG("page statistics: /=%llu, /simple=%llu",
	    (unsigned long long)statistics.page_root_total,
	    (unsigned long long)statistics.page_simple_total);
#if DEBOUNCER
	LOG("debouncer statistics: total debounced=%zu, capacity=%u, window_ms=%u",
	    statistics.connections_debounced, DEB_CAP, DEB_WINDOW_MS);
#endif
#endif

	if (exit_code == EXIT_SUCCESS)
		LOG("Ad Nihilum exit normal.");
	log_close();
	return exit_code;
}
