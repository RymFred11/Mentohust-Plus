/*
 * Ruijie 6.86 V3 client check reconstructed from the r1116 MIPS16e binary.
 *
 * The hash primitives are the deliberately modified Ruijie variants used by
 * the client, not the standard algorithms with the same names.
 */
#include "ruijie_check.h"
#include "rjmd5.h"
#include "rjripemd128.h"
#include "rjsha1.h"
#include "rjtiger.h"
#include "rjwhirlpool.h"
#include "rjdes.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void hex_lower(const BYTE *src, unsigned int size, char *dst)
{
	static const char hex[] = "0123456789abcdef";
	unsigned int i;
	for (i = 0; i < size; ++i) {
		dst[i * 2] = hex[src[i] >> 4];
		dst[i * 2 + 1] = hex[src[i] & 0x0f];
	}
	dst[size * 2] = '\0';
}

unsigned int ruijie_v3_method(const BYTE seed[16])
{
	/* The firmware prints this zero-based result plus one. */
	return ((unsigned int)seed[1] + (unsigned int)seed[4]) % 5U;
}

static void method_1(const BYTE seed[16], char value[129])
{
	BYTE work[56];
	BYTE sha1[20];
	BYTE digest[64];
	BYTE md5[16];
	char md5_hex[33];
	md5_ctx md5_ctx_value;
	sha1_ctx sha1_ctx_value;
	whirlpool_ctx whirlpool;
	unsigned int left, right;

	/* 0x404fed in r1116.  The 6.86/V3 loader leaves this SHA1 input empty. */
	rhash_md5_init(&md5_ctx_value);
	rhash_md5_update(&md5_ctx_value, seed, 16);
	rhash_md5_final(&md5_ctx_value, md5);
	hex_lower(md5, 16, md5_hex);
	memcpy(work, md5_hex, 20);
	memcpy(work + 20, seed, 6);
	rhash_sha1_init(&sha1_ctx_value);
	rhash_sha1_update(&sha1_ctx_value, (const BYTE *)"", 0);
	rhash_sha1_final(&sha1_ctx_value, sha1);
	memcpy(work + 26, sha1, 20);
	memcpy(work + 46, seed + 6, 10);

	/* Byte perturbations at 0x4050a7..0x4050ef. */
	work[1] = (BYTE)(work[3] + 1);
	work[3] = (BYTE)(work[5] - 3);
	work[7] = (BYTE)(work[11] + 5);
	work[11] = (BYTE)(work[13] - 7);
	work[13] = (BYTE)(work[17] + 11);
	work[17] = (BYTE)(work[19] - 13);
	work[23] = (BYTE)(work[27] + 17);

	rhash_whirlpool_init(&whirlpool);
	rhash_whirlpool_update(&whirlpool, work, sizeof(work));
	rhash_whirlpool_final(&whirlpool, digest);

	/* The firmware reverses digest bytes 17..63 before formatting. */
	for (left = 17, right = 63; left < right; ++left, --right) {
		BYTE tmp = digest[left];
		digest[left] = digest[right];
		digest[right] = tmp;
	}
	hex_lower(digest, sizeof(digest), value);
}

static void whirlpool_hash(const BYTE *work, unsigned int size, BYTE digest[64])
{
	whirlpool_ctx whirlpool;
	rhash_whirlpool_init(&whirlpool);
	rhash_whirlpool_update(&whirlpool, work, size);
	rhash_whirlpool_final(&whirlpool, digest);
}

static void ripemd128_hash(const BYTE *data, unsigned int size, BYTE digest[16])
{
	struct ampheck_ripemd128 context;
	ampheck_ripemd128_init(&context);
	ampheck_ripemd128_update(&context, data, size);
	ampheck_ripemd128_finish(&context, digest);
}

static void tiger_hash(const BYTE *data, unsigned int size, BYTE digest[24])
{
	tiger_ctx context;
	rhash_tiger_init(&context);
	rhash_tiger_update(&context, data, size);
	rhash_tiger_final(&context, digest);
}

static void sha1_hash(const BYTE *data, unsigned int size, BYTE digest[20])
{
	sha1_ctx context;
	rhash_sha1_init(&context);
	rhash_sha1_update(&context, data, size);
	rhash_sha1_final(&context, digest);
}

static void reverse_bytes(BYTE *data, unsigned int first, unsigned int last)
{
	while (first < last) {
		BYTE tmp = data[first];
		data[first++] = data[last];
		data[last--] = tmp;
	}
}

static void append_signed_hex(char *dst, unsigned int capacity, BYTE value)
{
	char formatted[16];
	size_t used = strlen(dst);
	int signed_value = (int)(int8_t)value;
	if (signed_value < 0)
		snprintf(formatted, sizeof(formatted), "%08x", (unsigned int)signed_value);
	else
		snprintf(formatted, sizeof(formatted), "%02x", (unsigned int)signed_value);
	if (used + strlen(formatted) < capacity)
		strcat(dst, formatted);
}

static void method_2(const BYTE seed[16], char value[129])
{
	static const BYTE des_key[8] = {'v','*','$','!','1','d','3','V'};
	BYTE ripemd[16], encrypted_seed[16], digest[64];
	char primary[250], secondary[100];
	int i;

	ripemd128_hash((const BYTE *)"", 0, ripemd);
	reverse_bytes(ripemd, 0, 15);
	hex_lower(ripemd, 16, primary);
	/* r1116 writes a terminator through the compiler-created byte at +18. */
	primary[18] = '\0';
	secondary[0] = '\0';
	memcpy(encrypted_seed, seed, sizeof(encrypted_seed));
	rj_des_decrypt(encrypted_seed, sizeof(encrypted_seed), des_key);
	for (i = 15; i >= 0; --i) {
		if ((i & 1) == 0)
			append_signed_hex(secondary, sizeof(secondary), encrypted_seed[i]);
		else
			append_signed_hex(primary, sizeof(primary), encrypted_seed[i]);
	}
	strncat(primary, secondary, sizeof(primary) - strlen(primary) - 1);
	whirlpool_hash((const BYTE *)primary, 64, digest);
	reverse_bytes(digest, 0, 63);
	hex_lower(digest, sizeof(digest), value);
}

static void method_3(const BYTE seed[16], char value[129])
{
	static const BYTE des_key[8] = {'v','*','$','!','1','d','3','V'};
	BYTE ripemd[16], encrypted_seed[16], work[48], digest[64], upper[32];
	unsigned int i;

	ripemd128_hash((const BYTE *)"", 0, ripemd);
	memcpy(encrypted_seed, seed, sizeof(encrypted_seed));
	rj_des_decrypt(encrypted_seed, sizeof(encrypted_seed), des_key);
	memcpy(work, ripemd + 10, 6);
	memcpy(work + 6, encrypted_seed, 16);
	memcpy(work + 22, ripemd, 10);
	memcpy(work + 32, seed, 16);
	whirlpool_hash(work, sizeof(work), digest);
	memcpy(upper, digest + 32, 32);
	memcpy(digest + 32, digest, 32);
	for (i = 0; i < 32; ++i)
		digest[31 - i] = (BYTE)(upper[i] - 32 - i);
	hex_lower(digest, sizeof(digest), value);
}

static void method_4(const BYTE seed[16], char value[129])
{
	BYTE tiger[24], sha1[20], work[60], digest[64];
	unsigned int i;

	tiger_hash((const BYTE *)"", 0, tiger);
	sha1_hash(seed, 16, sha1);
	memcpy(work, tiger, 24);
	memcpy(work + 24, seed, 9);
	work[33] = 0;
	memcpy(work + 34, sha1, 20);
	memcpy(work + 54, seed + 8, 6);
	whirlpool_hash(work, sizeof(work), digest);
	reverse_bytes(digest, 0, 63);
	reverse_bytes(digest, 16, 63);
	for (i = 0; i < 16; ++i)
		digest[i] = (BYTE)(digest[i] + (int)i - 63);
	hex_lower(digest, sizeof(digest), value);
}

static void method_5(const BYTE seed[16], char value[129])
{
	static const BYTE des_key[8] = {'{','?','^','9','*','~','!','o'};
	BYTE tiger[24], ripemd[16], work[48], digest[64];
	unsigned int i;

	tiger_hash((const BYTE *)"", 0, tiger);
	ripemd128_hash(seed, 16, ripemd);
	memcpy(work, tiger, 16);
	memcpy(work + 16, seed, 9);
	work[25] = 'H';
	memcpy(work + 26, ripemd, 16);
	memcpy(work + 42, seed + 10, 6);
	whirlpool_hash(work, sizeof(work), digest);
	rj_des_decrypt(digest, sizeof(digest), des_key);
	reverse_bytes(digest, 32, 63);
	for (i = 0; i < 32; ++i)
		digest[32 + i] = (BYTE)(digest[32 + i] + ((i + 1) & 1));
	hex_lower(digest, sizeof(digest), value);
}

int ruijie_v3_check_686(const BYTE seed[16], char value[129])
{
	switch (ruijie_v3_method(seed)) {
	case 0:
		method_1(seed, value);
		return 0;
	case 1:
		method_2(seed, value);
		return 0;
	case 2:
		method_3(seed, value);
		return 0;
	case 3:
		method_4(seed, value);
		return 0;
	case 4:
		method_5(seed, value);
		return 0;
	}
	value[0] = '\0';
	return -2;
}
