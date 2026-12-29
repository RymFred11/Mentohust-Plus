#include "ruijie_data.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(const char *message)
{
	fprintf(stderr, "FAIL: %s\n", message);
	return 1;
}

static int has_property(const unsigned char *block, size_t block_size,
			unsigned char type, unsigned int value_size)
{
	const unsigned char *p = block + 0x2f;
	const unsigned char *end = block + block_size;
	while (p + 8 <= end) {
		if (*p == 0x1a)
			p += 2;
		if (p + 6 > end || p[5] < 2 || p + p[5] + 4 > end)
			return 0;
		if (p[4] == type && p[5] == value_size + 2)
			return 1;
		p += p[5] + 4;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct ruijie_data_info info;
	unsigned char *first = NULL, *second = NULL;
	char error[160] = {0};
	int result = 1;

	if (argc != 2) {
		fprintf(stderr, "usage: %s DataPackA.mpf\n", argv[0]);
		return 2;
	}
	if (ruijie_data_inspect(argv[1], &info, error, sizeof(error)) != 0)
		return fail(error);
	if (info.format != RUIJIE_DATA_RPLK)
		return fail("expected an RPLK GSConfig export");
	if (info.data_offset != 16 || info.block_size != 640 || info.fill_size != 663)
		return fail("unexpected GSConfig packet geometry");

	first = malloc(info.block_size);
	second = malloc(info.block_size);
	if (first == NULL || second == NULL)
		goto done;
	if (ruijie_data_read_block(argv[1], &info, 0, first, info.block_size,
				   error, sizeof(error)) != 0)
		goto done;
	if (ruijie_data_read_block(argv[1], &info, 1, second, info.block_size,
				   error, sizeof(error)) != 0)
		goto done;

	/* Both captured templates identify a Ruijie private-property packet and
	 * carry the exported 6.86 client version at block offset 0x24. */
	if (first[2] != 0x13 || first[3] != 0x11
		|| second[2] != 0x13 || second[3] != 0x11)
		return fail("private-property signature mismatch");
	if (first[0x24] != 6 || first[0x25] != 86
		|| second[0x24] != 6 || second[0x25] != 86)
		return fail("client version is not 6.86");
	if (memcmp(first, second, info.block_size) == 0)
		return fail("start and MD5 templates unexpectedly match");
	/* Check() replaces these two values in the MD5 template.  Their exported
	 * lengths must match the firmware's V2 and V3 setProperty calls. */
	if (!has_property(second, info.block_size, 0x17, 32))
		return fail("MD5 template lacks the 32-byte V2 property");
	if (!has_property(second, info.block_size, 0x4d, 128))
		return fail("MD5 template lacks the 128-byte V3 property");

	printf("PASS: %s, offset=%ld, block=%zu, fill=%zu, version=6.86, "
		"V2/V3 properties=32/128\n",
		ruijie_data_format_name(info.format), info.data_offset,
		info.block_size, info.fill_size);
	result = 0;
done:
	if (result != 0 && error[0] != '\0')
		fprintf(stderr, "FAIL: %s\n", error);
	free(first);
	free(second);
	return result;
}
