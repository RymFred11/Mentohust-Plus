#include "mycheck.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

long loadFile(char **buffer, const char *path)
{
	FILE *fp;
	long size;
	char *data;
	if ((fp = fopen(path, "rb")) == NULL) return -1;
	if (fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) < 0
		|| fseek(fp, 0, SEEK_SET) != 0) {
		fclose(fp);
		return -1;
	}
	data = malloc((size_t)size + 1);
	if (data == NULL || fread(data, (size_t)size, 1, fp) != 1) {
		free(data);
		fclose(fp);
		return -1;
	}
	fclose(fp);
	data[size] = '\0';
	*buffer = data;
	return size;
}

static int fail(const char *message)
{
	fprintf(stderr, "FAIL: %s\n", message);
	return 1;
}

int main(int argc, char **argv)
{
	BYTE seed[16];
	DWORD version;
	char value[33];
	unsigned char *version_bytes = (unsigned char *)&version;
	int i;

	if (argc != 3) {
		fprintf(stderr, "usage: %s 8021x.exe DataPackA.mpf\n", argv[0]);
		return 2;
	}
	version = getVer(argv[1]);
	if (version == (DWORD)-1)
		return fail("could not read the PE version resource");
	if (version_bytes[2] != 5 || version_bytes[0] != 0) {
		fprintf(stderr, "decoded PE version raw=0x%08x (%u.%u)\n",
			(unsigned)version, version_bytes[2], version_bytes[0]);
		return fail("8021x.exe PE version is not the expected 5.0");
	}

	if (check_init(argv[2]) != 0)
		return fail("could not initialize client-check data");
	for (i=0; i<16; i++) seed[i] = (BYTE)i;
	V2_check(seed, value);
	check_free();
	if (strlen(value) != 32)
		return fail("V2 result has the wrong length");
	for (i=0; i<32; i++) {
		if (!isxdigit((unsigned char)value[i]))
			return fail("V2 result is not hexadecimal");
	}
	if (strcmp(value, "a203791346eef29c903b558a505c4566") != 0)
		return fail("V2 result changed from the GSConfig client fixture");
	printf("PASS: PE version=5.0, advertised packet version tested separately, "
		"V2(000102..0f)=%s\n", value);
	return 0;
}
