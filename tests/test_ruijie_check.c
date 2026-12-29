#include "ruijie_check.h"
#include "rjdes.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
	static const char *firmware_values[5] = {
		"d3338876f7429f1c2f03894a60afc017d273bfea47dc960ac009956f38167d4b"
		"2c748d7981fa7f564f8080cdeb38c5e7e459508b9c071d6e443088f53324b5e5",
		"7886143f25ab77f3e3a7c3aa509312da343cb3036e065562fae7a895dccf552b"
		"b53f96bc4610d563b858fd9f16aea35126aad4114a411e55bb514f50adba51e6",
		"93082d0a67f9da752b1d9d5085597dfdff838808e7daf4322f3e9cc3c0130b03"
		"e340132e827d01beafeee29ff0fcabde39197750aa03beae792161ef75e15136",
		"4122496e2f9f2b684b1b329ed05bfb7afc248591d9e5f20f529985ae0ba6c0b7"
		"701d62acb79a6b072f3b0513fca76e56307dcdd17772fa86dac3f814d924fa4e",
		"b76ae83d8bb19db239ec20ea08364e797041315e70f1320dc09f4f5c66116192"
		"b590cff1583148c7590201a429db9bc35e3b3f125b1a115961f7a4de1e10cfcd"
	};
	static const BYTE des_key[8] = {'v','*','$','!','1','d','3','V'};
	static const BYTE des_expected[16] = {
		0xc6, 0x6a, 0x99, 0xda, 0x1b, 0x98, 0x17, 0x0d,
		0xa5, 0xe6, 0x63, 0x59, 0x18, 0x4d, 0x38, 0x5c
	};
	BYTE seed[16] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
	};
	BYTE des_input[16] = {
		0x00, 0x03, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
	};
	char value[129];
	unsigned int method;

	rj_des_decrypt(des_input, sizeof(des_input), des_key);
	if (memcmp(des_input, des_expected, sizeof(des_input)) != 0) {
		fprintf(stderr, "FAIL: DES-ECB decryption differs from firmware/OpenSSL\n");
		return 1;
	}

	for (method = 0; method < 5; ++method) {
		seed[1] = (BYTE)(method + 1);
		if (ruijie_v3_method(seed) != method) {
			fprintf(stderr, "FAIL: firmware selector did not choose Method %u\n",
				method + 1);
			return 1;
		}
		if (ruijie_v3_check_686(seed, value) != 0) {
			fprintf(stderr, "FAIL: Method %u is not available\n", method + 1);
			return 1;
		}
		if (strcmp(value, firmware_values[method]) != 0) {
			fprintf(stderr,
				"FAIL: Method %u differs from r1116\nactual:   %s\nexpected: %s\n",
				method + 1, value, firmware_values[method]);
			return 1;
		}
		printf("PASS: r1116/6.86 V3 Method %u=%s\n", method + 1, value);
	}
	return 0;
}
