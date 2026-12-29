#ifndef MENHUST_PLUS_RUIJIE_CHECK_H
#define MENHUST_PLUS_RUIJIE_CHECK_H

#include "types.h"

/* r1116 client-check selector used by packet/client versions >= 6.43. */
unsigned int ruijie_v3_method(const BYTE seed[16]);

/*
 * Produce the 128-byte lower-case hexadecimal value for property 0x4d.
 * Returns 0 on success; all five selector results are implemented.
 */
int ruijie_v3_check_686(const BYTE seed[16], char value[129]);

#endif
