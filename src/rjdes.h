#ifndef MENHUST_PLUS_RJDES_H
#define MENHUST_PLUS_RJDES_H

#include "types.h"

/* DES-ECB decryption used by the r1116 V3 routines. */
void rj_des_decrypt(BYTE *data, unsigned int size, const BYTE key[8]);

#endif
