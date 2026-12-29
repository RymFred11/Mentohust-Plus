#ifndef MENHUST_PLUS_MYCHECK_H
#define MENHUST_PLUS_MYCHECK_H

#include "types.h"

int decodeConfig(const char *file, BYTE *dbuf, int dsize);
int check_init(const char *dataFile);
void V2_check(const BYTE *seed, char *final_str);
void check_free(void);
DWORD getVer(const char *file);

#endif
