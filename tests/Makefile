CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS += -I../src

RUIJIE_HASH_SRCS = ../src/rjdes.c ../src/byte_order.c ../src/rjmd5.c \
	../src/rjripemd128.c ../src/rjsha1.c ../src/rjtiger.c \
	../src/rjtiger_sbox.c ../src/rjwhirlpool.c ../src/rjwhirlpool_sbox.c

all: test_datapack test_client_files test_ruijie_check

test_datapack: test_datapack.c ../src/ruijie_data.c ../src/ruijie_data.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_datapack.c ../src/ruijie_data.c

test_client_files: test_client_files.c ../src/mycheck.c ../src/mycheck.h \
		../src/md5.c ../src/md5.h ../src/types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_client_files.c \
		../src/mycheck.c ../src/md5.c

test_ruijie_check: test_ruijie_check.c ../src/ruijie_check.c \
		../src/ruijie_check.h $(RUIJIE_HASH_SRCS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_ruijie_check.c \
		../src/ruijie_check.c $(RUIJIE_HASH_SRCS)

clean:
	rm -f test_datapack test_client_files test_ruijie_check

.PHONY: all clean
