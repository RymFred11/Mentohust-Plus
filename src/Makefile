CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wno-unused-but-set-variable -Wno-unused-parameter
CFLAGS  += -I.
LDLIBS  += -lpcap

OBJS = mentohust.o core.o mystate.o myfunc.o mycheck.o myini.o md5.o \
	   ruijie_data.o ruijie_check.o rjdes.o byte_order.o rjmd5.o rjripemd128.o \
	   rjsha1.o rjtiger.o rjtiger_sbox.o rjwhirlpool.o \
	   rjwhirlpool_sbox.o inode.o h3c_portal.o drcom.o

all: mentohust

mentohust: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

%.o: %.c core.h config.h types.h i18n.h md5.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f mentohust *.o

.PHONY: all clean
