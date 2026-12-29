/*
 * menhust-plus - build-time configuration
 *
 * Based on MentoHUST and the GSWIFI K2 r1116 reconstruction for OpenWrt.
 *
 * We link libpcap directly (no dlopen) and drop desktop libnotify support.
 */
#ifndef MENHUST_PLUS_CONFIG_H
#define MENHUST_PLUS_CONFIG_H

#define VERSION "4.0.0"

/* Link libpcap at build time instead of dlopen()ing it. */
#define NO_DYLOAD 1
/* No desktop notification support on a router. */
#define NO_NOTIFY 1
/* Keep ARP gateway monitoring. */
/* #define NO_ARP 1 */

#endif
