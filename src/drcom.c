/*
 * Dr.COM authentication - AuthType=3 (dr.com), 4 (dr.com-802.1x), 5 (socket).
 *
 * Reverse-engineering notes (port/decompiled/mentohust_all.c):
 *   - DrAuthSvr.dll  : PE containing the Dr.COM checksum/encryption routines
 *   - DataPackA.mpf / DataPackB.mpf : packet templates / salts
 *   - dr8021x (-am)  : when set, run the Dr.COM challenge over 802.1X EAPOL
 *                      instead of the classic UDP port 61440 flow
 *   - portal/gateway : g.gateway, g.portalIP
 *   - relevant code  : FUN_0040a4xx ("DrAuthSvr.dll" loader) and the
 *                      checksum/MD5 routines it calls; socket loop FUN_0040d908
 *
 * The classic Dr.COM flow is a UDP keepalive: 03 01 login start, MD5 password
 * challenge, 04 keepalive with a rolling CRC derived from DrAuthSvr.dll. The
 * three AuthType values select transport (udp / eapol-udp / raw socket).
 */
#include "core.h"
#include "i18n.h"
#include <stdio.h>

int auth_drcom_run(int type)
{
	fprintf(stderr,
		_("[%s] !! AuthType=%d (Dr.COM) 协议正在从固件反编译重建中。\n"),
		"MentoHUST", type);
	(void)g.dr8021x; (void)g.gateway; (void)g.portalIP;
	return -1;
}
