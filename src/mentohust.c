/*
 * menhust-plus entry point.
 *
 * The GS firmware binary dispatches on AuthType:
 *   0 Ruijie 802.1X   -> built-in pcap state machine (myfunc/mystate)
 *   1 iNode           -> auth_inode_run()
 *   2 H3C Portal      -> auth_h3c_portal_run()
 *   3 dr.com          -> auth_drcom_run(AUTH_DRCOM)
 *   4 dr.com 802.1x   -> auth_drcom_run(AUTH_DRCOM_8021X)
 *   5 dr.com socket   -> auth_drcom_run(AUTH_DRCOM_SOCKET)
 *
 * The non-Ruijie backends are reconstructed from the Ghidra disassembly in
 * port/decompiled/mentohust_all.c and live in inode.c / h3c_portal.c / drcom.c.
 */
#include "core.h"
#include "i18n.h"
#include <stdio.h>
#include <stdlib.h>

int ruijie_run(void);

int main(int argc, char **argv)
{
	int ret = 0;

	initConfig(argc, argv);

	switch (g.authType) {
	case AUTH_RUIJIE:
		ret = ruijie_run();
		break;
	case AUTH_INODE:
		ret = auth_inode_run();
		break;
	case AUTH_H3C_PORTAL:
		ret = auth_h3c_portal_run();
		break;
	case AUTH_DRCOM:
	case AUTH_DRCOM_8021X:
	case AUTH_DRCOM_SOCKET:
		ret = auth_drcom_run(g.authType);
		break;
	default:
		fprintf(stderr, _("[%s] !! 未知认证类型: %d\n"), "MentoHUST", g.authType);
		return 1;
	}
	return ret;
}
