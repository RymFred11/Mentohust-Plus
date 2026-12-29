/*
 * iNode (H3C) 802.1X portal client - AuthType=1.
 *
 * Reverse-engineering notes (from port/decompiled/mentohust_all.c):
 *   - iNode version file:   iNode.vif      (PE/resource version block)
 *   - decoded config blob:  inode-gs.dat   (written by the GS config importer)
 *   - relevant strings:
 *       "iNodeVerWithLangEx_loadF..."  ~ FUN_00417xxx (vif loader)
 *       "utl_FilliNodeVersionText"     ~ version text fill (base64_nop)
 *       "Encrypt iNode version fa..."  ~ version encryption before upload
 *   - runtime config: g.uploadVer (-au), g.uploadIP (-av), g.plaintextPass (-an)
 *
 * The protocol reuses the EAPOL transport (pcap on 0x888e) but sends H3C/iNode
 * private TLVs in the identity/response packets and a separately encrypted
 * client-version blob. This module is the reconstruction scaffold; the packet
 * builders and the vif decode are filled in from the decompiled functions
 * listed above.
 */
#include "core.h"
#include "i18n.h"
#include <stdio.h>

int auth_inode_run(void)
{
	fprintf(stderr,
		_("[%s] !! AuthType=1 (iNode) 协议正在从固件反编译重建中，当前构建尚未包含。\n"
		  "          请使用 AuthType=0 (锐捷)，或等待后续版本补齐 inode.c。\n"),
		"MentoHUST");
	(void)g.dataFile; (void)g.uploadVer; (void)g.uploadIP; (void)g.plaintextPass;
	return -1;
}
