/*
 * H3C Portal (Portal v2.0) authentication - AuthType=2.
 *
 * Wire protocol (UDP, server port 50100):
 *
 *   Offset Size Field
 *    0     1   Version      = 0x02
 *    1     1   Type         (REQ_CHALLENGE / ACK_CHALLENGE / REQ_AUTH / ...)
 *    2     1   AuthType     0x00 = CHAP, 0x01 = PAP
 *    3     1   Rsvd         = 0
 *    4     2   SerialNo     (network order, rolled per exchange)
 *    6     2   ReqId        (network order, challenge request id)
 *    8     4   UserIP       (our WAN ip, network order)
 *   12     2   UserPort     (fixed 0x1388 = 5000 in the reference client)
 *   14     1   ErrCode
 *   15     1   AttrNum
 *   16     ..  Attributes   TLV: type(1) length(1) pad(2) value(length-4)
 *   end   16   Authenticator MD5 (only on REQ_AUTH)
 *
 * Exchange (CHAP):
 *   REQ_CHALLENGE {UserName}            -> server
 *   ACK_CHALLENGE {ChallengeID,Challenge} <- server
 *   REQ_AUTH {UserName, ChapPassword}   -> server
 *   ACK_AUTH                           <- server (ErrCode==0 success)
 *
 * Configuration mapping (firmware UCI / CLI):
 *   g.portalIP      (-y)  Portal server address (required)
 *   g.ip                 WAN user IP (auto-detected from NIC if 0.0.0.0)
 *   g.userName/password  credentials
 *   g.plaintextPass (-an) 1 = PAP, 0 = CHAP
 *   g.timeout            per-request timeout
 *   g.echoInterval       keepalive interval (0 disables)
 *
 * The GS firmware binary also supports the multicast/802.1x portal variant and
 * iNode version upload; those extra TLVs are appended where marked.
 */
#include "core.h"
#include "i18n.h"
#include "md5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define PORTAL_VERSION   0x02
#define PORTAL_PORT      50100
#define PORTAL_USERPORT  5000

/* Packet types */
#define PT_REQ_CHALLENGE 0x01
#define PT_ACK_CHALLENGE 0x02
#define PT_REQ_AUTH      0x03
#define PT_ACK_AUTH      0x04
#define PT_REQ_LOGOUT    0x05
#define PT_ACK_LOGOUT    0x06
#define PT_AFF_ACK       0x07
#define PT_NTF           0x08

/* Attribute types */
#define ATTR_USERNAME    0x01
#define ATTR_PASSWORD    0x02   /* PAP */
#define ATTR_CHALLENGE   0x03
#define ATTR_CHAPPASS    0x04
#define ATTR_TEXTINFO    0x07
#define ATTR_UPLINKFLG   0x08
#define ATTR_INDODEINFO  0x0a   /* iNode version / extra info */
#define ATTR_BASIP       0x0e   /* BAS/NAS IP */
#define ATTR_USERMAC     0x0f
#define ATTR_SLRINFO     0x1a

#define HEADER_LEN       16
#define AUTH_LEN         16
#define MAX_PKT          1024

static int g_sock = -1;
static volatile int g_running = 1;
static struct sockaddr_in g_srv;
static uint16_t g_serial = 1;

static void on_signal(int sig) { (void)sig; g_running = 0; }

/* ---- TLV helpers ------------------------------------------------------- */

static int put_attr(u_char *p, int type, const u_char *val, int vlen)
{
	p[0] = (u_char)type;
	p[1] = (u_char)(vlen + 4);     /* length includes the 4-byte TLV header */
	p[2] = 0; p[3] = 0;
	if (vlen > 0 && val) memcpy(p + 4, val, vlen);
	return vlen + 4;
}

static const u_char *find_attr(const u_char *pkt, int len, int type, int *out_len)
{
	const u_char *p = pkt + HEADER_LEN;
	const u_char *end = pkt + len;
	int n = pkt[15];
	while (n-- > 0 && p + 4 <= end) {
		int alen = p[1];
		if (alen < 4 || p + alen > end) break;
		if (p[0] == type) { *out_len = alen - 4; return p + 4; }
		p += alen;
	}
	return NULL;
}

/* ---- packet build ------------------------------------------------------ */

static int build_packet(u_char *buf, u_char type, u_char authtype,
                        uint16_t reqid, u_char authnum,
                        const u_char *attrs, int attrlen)
{
	memset(buf, 0, HEADER_LEN);
	buf[0] = PORTAL_VERSION;
	buf[1] = type;
	buf[2] = authtype;
	*(uint16_t *)(buf + 4) = htons(g_serial);
	*(uint16_t *)(buf + 6) = htons(reqid);
	memcpy(buf + 8, &g.ip.s_addr, 4);
	*(uint16_t *)(buf + 12) = htons(PORTAL_USERPORT);
	buf[14] = 0;
	buf[15] = authnum;
	if (attrlen > 0) memcpy(buf + HEADER_LEN, attrs, attrlen);
	return HEADER_LEN + attrlen;
}

/* ChapPassword = MD5(ReqId + password + challenge), 16 bytes. */
static void chap_password(u_char reqid, const u_char *challenge, int clen,
                          u_char *out)
{
	MD5_CTX ctx;
	int plen = (int)strlen((char *)g.password);
	MD5Init(&ctx);
	MD5Update(&ctx, (UCHAR *)&reqid, 1);
	MD5Update(&ctx, (UCHAR *)g.password, plen);
	if (clen > 0) MD5Update(&ctx, (UCHAR *)challenge, clen);
	MD5Final(out, &ctx);
}

/* Request authenticator for REQ_AUTH: MD5 of the whole packet with the 16-byte
 * authenticator field zeroed, using a fixed key (most H3C portals accept the
 * zero/device key; iNode uses the negotiated shared secret - we use the empty
 * key which matches the common "no shared secret" campus deployment). */
static void calc_auth(u_char *pkt, int len)
{
	static const u_char key[16] = {0};
	MD5_CTX ctx;
	UCHAR digest[16];
	memset(pkt + len - AUTH_LEN, 0, AUTH_LEN);
	MD5Init(&ctx);
	MD5Update(&ctx, pkt, len - AUTH_LEN);
	MD5Update(&ctx, (UCHAR *)key, 16);
	MD5Final(digest, &ctx);
	memcpy(pkt + len - AUTH_LEN, digest, AUTH_LEN);
}

/* ---- send/recv with timeout ------------------------------------------- */

static int send_recv(const u_char *out, int outlen, u_char expect_type,
                     u_char *in, int inmax, uint16_t *out_reqid)
{
	struct timeval tv;
	fd_set rfds;
	int r, len;
	struct sockaddr_in from;
	socklen_t flen = sizeof(from);

	if (sendto(g_sock, out, outlen, 0, (struct sockaddr *)&g_srv, sizeof(g_srv)) < 0) {
		printf(_("[%s] !! 发送Portal报文失败: %s\n"), "MentoHUST", strerror(errno));
		return -1;
	}
	tv.tv_sec = g.timeout ? g.timeout : 8;
	tv.tv_usec = 0;
	for (;;) {
		FD_ZERO(&rfds); FD_SET(g_sock, &rfds);
		r = select(g_sock + 1, &rfds, NULL, NULL, &tv);
		if (r <= 0) return -1;
		len = recvfrom(g_sock, in, inmax, 0, (struct sockaddr *)&from, &flen);
		if (len < HEADER_LEN + 1) continue;
		if (in[0] != PORTAL_VERSION) continue;
		if (memcmp(in + 8, &g.ip.s_addr, 4) != 0) continue;
		if (in[1] == expect_type) {
			if (out_reqid) *out_reqid = ntohs(*(uint16_t *)(in + 6));
			return len;
		}
		if (in[1] == PT_NTF || in[1] == PT_AFF_ACK) continue;
		/* An ACK of another type (e.g. ACK_AUTH error) still carries err code. */
		return len;
	}
}

/* ---- NIC / IP verification -------------------------------------------- */

/* fillHeader() (called from initConfig) already resolved g.localMAC and g.ip
 * via SIOCGIFHWADDR/SIOCGIFADDR.  Portal just needs a valid source IP; if the
 * link had no address yet (pre-auth DHCP), retry the ioctl once here. */
static int detect_local_ip(void)
{
	if (g.ip.s_addr == 0 || g.ip.s_addr == 0xFFFFFFFF) {
		struct ifreq ifr;
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			strncpy(ifr.ifr_name, g.nic, sizeof(ifr.ifr_name) - 1);
			if (ioctl(fd, SIOCGIFADDR, &ifr) == 0)
				g.ip = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;
			close(fd);
		}
	}
	if (g.ip.s_addr == 0 || g.ip.s_addr == 0xFFFFFFFF) {
		printf(_("[%s] !! 无法获取本机IP，请用 -i 指定\n"), "MentoHUST");
		return -1;
	}
	printf(_("[%s] ** 本机IP:\t%s\n"), "MentoHUST", inet_ntoa(g.ip));
	printf(_("[%s] ** 本机MAC:\t%s\n"), "MentoHUST", formatHex(g.localMAC, 6));
	return 0;
}

/* ---- public entry ------------------------------------------------------ */

int auth_h3c_portal_run(void)
{
	u_char out[MAX_PKT], in[MAX_PKT], attrs[256];
	int alen, len, chap;
	uint16_t reqid = 0;
	const u_char *chal;
	int chal_len;
	int failed = 0;

	if (g.portalIP.s_addr == 0 || g.portalIP.s_addr == 0xFFFFFFFF) {
		printf(_("[%s] !! H3C Portal 需要指定PortalIP (-y)\n"), "MentoHUST");
		return -1;
	}
	if (detect_local_ip() < 0) return -1;

	g_sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (g_sock < 0) { perror("socket"); return -1; }
	{
		struct timeval tv = { g.timeout ? g.timeout : 8, 0 };
		setsockopt(g_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	}
	memset(&g_srv, 0, sizeof(g_srv));
	g_srv.sin_family = AF_INET;
	g_srv.sin_addr.s_addr = g.portalIP.s_addr;
	g_srv.sin_port = htons(PORTAL_PORT);

	printf(_("[%s] >> 连接H3C Portal服务器 %s:%d (%s)...\n"), "MentoHUST",
	       inet_ntoa(g_srv.sin_addr), ntohs(g_srv.sin_port),
	       g.plaintextPass ? "PAP" : "CHAP");

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);

reauth:
	chap = g.plaintextPass ? 0x01 : 0x00;

	/* 1) REQ_CHALLENGE {UserName} */
	alen = 0;
	alen += put_attr(attrs + alen, ATTR_USERNAME,
	                 (const u_char *)g.userName, (int)strlen(g.userName));
	len = build_packet(out, PT_REQ_CHALLENGE, chap, 0, 1, attrs, alen);
	g_serial++;
	printf(_("[%s] >> 请求Challenge...\n"), "MentoHUST");
	len = send_recv(out, len, PT_ACK_CHALLENGE, in, sizeof(in), &reqid);
	if (len < 0 || in[1] != PT_ACK_CHALLENGE || in[14] != 0) {
		printf(_("[%s] !! 获取Challenge失败\n"), "MentoHUST");
		if (++failed > 3 || !g_running) goto done;
		sleep(g.restartWait ? g.restartWait : 15);
		goto reauth;
	}
	chal = find_attr(in, len, ATTR_CHALLENGE, &chal_len);
	if (!chal || chal_len < 1) {
		printf(_("[%s] !! Challenge报文中无Challenge属性\n"), "MentoHUST");
		if (++failed > 3 || !g_running) goto done;
		sleep(g.restartWait ? g.restartWait : 15);
		goto reauth;
	}
	reqid = in[6] | (in[7] << 8);
	printf(_("[%s] ** ChallengeID:\t%u\n"), "MentoHUST", reqid);

	/* 2) REQ_AUTH {UserName, ChapPassword/Password, ...} + Authenticator */
	alen = 0;
	alen += put_attr(attrs + alen, ATTR_USERNAME,
	                 (const u_char *)g.userName, (int)strlen(g.userName));
	if (chap == 0x01) {
		alen += put_attr(attrs + alen, ATTR_PASSWORD,
		                 (const u_char *)g.password, (int)strlen(g.password));
	} else {
		u_char cp[16];
		chap_password((u_char)(reqid & 0xff), chal, chal_len, cp);
		alen += put_attr(attrs + alen, ATTR_CHAPPASS, cp, 16);
	}
	/* iNode version / terminal info attribute (uploaded when requested). */
	if (g.uploadVer) {
		static const u_char info[] = "H3C iNode";
		alen += put_attr(attrs + alen, ATTR_INDODEINFO, info, sizeof(info) - 1);
	}
	len = build_packet(out, PT_REQ_AUTH, chap, reqid, 2, attrs, alen);
	len += AUTH_LEN;
	calc_auth(out, len);
	g_serial++;
	printf(_("[%s] >> 发送认证请求...\n"), "MentoHUST");
	len = send_recv(out, len, PT_ACK_AUTH, in, sizeof(in), NULL);
	if (len < 0 || in[1] != PT_ACK_AUTH) {
		printf(_("[%s] !! 认证无响应\n"), "MentoHUST");
		if (++failed > 3 || !g_running) goto done;
		sleep(g.restartWait ? g.restartWait : 15);
		goto reauth;
	}
	if (in[14] != 0) {
		int tlen;
		const u_char *txt = find_attr(in, len, ATTR_TEXTINFO, &tlen);
		printf(_("[%s] !! 认证被拒绝 (ErrCode=%d)%s%s\n"), "MentoHUST", in[14],
		       txt ? ": " : "", txt ? "" : "");
		if (txt && tlen > 0) printf("%.*s\n", tlen, txt);
		if (++failed > 3 || !g_running) goto done;
		sleep(g.restartWait ? g.restartWait : 15);
		goto reauth;
	}

	failed = 0;
	printf(_("[%s] >> 认证成功!\n"), "MentoHUST");
	if (g.dhcpMode == DHCP_POSTAUTH || g.dhcpMode == DHCP_SECONDARY) {
		printf(_("[%s] >> 认证后更新DHCP...\n"), "MentoHUST");
		system(g.dhcpScript);
	}

	/* 3) keepalive: H3C portals expect periodic traffic; the ACK_AUTH keeps the
	 *    session bound while we simply stay resident and handle NTf (forced
	 *    IP-change / logout) until terminated. */
	while (g_running) {
		struct timeval tv = { g.echoInterval ? g.echoInterval : 30, 0 };
		fd_set rfds;
		int r;
		FD_ZERO(&rfds); FD_SET(g_sock, &rfds);
		r = select(g_sock + 1, &rfds, NULL, NULL, &tv);
		if (r > 0) {
			struct sockaddr_in from;
			socklen_t flen = sizeof(from);
			int n = recvfrom(g_sock, in, sizeof(in), 0,
			                 (struct sockaddr *)&from, &flen);
			if (n >= HEADER_LEN && in[0] == PORTAL_VERSION) {
				if (in[1] == PT_NTF) {
					printf(_("[%s] >> 服务器通知，需要重新认证\n"), "MentoHUST");
					sleep(2);
					goto reauth;
				}
			}
		}
	}

	/* 4) REQ_LOGOUT */
	alen = 0;
	alen += put_attr(attrs + alen, ATTR_USERNAME,
	                 (const u_char *)g.userName, (int)strlen(g.userName));
	len = build_packet(out, PT_REQ_LOGOUT, chap, reqid, 1, attrs, alen);
	len += AUTH_LEN;
	calc_auth(out, len);
	sendto(g_sock, out, len, 0, (struct sockaddr *)&g_srv, sizeof(g_srv));
	printf(_("[%s] >> 已请求下线\n"), "MentoHUST");

done:
	if (g_sock >= 0) close(g_sock);
	return failed ? 1 : 0;
}
