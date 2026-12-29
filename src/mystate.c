/*
 * Ruijie 802.1X state machine. Ported from upstream mentohust, adapted to the
 * global config struct and to the GS firmware's extended startMode range
 * (0 standard, 1 ruijie, 2 saier, 3 broadcast).
 */
#include "core.h"
#include "i18n.h"
#include <string.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <unistd.h>
#include <signal.h>

#define MAX_SEND_COUNT 3

volatile int state = ID_DISCONNECT;
static u_char sendPacket[0x3E8];
static int sendCount = 0;

pcap_t *hPcap = NULL;

#ifndef NO_ARP
static void sendArpPacket(void);
#endif
static void setTimer(unsigned interval);
static int renewIP(void);
static void fillEtherAddr(u_int32_t protocol);
static int sendStartPacket(void);
static int sendIdentityPacket(void);
static int sendChallengePacket(void);
static int sendEchoPacket(void);
static int sendLogoffPacket(void);
static int waitEchoPacket(void);

static void setTimer(unsigned interval)
{
	struct itimerval timer;
	timer.it_value.tv_sec = interval;
	timer.it_value.tv_usec = 0;
	timer.it_interval.tv_sec = interval;
	timer.it_interval.tv_usec = 0;
	setitimer(ITIMER_REAL, &timer, NULL);
}

int switchState(int type)
{
	if (state == type) sendCount++;
	else { state = type; sendCount = 0; }

	if (sendCount >= MAX_SEND_COUNT && type != ID_ECHO) {
		switch (type) {
		case ID_START:
			printf(_("[%s] >> 找不到服务器，重启认证!\n"), "MentoHUST"); break;
		case ID_IDENTITY:
			printf(_("[%s] >> 发送用户名超时，重启认证!\n"), "MentoHUST"); break;
		case ID_CHALLENGE:
			printf(_("[%s] >> 发送密码超时，重启认证!\n"), "MentoHUST"); break;
		case ID_WAITECHO:
			printf(_("[%s] >> 等候响应包超时，自行响应!\n"), "MentoHUST");
			return switchState(ID_ECHO);
		}
		return restart();
	}
	switch (type) {
	case ID_DHCP:      return renewIP();
	case ID_START:     return sendStartPacket();
	case ID_IDENTITY:  return sendIdentityPacket();
	case ID_CHALLENGE: return sendChallengePacket();
	case ID_WAITECHO:  return waitEchoPacket();
	case ID_ECHO:
		if (g.pingHost.s_addr && sendCount*g.echoInterval > 60) {
			if (isOnline() == -1) {
				printf(_("[%s] >> 认证掉线，开始重连!\n"), "MentoHUST");
				return switchState(ID_START);
			}
			sendCount = 1;
		}
#ifndef NO_ARP
		if (g.gateMAC[0] != 0xFE) sendArpPacket();
#endif
		return sendEchoPacket();
	case ID_DISCONNECT: return sendLogoffPacket();
	}
	return 0;
}

int restart(void)
{
	setAuthState(0);
	if (g.startMode >= 3) g.startMode -= 3;
	state = ID_START;
	sendCount = -1;
	setTimer(g.restartWait);
	return 0;
}

static int renewIP(void)
{
	setTimer(0);
	printf(_("[%s] >> 正在获取IP...\n"), "MentoHUST");
	system(g.dhcpScript);
	printf(_("[%s] >> 操作结束。\n"), "MentoHUST");
	g.dhcpMode += 3;
	if (fillHeader() == -1) exit(EXIT_FAILURE);
	if (g.dhcpMode == 5) return switchState(ID_ECHO);
	return switchState(ID_START);
}

static void fillEtherAddr(u_int32_t protocol)
{
	memset(sendPacket, 0, 0x3E8);
	memcpy(sendPacket, g.destMAC, 6);
	memcpy(sendPacket+0x06, g.localMAC, 6);
	*(u_int32_t *)(sendPacket+0x0C) = htonl(protocol);
}

static int sendStartPacket(void)
{
	if (g.startMode%3 == START_SAIER) {
		if (sendCount == 0) {
			printf(_("[%s] >> 寻找服务器...\n"), "MentoHUST");
			memcpy(sendPacket, STANDARD_ADDR, 6);
			memcpy(sendPacket+0x06, g.localMAC, 6);
			*(u_int32_t *)(sendPacket+0x0C) = htonl(0x888E0101);
			*(u_int16_t *)(sendPacket+0x10) = 0;
			memset(sendPacket+0x12, 0xa5, 42);
			setTimer(g.timeout);
		}
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	if (sendCount == 0) {
		printf(_("[%s] >> 寻找服务器...\n"), "MentoHUST");
		fillStartPacket();
		fillEtherAddr(0x888E0101);
		memcpy(sendPacket+0x12, fillBuf, fillSize);
		setTimer(g.timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendIdentityPacket(void)
{
	int nameLen = strlen(g.userName);
	if (g.startMode%3 == START_SAIER) {
		if (sendCount == 0) {
			printf(_("[%s] >> 发送用户名...\n"), "MentoHUST");
			*(u_int16_t *)(sendPacket+0x0E) = htons(0x0100);
			*(u_int16_t *)(sendPacket+0x10) = htons(nameLen+30);
			*(u_int16_t *)(sendPacket+0x14) = htons(nameLen+30);
			sendPacket[0x12] = 0x02; sendPacket[0x16] = 0x01; sendPacket[0x17] = 0x01;
			fillCernetAddr(sendPacket);
			memcpy(sendPacket+0x28, "03.02.05", 8);
			memcpy(sendPacket+0x30, g.userName, nameLen);
			setTimer(g.timeout);
		}
		sendPacket[0x13] = capBuf[0x13];
		return pcap_sendpacket(hPcap, sendPacket, nameLen+48);
	}
	if (sendCount == 0) {
		printf(_("[%s] >> 发送用户名...\n"), "MentoHUST");
		fillEtherAddr(0x888E0100);
		nameLen = strlen(g.userName);
		*(u_int16_t *)(sendPacket+0x14) = htons(nameLen+5);
		*(u_int16_t *)(sendPacket+0x10) = htons(nameLen+5);
		sendPacket[0x12] = 0x02;
		sendPacket[0x13] = capBuf[0x13];
		sendPacket[0x16] = 0x01;
		memcpy(sendPacket+0x17, g.userName, nameLen);
		memcpy(sendPacket+0x17+nameLen, fillBuf, fillSize);
		setTimer(g.timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendChallengePacket(void)
{
	int nameLen = strlen(g.userName);
	if (g.startMode%3 == START_SAIER) {
		if (sendCount == 0) {
			printf(_("[%s] >> 发送密码...\n"), "MentoHUST");
			*(u_int16_t *)(sendPacket+0x0E) = htons(0x0100);
			*(u_int16_t *)(sendPacket+0x10) = htons(nameLen+22);
			*(u_int16_t *)(sendPacket+0x14) = htons(nameLen+22);
			sendPacket[0x12] = 0x02;
			sendPacket[0x13] = capBuf[0x13];
			sendPacket[0x16] = 0x04;
			sendPacket[0x17] = 16;
			memcpy(sendPacket+0x18, checkPass(capBuf[0x13], capBuf+0x18, capBuf[0x17]), 16);
			memcpy(sendPacket+0x28, g.userName, nameLen);
			setTimer(g.timeout);
		}
		return pcap_sendpacket(hPcap, sendPacket, nameLen+40);
	}
	if (sendCount == 0) {
		printf(_("[%s] >> 发送密码...\n"), "MentoHUST");
		fillMd5Packet(capBuf+0x18);
		fillEtherAddr(0x888E0100);
		*(u_int16_t *)(sendPacket+0x14) = htons(nameLen+22);
		*(u_int16_t *)(sendPacket+0x10) = htons(nameLen+22);
		sendPacket[0x12] = 0x02;
		sendPacket[0x13] = capBuf[0x13];
		sendPacket[0x16] = 0x04;
		sendPacket[0x17] = 16;
		memcpy(sendPacket+0x18, checkPass(capBuf[0x13], capBuf+0x18, capBuf[0x17]), 16);
		memcpy(sendPacket+0x28, g.userName, nameLen);
		memcpy(sendPacket+0x28+nameLen, fillBuf, fillSize);
		setTimer(g.timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendEchoPacket(void)
{
	if (g.startMode%3 == START_SAIER) {
		*(u_int16_t *)(sendPacket+0x0E) = htons(0x0106);
		*(u_int16_t *)(sendPacket+0x10) = 0;
		memset(sendPacket+0x12, 0xa5, 42);
		switchState(ID_WAITECHO);
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	if (sendCount == 0) {
		static const u_char echo[] = {
			0x00,0x1E,0xFF,0xFF,0x37,0x77,0x7F,0x9F,0xFF,0xFF,0xD9,0x13,0xFF,0xFF,0x37,0x77,
			0x7F,0x9F,0xFF,0xFF,0xF7,0x2B,0xFF,0xFF,0x37,0x77,0x7F,0x3F,0xFF
		};
		printf(_("[%s] >> 为了保持在线发送心跳包...\n"), "MentoHUST");
		fillEtherAddr(0x888E01BF);
		memcpy(sendPacket+0x10, echo, sizeof(echo));
		setTimer(g.echoInterval);
	}
	fillEchoPacket(sendPacket);
	return pcap_sendpacket(hPcap, sendPacket, 0x2D);
}

static int sendLogoffPacket(void)
{
	setTimer(0);
	if (g.startMode%3 == START_SAIER) {
		*(u_int16_t *)(sendPacket+0x0E) = htons(0x0102);
		*(u_int16_t *)(sendPacket+0x10) = 0;
		memset(sendPacket+0x12, 0xa5, 42);
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	fillStartPacket();
	fillEtherAddr(0x888E0102);
	memcpy(sendPacket+0x12, fillBuf, fillSize);
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int waitEchoPacket(void)
{
	if (sendCount == 0) setTimer(g.echoInterval);
	return 0;
}

#ifndef NO_ARP
static void sendArpPacket(void)
{
	u_char arpPacket[0x3C] = {
		0xff,0xff,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x06,0x00,0x01,
		0x08,0x00,0x06,0x04,0x00};

	if (g.gateMAC[0] != 0xFF) {
		memcpy(arpPacket, g.gateMAC, 6);
		memcpy(arpPacket+0x06, g.localMAC, 6);
		arpPacket[0x15]=0x02;
		memcpy(arpPacket+0x16, g.localMAC, 6);
		memcpy(arpPacket+0x1c, &g.ip.s_addr, 4);
		memcpy(arpPacket+0x20, g.gateMAC, 6);
		memcpy(arpPacket+0x26, &g.gateway.s_addr, 4);
		pcap_sendpacket(hPcap, arpPacket, 0x3C);
	}
	memset(arpPacket, 0xFF, 6);
	memcpy(arpPacket+0x06, g.localMAC, 6);
	arpPacket[0x15]=0x01;
	memcpy(arpPacket+0x16, g.localMAC, 6);
	memcpy(arpPacket+0x1c, &g.ip.s_addr, 4);
	memset(arpPacket+0x20, 0, 6);
	memcpy(arpPacket+0x26, &g.gateway.s_addr, 4);
	pcap_sendpacket(hPcap, arpPacket, 0x2A);
}
#endif
