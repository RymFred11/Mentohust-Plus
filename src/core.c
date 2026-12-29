/*
 * Configuration loading, pcap setup, packet dispatch and daemon control.
 *
 * The command-line/ini parameter set is the GS firmware superset:
 *   -z AuthType, -y PortalIP, -au UploadVer, -av UploadIP,
 *   -am Dr8021x, -an plaintext pass, -ac RjCheckVersion, plus all upstream
 *   options. Service script /usr/bin/mentohust-service.sh writes these keys.
 */
#include "core.h"
#include "i18n.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <termios.h>
#include <errno.h>

#define D_TIMEOUT       8
#define D_ECHOINTERVAL  0
#define D_RESTARTWAIT   15
#define D_STARTMODE     0
#define D_DHCPMODE      0
#define D_DAEMONMODE    0
#define D_MAXFAIL       8
#define D_SERVICE       0
#define D_DHCPSCRIPT    "udhcpc -i"
#define CFG_FILE_JFFS   "/jffs/etc/mentohust.conf"
#define CFG_FILE_TMP    "/tmp/root/mentohust.conf"

struct mentohust g;
int lockfd = -1;

static const char *CFG = "MentoHUST";

static void showHelp(const char *fileName);
static int  openPcap(void);
static void printConfig(void);
static void checkRunning(int exitFlag, int daemonMode);
static void pcap_handle(u_char *user, const struct pcap_pkthdr *h, const u_char *buf);
static void showRuijieMsg(const u_char *buf, unsigned bufLen);

static int parseMac(const char *text, u_char mac[6])
{
	unsigned value[6];
	int end = 0, i;
	if (text == NULL || sscanf(text, "%2x:%2x:%2x:%2x:%2x:%2x%n",
		&value[0], &value[1], &value[2], &value[3], &value[4], &value[5],
		&end) != 6 || text[end] != '\0')
		return -1;
	for (i=0; i<6; i++) {
		if (value[i] > 0xff) return -1;
		mac[i] = (u_char)value[i];
	}
	return 0;
}

static void setRuntimePaths(void)
{
	snprintf(g.lockFile, sizeof(g.lockFile), "/var/run/mentohust-%s.pid", g.nic);
	snprintf(g.logFile, sizeof(g.logFile),
		"/tmp/mentohust/mentohust-%s.txt", g.nic);
	snprintf(g.statusFile, sizeof(g.statusFile),
		"/tmp/state/ifstate/%s-ok.sta", g.nic);
	mkdir("/tmp/mentohust", 0755);
}

void setAuthState(int online)
{
	int fd;
	if (g.statusFile[0] == '\0') return;
	if (!online) {
		unlink(g.statusFile);
		return;
	}
	mkdir("/tmp/state", 0755);
	mkdir("/tmp/state/ifstate", 0755);
	fd = open(g.statusFile, O_WRONLY|O_CREAT|O_TRUNC, 0644);
	if (fd >= 0) {
		(void)write(fd, "ok", 2);
		close(fd);
	}
}

static int readFile(int *daemonMode)
{
	char *buf, tmp[32];
	char v[32], mac[32];
	unsigned vv[2];
	const char *configFile = access(CFG_FILE_JFFS, R_OK) == 0
		? CFG_FILE_JFFS : CFG_FILE_TMP;

	if (loadFile(&buf, configFile) < 0) return -1;

	getString(buf, CFG, "Username", "", g.userName, sizeof(g.userName));
	getString(buf, CFG, "Password", "", g.password, sizeof(g.password));
	getString(buf, CFG, "Nic", "", g.nic, sizeof(g.nic));
	getString(buf, CFG, "Datafile", "", g.dataFile, sizeof(g.dataFile));
	getString(buf, CFG, "DhcpScript", D_DHCPSCRIPT, g.dhcpScript, sizeof(g.dhcpScript));

	getString(buf, CFG, "Version", "0.00", tmp, sizeof(tmp));
	if (strlen(tmp) >= 3 && sscanf(tmp, "%u.%u", &vv[0], &vv[1])==2 && vv[0]!=0) {
		g.version[0]=vv[0]; g.version[1]=vv[1]; g.bufType=1;
	}
	getString(buf, CFG, "RjCheckVersion", "", tmp, sizeof(tmp));
	if (tmp[0] == '\0')
		getString(buf, CFG, "RjCkVersion", "0.00", tmp, sizeof(tmp));
	if (strlen(tmp) >= 3 && sscanf(tmp, "%u.%u", &vv[0], &vv[1])==2) {
		g.rjCkVersion[0]=vv[0]; g.rjCkVersion[1]=vv[1];
	}

	getString(buf, CFG, "IP", "0.0.0.0", v, sizeof(v));      g.ip.s_addr = inet_addr(v);
	getString(buf, CFG, "Mask", "0.0.0.0", v, sizeof(v));    g.mask.s_addr = inet_addr(v);
	getString(buf, CFG, "Gateway", "0.0.0.0", v, sizeof(v)); g.gateway.s_addr = inet_addr(v);
	getString(buf, CFG, "DNS", "0.0.0.0", v, sizeof(v));     g.dns.s_addr = inet_addr(v);
	getString(buf, CFG, "PingHost", "0.0.0.0", v, sizeof(v));g.pingHost.s_addr = inet_addr(v);
	getString(buf, CFG, "PortalIP", "0.0.0.0", v, sizeof(v));g.portalIP.s_addr = inet_addr(v);

	g.timeout       = getInt(buf, CFG, "Timeout", D_TIMEOUT) % 100;
	g.echoInterval  = getInt(buf, CFG, "EchoInterval", D_ECHOINTERVAL) % 1000;
	g.restartWait   = getInt(buf, CFG, "RestartWait", D_RESTARTWAIT) % 10000;
	g.startMode     = getInt(buf, CFG, "StartMode", D_STARTMODE) % 4;
	g.dhcpMode      = getInt(buf, CFG, "DhcpMode", D_DHCPMODE) % 4;
	g.service       = getInt(buf, CFG, "Service", D_SERVICE) % 2;
	*daemonMode     = getInt(buf, CFG, "DaemonMode", D_DAEMONMODE) % 4;
	g.maxFail       = getInt(buf, CFG, "MaxFail", D_MAXFAIL);

	g.authType      = getInt(buf, CFG, "AuthType", 0);
	g.pktType       = getInt(buf, CFG, "PktType", 0) % 2;
	g.uploadVer     = getInt(buf, CFG, "UploadVer", 1) % 2;
	g.uploadIP      = getInt(buf, CFG, "UploadIP", 1) % 2;
	g.dr8021x       = getInt(buf, CFG, "Dr8021x", 0) % 2;
	g.plaintextPass = getInt(buf, CFG, "UsePlainTextPass", 0) % 2;
	g.useStaticDhcp = getInt(buf, CFG, "UseStaticDhcp", 0);
	g.forceGateMAC  = getInt(buf, CFG, "ForceGatewayMAC", 0);
	getString(buf, CFG, "GateMAC", "", mac, sizeof(mac));
	if (mac[0] == '\0')
		getString(buf, CFG, "GatewayMAC", "", mac, sizeof(mac));
	if (mac[0] != '\0' && parseMac(mac, g.gateMAC) == 0)
		g.gateMacConfigured = 1;
	g.showNotify    = 20;
	free(buf);
	return 0;
}

static void readArg(int argc, char **argv, int *saveFlag, int *exitFlag, int *daemonMode)
{
	char *str, c;
	int i;
	char v[32];
	for (i=1; i<argc; i++) {
		str = argv[i];
		if (str[0]!='-' && str[0]!='/') continue;
		c = str[1];
		if (c=='h' || c=='?' || strcmp(str,"--help")==0) showHelp(argv[0]);
		else if (c=='q') { printSuConfig(str+2); exit(EXIT_SUCCESS); }
		else if (c=='w') *saveFlag = 1;
		else if (c=='k') { *exitFlag = strlen(str)>2 ? 2 : 1; if (*exitFlag==1) return; }
		else if (strlen(str) > 2) {
			/* Extended switches must precede the one-letter -a switch. */
			if (!strncmp(str,"-ap",3)) g.pktType = atoi(str+3) % 2;
			else if (!strncmp(str,"-au",3)) g.uploadVer = atoi(str+3) % 2;
			else if (!strncmp(str,"-av",3)) g.uploadIP = atoi(str+3) % 2;
			else if (!strncmp(str,"-am",3)) g.dr8021x = atoi(str+3) % 2;
			else if (!strncmp(str,"-an",3)) g.plaintextPass = atoi(str+3) % 2;
			else if (!strncmp(str,"-ac",3)) {
				unsigned vv[2];
				if (sscanf(str+3,"%u.%u",&vv[0],&vv[1])==2) {
					g.rjCkVersion[0]=vv[0]; g.rjCkVersion[1]=vv[1];
				}
			}
			else if (c=='u') strncpy(g.userName, str+2, sizeof(g.userName)-1);
			else if (c=='p') strncpy(g.password, str+2, sizeof(g.password)-1);
			else if (c=='n') strncpy(g.nic, str+2, sizeof(g.nic)-1);
			else if (c=='f') strncpy(g.dataFile, str+2, sizeof(g.dataFile)-1);
			else if (c=='c') strncpy(g.dhcpScript, str+2, sizeof(g.dhcpScript)-1);
			else if (c=='v' && strlen(str+2)>=3) {
				unsigned ver[2];
				if (sscanf(str+2,"%u.%u",&ver[0],&ver[1])==2) {
					if (ver[0]==0) g.bufType=0;
					else { g.version[0]=ver[0]; g.version[1]=ver[1]; g.bufType=1; }
				}
			}
			else if (c=='i') { strncpy(v,str+2,sizeof(v)-1); g.ip.s_addr=inet_addr(v); }
			else if (c=='m') { strncpy(v,str+2,sizeof(v)-1); g.mask.s_addr=inet_addr(v); }
			else if (c=='g') { strncpy(v,str+2,sizeof(v)-1); g.gateway.s_addr=inet_addr(v); }
			else if (c=='x' && parseMac(str+2, g.gateMAC)==0) {
				g.forceGateMAC=1; g.gateMacConfigured=1;
			}
			else if (c=='s') { strncpy(v,str+2,sizeof(v)-1); g.dns.s_addr=inet_addr(v); }
			else if (c=='o') { strncpy(v,str+2,sizeof(v)-1); g.pingHost.s_addr=inet_addr(v); }
			else if (c=='y') { strncpy(v,str+2,sizeof(v)-1); g.portalIP.s_addr=inet_addr(v); }
			else if (c=='t') g.timeout = atoi(str+2) % 100;
			else if (c=='e') g.echoInterval = atoi(str+2) % 1000;
			else if (c=='r') g.restartWait = atoi(str+2) % 10000;
			else if (c=='a') g.startMode = atoi(str+2) % 4;
			else if (c=='d') g.dhcpMode = atoi(str+2) % 4;
			else if (c=='S') g.service = atoi(str+2) % 2;
			else if (c=='b') *daemonMode = atoi(str+2) % 4;
			else if (c=='l') g.maxFail = atoi(str+2);
			else if (c=='z') g.authType = atoi(str+2);
		}
	}
}

static void showHelp(const char *fileName)
{
	printf(_(
		"用法:\t%s [-选项][参数]\n"
		"\t-h 帮助  -k 退出/重启  -w 保存参数\n"
		"\t-u 用户名 -p 密码 -n 网卡\n"
		"\t-i IP -m 掩码 -g 网关 -s DNS -o Ping主机\n"
		"\t-t 超时 -e 心跳 -r 失败等待 -l 失败次数\n"
		"\t-a 组播(0标准 1锐捷 2赛尔 3广播)\n"
		"\t-ap 包类型(0单播 1组播) -x 网关MAC\n"
		"\t-d DHCP(0不使用 1二次认证 2认证后 3认证前)\n"
		"\t-b 后台(0否 1关闭输出 2保留输出 3写文件)\n"
		"\t-v 版本号 -f 数据文件 -c DHCP脚本 -q 显示SuConfig\n"
		"\t-z 认证类型(0锐捷 1iNode 2H3C 3drcom 4drcom-8021x 5drcom-socket)\n"
		"\t-y PortalIP -au 上传iNode版本 -av 上传iNodeIP\n"
		"\t-am drcom用8021x udp -an iNode明文密码 -ac 锐捷校验版本\n"),
		fileName);
	exit(EXIT_SUCCESS);
}

static void printConfig(void)
{
	static const char *addr[] = {"标准","锐捷","赛尔"};
	static const char *dhcp[] = {"不使用","二次认证","认证后","认证前"};
	static const char *auth[] = {"锐捷","iNode","H3C Portal","dr.com","dr.com(802.1x)","dr.com(Socket)"};
	printf(_("[%s] ** 用户名:\t%s\n"), "MentoHUST", g.userName);
	printf(_("[%s] ** 网卡: \t%s\n"), "MentoHUST", g.nic);
	printf(_("[%s] ** 认证类型:\t%s\n"), "MentoHUST", auth[g.authType%6]);
	if (g.portalIP.s_addr && g.portalIP.s_addr != 0xFFFFFFFF)
		printf(_("[%s] ** Portal地址:\t%s\n"), "MentoHUST", inet_ntoa(g.portalIP));
	if (g.gateway.s_addr) printf(_("[%s] ** 网关地址:\t%s\n"), "MentoHUST", inet_ntoa(g.gateway));
	printf(_("[%s] ** 认证超时:\t%u秒\n"), "MentoHUST", g.timeout);
	printf(_("[%s] ** 心跳间隔:\t%u秒\n"), "MentoHUST", g.echoInterval);
	printf(_("[%s] ** 失败等待:\t%u秒\n"), "MentoHUST", g.restartWait);
	if (g.maxFail) printf(_("[%s] ** 允许失败:\t%u次\n"), "MentoHUST", g.maxFail);
	printf(_("[%s] ** 组播地址:\t%s\n"), "MentoHUST", g.startMode%3 < 3 ? addr[g.startMode%3] : "广播");
	printf(_("[%s] ** DHCP方式:\t%s\n"), "MentoHUST", dhcp[g.dhcpMode%4]);
	if (g.bufType >= 2) printf(_("[%s] ** 数据文件:\t%s\n"), "MentoHUST", g.dataFile);
	if (g.dhcpMode) printf(_("[%s] ** DHCP脚本:\t%s\n"), "MentoHUST", g.dhcpScript);
}

static int openPcap(void)
{
	char errbuf[PCAP_ERRBUF_SIZE], buf[256], *fmt;
	struct bpf_program fcode;
	if ((hPcap = pcap_open_live(g.nic, 2048, g.startMode>=3, 1000, errbuf))==NULL) {
		printf(_("[%s] !! 打开网卡%s失败: %s\n"), "MentoHUST", g.nic, errbuf);
		return -1;
	}
	fmt = (char *)formatHex(g.localMAC, 6);
#ifndef NO_ARP
	snprintf(buf, sizeof(buf),
		"((ether proto 0x888e and (ether dst %s or ether dst 01:80:c2:00:00:03)) "
		"or ether proto 0x0806) and not ether src %s", fmt, fmt);
#else
	snprintf(buf, sizeof(buf),
		"ether proto 0x888e and (ether dst %s or ether dst 01:80:c2:00:00:03) "
		"and not ether src %s", fmt, fmt);
#endif
	if (pcap_compile(hPcap, &fcode, buf, 0, 0xffffffff)==-1
		|| pcap_setfilter(hPcap, &fcode)==-1) {
		printf(_("[%s] !! 设置pcap过滤器失败: %s\n"), "MentoHUST", pcap_geterr(hPcap));
		return -1;
	}
	pcap_freecode(&fcode);
	return 0;
}

static void checkRunning(int exitFlag, int daemonMode)
{
	char buf[32];
	pid_t pid;
	int sig;
	lockfd = open(g.lockFile, O_RDWR|O_CREAT, 0644);
	if (lockfd < 0) { perror("lock"); exit(1); }
	if (flock(lockfd, LOCK_EX|LOCK_NB) < 0) {
		if (errno == EWOULDBLOCK) {
			if (exitFlag) {
				if (read(lockfd, buf, sizeof(buf)-1) > 0) {
					buf[sizeof(buf)-1] = '\0';
					pid = atoi(buf);
					sig = (exitFlag == 2) ? SIGHUP : SIGTERM;
					printf(_("[%s] >> 发送退出信号...\n"), "MentoHUST");
					kill(pid, sig);
				}
				exit(EXIT_SUCCESS);
			}
			printf(_("[%s] !! MentoHUST已经运行!\n"), "MentoHUST");
			exit(EXIT_FAILURE);
		}
		perror("flock"); exit(1);
	}
	if (exitFlag) {
		printf(_("[%s] !! 没有正在运行的MentoHUST实例。\n"), "MentoHUST");
		close(lockfd);
		lockfd = -1;
		unlink(g.lockFile);
		exit(EXIT_SUCCESS);
	}
	if (daemonMode) {
		printf(_("[%s] >> 进入后台运行模式...\n"), "MentoHUST");
		if (daemon(0, (daemonMode+1)%2)) perror("daemon");
		else if (daemonMode == DAEMON_LOGFILE) {
			freopen(g.logFile, "w", stdout);
			setvbuf(stdout, NULL, _IOLBF, BUFSIZ);
			freopen(g.logFile, "a", stderr);
		}
	}
	/* Record our (possibly post-daemon) pid for `mentohust -k`. */
	ftruncate(lockfd, 0);
	snprintf(buf, sizeof(buf), "%d\n", getpid());
	write(lockfd, buf, strlen(buf));
}

static void showRuijieMsg(const u_char *buf, unsigned bufLen)
{
	char *serverMsg;
	int length = buf[0x1b];
	if (length > 0) {
		for (serverMsg=(char *)(buf+0x1c); *serverMsg=='\r'||*serverMsg=='\n'; serverMsg++,length--);
		if ((int)strlen(serverMsg) < length) length = strlen(serverMsg);
		if (length>0 && (serverMsg=gbk2utf(serverMsg, length))!=NULL) {
			if (strlen(serverMsg))
				printf(_("[%s] $$ 系统提示:\t%s\n"), "MentoHUST", serverMsg);
			free(serverMsg);
		}
	}
	if ((length=0x1c+buf[0x1b]+0x69+39) < (int)bufLen) {
		serverMsg=(char *)(buf+length);
		if (buf[length-1]-2 > bufLen-length) length = bufLen-length;
		else length = buf[length-1]-2;
		for (; *serverMsg=='\r'||*serverMsg=='\n'; serverMsg++,length--);
		if (length>0 && (serverMsg=gbk2utf(serverMsg, length))!=NULL) {
			if (strlen(serverMsg))
				printf(_("[%s] $$ 计费提示:\t%s\n"), "MentoHUST", serverMsg);
			free(serverMsg);
		}
	}
}

static unsigned failCount = 0;

static void pcap_handle(u_char *user, const struct pcap_pkthdr *h, const u_char *buf)
{
	(void)user;
#ifndef NO_ARP
	if (buf[0x0c]==0x88 && buf[0x0d]==0x8e) {
#endif
		if (memcmp(g.destMAC, buf+6, 6)!=0 && g.startMode>2) return;
		capBuf = buf;
		if (buf[0x0F]==0x00 && buf[0x12]==0x01 && buf[0x16]==0x01) {
			if (g.startMode < 3) {
				memcpy(g.destMAC, buf+6, 6);
				printf(_("[%s] ** 认证MAC:\t%s\n"), "MentoHUST", formatHex(g.destMAC, 6));
				g.startMode += 3;
			}
			if (g.startMode==3 && memcmp(buf+0x17, "User name", 9)==0) g.startMode = 5;
			switchState(ID_IDENTITY);
		} else if (buf[0x0F]==0x00 && buf[0x12]==0x01 && buf[0x16]==0x04)
			switchState(ID_CHALLENGE);
		else if (buf[0x0F]==0x00 && buf[0x12]==0x03) {
			printf(_("[%s] >> 认证成功!\n"), "MentoHUST");
			setAuthState(1);
			failCount = 0;
			if (!(g.startMode%3 == 2)) { getEchoKey(buf); showRuijieMsg(buf, h->caplen); }
			if (g.dhcpMode==DHCP_SECONDARY || g.dhcpMode==DHCP_POSTAUTH)
				switchState(ID_DHCP);
			else if (g.startMode%3 == 2) switchState(ID_WAITECHO);
			else switchState(ID_ECHO);
		} else if (buf[0x0F] == 0x05)
			switchState(ID_ECHO);
		else if (buf[0x0F]==0x00 && buf[0x12]==0x04) {
			if (state==ID_WAITECHO || state==ID_ECHO) {
				setAuthState(0);
				printf(_("[%s] >> 认证掉线，开始重连!\n"), "MentoHUST");
				switchState(ID_START);
			} else if (buf[0x1b]!=0 || g.startMode%3==2) {
				setAuthState(0);
				printf(_("[%s] >> 认证失败!\n"), "MentoHUST");
				if (g.startMode%3 != 2) showRuijieMsg(buf, h->caplen);
				if (g.maxFail && ++failCount>=g.maxFail) {
					printf(_("[%s] >> 连续认证失败%u次，退出。\n"), "MentoHUST", g.maxFail);
					exit(EXIT_SUCCESS);
				}
				restart();
			} else switchState(ID_START);
		}
#ifndef NO_ARP
	} else if (g.gateMAC[0]!=0xFE && buf[0x0c]==0x08 && buf[0x0d]==0x06) {
		if (*(u_int32_t *)(buf+0x1c) == g.gateway.s_addr) {
			if (g.gateMAC[0] == 0xFF) {
				memcpy(g.gateMAC, buf+0x16, 6);
				printf(_("[%s] ** 网关MAC:\t%s\n"), "MentoHUST", formatHex(g.gateMAC, 6));
			} else if (buf[0x15]==0x02 && g.ip.s_addr && memcmp(&g.ip.s_addr, buf+0x26, 4)==0
				&& memcmp(g.gateMAC, buf+0x16, 6)!=0) {
				printf(_("[%s] ** ARP欺骗:\t%s\n"), "MentoHUST", formatHex(buf+0x16, 6));
			}
		}
	}
#endif
}

static volatile int alarmFail = 0;
static void sig_handle(int sig)
{
	if (sig == SIGALRM) {
		if (switchState(state) == -1) { pcap_breakloop(hPcap); alarmFail = 1; }
	} else {
		pcap_breakloop(hPcap);
	}
}

static void exit_handle(void)
{
	setAuthState(0);
	if (state != ID_DISCONNECT) switchState(ID_DISCONNECT);
	if (hPcap) pcap_close(hPcap);
	if (fillBuf) free(fillBuf);
	if (lockfd > -1) {
		close(lockfd);
		unlink(g.lockFile);
	}
	printf(_("[%s] >> 认证已退出。\n"), "MentoHUST");
}

void initConfig(int argc, char **argv)
{
	int saveFlag = 0, exitFlag = 0, daemonMode = D_DAEMONMODE;

	memset(&g, 0, sizeof(g));
	g.timeout = D_TIMEOUT; g.echoInterval = D_ECHOINTERVAL; g.restartWait = D_RESTARTWAIT;
	g.startMode = D_STARTMODE; g.dhcpMode = D_DHCPMODE; g.maxFail = D_MAXFAIL;
	g.uploadVer = 1; g.uploadIP = 1; g.showNotify = 20;
	strncpy(g.dhcpScript, D_DHCPSCRIPT, sizeof(g.dhcpScript)-1);
	g.ip.s_addr = 0; g.mask.s_addr = 0; g.gateway.s_addr = 0;

	saveFlag = (readFile(&daemonMode)==0 ? 0 : 1);
	readArg(argc, argv, &saveFlag, &exitFlag, &daemonMode);

	if (g.nic[0]=='\0') {
		fprintf(stderr, _("[%s] !! 未指定网卡(-n)\n"), "MentoHUST");
		exit(EXIT_FAILURE);
	}
	if (g.userName[0]=='\0' || g.password[0]=='\0') {
		fprintf(stderr, _("[%s] !! 用户名/密码不能为空\n"), "MentoHUST");
		exit(EXIT_FAILURE);
	}
	setRuntimePaths();
	setAuthState(0);
	checkRunning(exitFlag, daemonMode);
	if (g.startMode%3==START_SAIER && g.gateway.s_addr==0) {
		g.gateway = g.ip;
		((u_char *)&g.gateway.s_addr)[3] = 0x02;
	}
	if (g.dhcpScript[0]=='\0') strcpy(g.dhcpScript, D_DHCPSCRIPT);

	newBuffer();
	printConfig();
	/* H3C Portal (AuthType=2) talks UDP directly and never opens pcap; the
	 * other backends (Ruijie/iNode/Dr.COM 802.1x) need a live capture handle. */
	if (g.authType != AUTH_H3C_PORTAL) {
		if (fillHeader()==-1 || openPcap()==-1) exit(EXIT_FAILURE);
	} else {
		if (fillHeader()==-1) exit(EXIT_FAILURE);
	}
	(void)saveFlag;
}

int ruijie_run(void)
{
	atexit(exit_handle);
	signal(SIGALRM, sig_handle);
	signal(SIGHUP,  sig_handle);
	signal(SIGINT,  sig_handle);
	signal(SIGQUIT, sig_handle);
	signal(SIGTSTP, sig_handle);
	signal(SIGTERM, sig_handle);
	if (g.dhcpMode == DHCP_PREAUTH) switchState(ID_DHCP);
	else switchState(ID_START);
	if (pcap_loop(hPcap, -1, pcap_handle, NULL) == -1) {
		if (alarmFail) {
			printf(_("[%s] !! 发送数据包失败，请检查网络连接!\n"), "MentoHUST");
			return 1;
		}
	}
	return 0;
}
