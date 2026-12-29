/*
 * PE/SuConfig/mpf client-check algorithms, adapted from upstream mentohust.
 * This covers the Ruijie 802.1x check used by AuthType=0 and by the V2_check
 * path. Dr.COM/iNode PE parsers (DrAuthSvr.dll, iNode.vif) are reconstructed
 * separately in drcom.c / inode.c from the firmware disassembly.
 */
#include "mycheck.h"
#include "md5.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLIENT_PATH_SIZE 256

long loadFile(char **buf, const char *fileName);

/* PE structures (little-endian, matching Windows on-disk layout). */
#pragma pack(push,1)
typedef struct {
	WORD e_magic; WORD e_cblp; WORD e_cp; WORD e_crlc; WORD e_cparhdr;
	WORD e_minalloc; WORD e_maxalloc; WORD e_ss; WORD e_sp; WORD e_csum;
	WORD e_ip; WORD e_cs; WORD e_lfarlc; WORD e_ovno; WORD e_res[4];
	WORD e_oemid; WORD e_oeminfo; WORD e_res2[10]; LONG e_lfanew;
} IMAGE_DOS_HEADER;

typedef struct {
	WORD Machine; WORD NumberOfSections; DWORD TimeDateStamp;
	DWORD PointerToSymbolTable; DWORD NumberOfSymbols;
	WORD SizeOfOptionalHeader; WORD Characteristics;
} IMAGE_FILE_HEADER;

typedef struct { DWORD VirtualAddress; DWORD Size; } IMAGE_DATA_DIRECTORY;

typedef struct {
	WORD Magic; BYTE MajorLinkerVersion; BYTE MinorLinkerVersion;
	DWORD SizeOfCode; DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData;
	DWORD AddressOfEntryPoint; DWORD BaseOfCode; DWORD BaseOfData;
	DWORD ImageBase; DWORD SectionAlignment; DWORD FileAlignment;
	WORD MajorOperatingSystemVersion; WORD MinorOperatingSystemVersion;
	WORD MajorImageVersion; WORD MinorImageVersion;
	WORD MajorSubsystemVersion; WORD MinorSubsystemVersion;
	DWORD Win32VersionValue; DWORD SizeOfImage; DWORD SizeOfHeaders;
	DWORD CheckSum; WORD Subsystem; WORD DllCharacteristics;
	DWORD SizeOfStackReserve; DWORD SizeOfStackCommit;
	DWORD SizeOfHeapReserve; DWORD SizeOfHeapCommit;
	DWORD LoaderFlags; DWORD NumberOfRvaAndSizes;
	IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER;

typedef struct {
	char Name[8];
	union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
	DWORD VirtualAddress; DWORD SizeOfRawData; DWORD PointerToRawData;
	DWORD PointerToRelocations; DWORD PointerToLinenumbers;
	WORD NumberOfRelocations; WORD NumberOfLinenumbers; DWORD Characteristics;
} IMAGE_SECTION_HEADER;

typedef struct {
	DWORD signature;
	IMAGE_FILE_HEADER _head;
	IMAGE_OPTIONAL_HEADER opt_head;
	IMAGE_SECTION_HEADER section_header[8];
} PE_HEADER_MAP;

typedef struct {
	union {
		struct { DWORD NameOffset:31; DWORD NameIsString:1; };
		DWORD Name;
		WORD Id;
	};
	union {
		DWORD OffsetToData;
		struct { DWORD OffsetToDirectory:31; DWORD DataIsDirectory:1; };
	};
} IMAGE_RESOURCE_DIRECTORY_ENTRY;

typedef struct {
	DWORD Characteristics; DWORD TimeDateStamp;
	WORD MajorVersion; WORD MinorVersion;
	WORD NumberOfNamedEntries; WORD NumberOfIdEntries;
	IMAGE_RESOURCE_DIRECTORY_ENTRY DirectoryEntries[];
} IMAGE_RESOURCE_DIRECTORY;

typedef struct { DWORD OffsetToData; DWORD Size; DWORD CodePage; DWORD Reserved; } IMAGE_RESOURCE_DATA_ENTRY;

typedef struct {
	DWORD dwSignature; DWORD dwStrucVersion;
	DWORD dwFileVersionMS; DWORD dwFileVersionLS;
	DWORD dwProductVersionMS; DWORD dwProductVersionLS;
	DWORD dwFileFlagsMask; DWORD dwFileFlags; DWORD dwFileOS;
	DWORD dwFileType; DWORD dwFileSubtype;
	DWORD dwFileDateMS; DWORD dwFileDateLS;
} VS_FIXEDFILEINFO;
#pragma pack(pop)

#define IMAGE_SCN_CNT_CODE   0x00000020
#define IMAGE_SCN_MEM_EXECUTE 0x20000000

static BYTE *bin_8021x = NULL;
static DWORD size_8021x;

static void hex_to_str(const BYTE *a, char *b, int hexsize, int upper)
{
	static const char hex[][17] = {"0123456789ABCDEF", "0123456789abcdef"};
	char *q = b;
	int i;
	for (i=0; i<hexsize; i++) {
		*q++ = hex[upper][a[i]>>4];
		*q++ = hex[upper][a[i]&0xf];
	}
	*q = 0;
}

static BYTE *ReadCode(const char *file, DWORD *size)
{
	BYTE *data = NULL;
	FILE *fp;
	int i;
	PE_HEADER_MAP *hpe;

	if ((fp=fopen(file, "rb")) == NULL) goto fileError;
	data = malloc(0x1000);
	if (!data) goto fileError;
	if (fread(data, 0x1000, 1, fp) < 1) goto fileError;

	hpe = (PE_HEADER_MAP *)(data + ((IMAGE_DOS_HEADER *)data)->e_lfanew);
	for (i=0; i<hpe->_head.NumberOfSections; i++) {
		if (hpe->section_header[i].Characteristics & (IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_CNT_CODE)) {
			fseek(fp, hpe->section_header[i].PointerToRawData, SEEK_SET);
			*size = hpe->section_header[i].SizeOfRawData;
			free(data);
			data = malloc(*size);
			if (!data) goto fileError;
			if (fread(data, *size, 1, fp) < 1) goto fileError;
			fclose(fp);
			return data;
		}
	}
fileError:
	if (fp) fclose(fp);
	if (data) free(data);
	return NULL;
}

static BYTE *ReadCode2(const char *dataFile, DWORD *size)
{
	BYTE Buf[16], *buf = Buf;
	FILE *fp = NULL;
	if ((fp=fopen(dataFile, "rb"))==NULL || fread(buf, 16, 1, fp)<1) goto fileError;
	*size = *(UINT4 *)buf ^ *(UINT4 *)(buf+4);
	if ((int)*size <= 0) goto fileError;
	buf = malloc(*size+0x100);
	if (!buf) goto fileError;
	if (fread(buf, *size, 1, fp) < 1) { free(buf); goto fileError; }
	fclose(fp);
	return buf;
fileError:
	if (fp) fclose(fp);
	return NULL;
}

static void decode_dat(BYTE *src, BYTE *dst, int src_len, int dst_len)
{
	BYTE tmp[0x8000], *sp, *dp, *s_end = src+src_len+1, *d_end = dst+dst_len, s, d;
	int i;
	DWORD m = 0, n = 0;
	memset(tmp, 0x20, sizeof(tmp));
	for (i=0; i<src_len; i++) src[i] = 255 - src[i];
	for (sp=src, dp=dst, s=*sp++; sp<s_end; s=*sp++) {
		for (i=0; i<8; i++) {
			d = 1<<i;
			if ((s&d)==0) {
				d = *sp++;
				if (sp >= s_end) return;
				tmp[(m<<7)^n] = d;
			} else {
				d = tmp[(m<<7)^n];
			}
			*dp++ = d;
			if (dp >= d_end) return;
			m = n; n = d;
		}
	}
}

int decodeConfig(const char *file, BYTE *dbuf, int dsize)
{
	char *sbuf;
	int ssize = loadFile(&sbuf, file);
	if (ssize < 0) return -1;
	decode_dat((BYTE *)sbuf, dbuf, ssize, dsize);
	free(sbuf);
	return 0;
}

void check_free(void)
{
	if (bin_8021x) { free(bin_8021x); bin_8021x = NULL; }
}

int check_init(const char *dataFile)
{
	char name[CLIENT_PATH_SIZE];
	char *p;
	check_free();
	strncpy(name, dataFile, sizeof(name)-1);
	name[sizeof(name)-1] = '\0';
	p = strrchr(name, '/');
	if (p) p++; else p = name;
	strcpy(p, "8021x.exe");
	if ((bin_8021x=ReadCode(name, &size_8021x))==NULL
		&& (bin_8021x=ReadCode2(dataFile, &size_8021x))==NULL)
		return -1;
	return 0;
}

void V2_check(const BYTE *seed, char *final_str)
{
	int i, size = size_8021x / 8;
	BYTE table[144], *md5Dig, *b8021x = malloc(size+16);
	memcpy(b8021x, seed, 16);
	for (i=0; i<8; i++) {
		memcpy(b8021x+16, bin_8021x+size*i, size);
		md5Dig = ComputeHash(b8021x, size+16);
		table[18*i] = seed[2*i];
		memcpy(table+18*i+1, md5Dig, 16);
		table[18*i+17] = seed[2*i+1];
	}
	free(b8021x);
	md5Dig = ComputeHash(table, 144);
	hex_to_str(md5Dig, final_str, 16, 1);
}

DWORD getVer(const char *file)
{
	FILE *fp;
	BYTE *data = NULL;
	int i, j;
	size_t k;
	DWORD size, VirtualAddress;
	PE_HEADER_MAP *hpe;
	IMAGE_RESOURCE_DIRECTORY *prd;
	IMAGE_RESOURCE_DATA_ENTRY *prde;
	VS_FIXEDFILEINFO fixed;

	if ((fp=fopen(file, "rb"))==NULL) goto fileError;
	data = malloc(0x1000);
	if (!data) goto fileError;
	if (fread(data, 0x1000, 1, fp) < 1) goto fileError;

	hpe = (PE_HEADER_MAP *)(data + ((IMAGE_DOS_HEADER *)data)->e_lfanew);
	for (i=hpe->_head.NumberOfSections-1; i>=0; i--) {
		if (memcmp(hpe->section_header[i].Name, ".rsrc", 5)==0) {
			fseek(fp, hpe->section_header[i].PointerToRawData, SEEK_SET);
			size = hpe->section_header[i].SizeOfRawData;
			VirtualAddress = hpe->section_header[i].VirtualAddress;
			free(data);
			data = malloc(size);
			if (!data || fread(data, size, 1, fp) < 1) goto fileError;
			prd = (IMAGE_RESOURCE_DIRECTORY *)data;
			for (j=0; j<prd->NumberOfIdEntries; j++) {
				if (prd->DirectoryEntries[j].Id==16 && prd->DirectoryEntries[j].NameIsString==0) {
					prd = (IMAGE_RESOURCE_DIRECTORY *)(data + prd->DirectoryEntries[j].OffsetToDirectory);
					prd = (IMAGE_RESOURCE_DIRECTORY *)(data + prd->DirectoryEntries[0].OffsetToDirectory);
					prde = (IMAGE_RESOURCE_DATA_ENTRY *)(data + prd->DirectoryEntries[0].OffsetToData);
					/* A VERSIONINFO resource starts with a variable-length
					 * VS_VERSION_INFO header and UTF-16 key.  The old code cast
					 * that header directly to VS_FIXEDFILEINFO and therefore read
					 * characters from the key as a bogus client version. */
					if (prde->OffsetToData >= VirtualAddress
						&& prde->OffsetToData - VirtualAddress < size) {
						DWORD offset = prde->OffsetToData - VirtualAddress;
						DWORD available = size - offset;
						if (prde->Size < available) available = prde->Size;
						for (k=0; k + sizeof(fixed) <= available; k++) {
							memcpy(&fixed, data + offset + k, sizeof(fixed));
							if (fixed.dwSignature == 0xFEEF04BD) {
								DWORD version = fixed.dwFileVersionMS;
								fclose(fp); free(data);
								return version;
							}
						}
					}
					goto fileError;
				}
			}
			goto fileError;
		}
	}
fileError:
	if (fp) fclose(fp);
	if (data) free(data);
	return (DWORD)-1;
}
