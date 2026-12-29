/* ini file reader/writer, adapted from upstream mentohust myini.c. */
#include "core.h"
#include "i18n.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef strnicmp
#define strnicmp strncasecmp
#endif

#define NOT_COMMENT(c) (c!=';' && c!='#')

static void getLine(const char *buf, int inStart, int *lineStart, int *lineEnd);
static int findKey(const char *buf, const char *section, const char *key,
	int *sectionStart, int *valueStart, unsigned long *valueSize);
static int getSection(const char *buf, int inStart);

long loadFile(char **buf, const char *fileName)
{
	FILE *fp = NULL;
	long size = 0;
	if ((fp=fopen(fileName, "rb")) == NULL)
		return -1;
	fseek(fp, 0, SEEK_END);
	size = ftell(fp);
	rewind(fp);
	*buf = malloc(size+1);
	if (!*buf) { fclose(fp); return -1; }
	(*buf)[size] = '\0';
	if (fread(*buf, size, 1, fp) < 1) {
		free(*buf);
		size = -1;
	}
	fclose(fp);
	return size;
}

static void getLine(const char *buf, int inStart, int *lineStart, int *lineEnd)
{
	int start, end;
	for (start=inStart; buf[start]==' '||buf[start]=='\t'||buf[start]=='\r'||buf[start]=='\n'; start++);
	for (end=start; buf[end]!='\r'&&buf[end]!='\n'&&buf[end]!='\0'; end++);
	*lineStart = start;
	*lineEnd = end;
}

static int findKey(const char *buf, const char *section, const char *key,
	int *sectionStart, int *valueStart, unsigned long *valueSize)
{
	int lineStart, lineEnd, i;
	for (*sectionStart=-1, lineEnd=0; buf[lineEnd]!='\0';) {
		getLine(buf, lineEnd, &lineStart, &lineEnd);
		if (buf[lineStart] == '[') {
			for (i=++lineStart; i<lineEnd && buf[i]!=']'; i++);
			if (i<lineEnd && strnicmp(buf+lineStart, section, i-lineStart)==0) {
				*sectionStart = lineStart-1;
				if (key == NULL) return -1;
			} else if (*sectionStart != -1)
				return -1;
		} else if (*sectionStart!=-1 && NOT_COMMENT(buf[lineStart])) {
			for (i=lineStart+1; i<lineEnd && buf[i]!='='; i++);
			if (i<lineEnd && strnicmp(buf+lineStart, key, i-lineStart)==0) {
				*valueStart = i+1;
				*valueSize = lineEnd-*valueStart;
				return 0;
			}
		}
	}
	return -1;
}

int getString(const char *buf, const char *section, const char *key,
	const char *defaultValue, char *value, unsigned long size)
{
	int sectionStart, valueStart;
	unsigned long valueSize;
	if (findKey(buf, section, key, &sectionStart, &valueStart, &valueSize)!=0 || valueSize==0) {
		strncpy(value, defaultValue, size);
		value[size-1] = '\0';
		return -1;
	}
	if (size-1 < valueSize) valueSize = size-1;
	memset(value, 0, size);
	strncpy(value, buf+valueStart, valueSize);
	return 0;
}

int getInt(const char *buf, const char *section, const char *key, int defaultValue)
{
	char value[21] = {0};
	getString(buf, section, key, "", value, sizeof(value));
	if (value[0]=='\0') return defaultValue;
	return atoi(value);
}

void setString(char **buf, const char *section, const char *key, const char *value)
{
	int sectionStart, valueStart;
	unsigned long valueSize;
	char *newBuf = NULL;

	if (findKey(*buf, section, key, &sectionStart, &valueStart, &valueSize)==0) {
		if (value == NULL) {
			memmove(*buf+valueStart-strlen(key)-1, *buf+valueStart+valueSize,
				strlen(*buf)+1-valueStart-valueSize);
		} else {
			newBuf = malloc(strlen(*buf)-valueSize+strlen(value)+1);
			memcpy(newBuf, *buf, valueStart);
			strcpy(newBuf+valueStart, value);
			strcpy(newBuf+valueStart+strlen(value), *buf+valueStart+valueSize);
			free(*buf);
			*buf = newBuf;
		}
	} else if (sectionStart != -1) {
		if (key == NULL) {
			valueStart = getSection(*buf, sectionStart+3);
			if (valueStart <= sectionStart) (*buf)[sectionStart] = '\0';
			else memmove(*buf+sectionStart, *buf+valueStart, strlen(*buf)+1-valueStart);
		} else if (value != NULL) {
			newBuf = malloc(strlen(*buf)+strlen(key)+strlen(value)+4);
			valueSize = sectionStart+strlen(section)+2;
			memcpy(newBuf, *buf, valueSize);
			sprintf(newBuf+valueSize, "\n%s=%s", key, value);
			strcpy(newBuf+strlen(newBuf), *buf+valueSize);
			free(*buf);
			*buf = newBuf;
		}
	} else if (key!=NULL && value!=NULL) {
		newBuf = malloc(strlen(*buf)+strlen(section)+strlen(key)+strlen(value)+8);
		strcpy(newBuf, *buf);
		sprintf(newBuf+strlen(newBuf), "\n[%s]\n%s=%s", section, key, value);
		free(*buf);
		*buf = newBuf;
	}
}

static int getSection(const char *buf, int inStart)
{
	int lineStart, lineEnd, i;
	for (lineEnd=inStart; buf[lineEnd]!='\0';) {
		getLine(buf, lineEnd, &lineStart, &lineEnd);
		if (buf[lineStart]=='[') {
			for (i=lineStart+1; i<lineEnd && buf[i]!=']'; i++);
			if (i<lineEnd) return lineStart;
		}
	}
	return -1;
}

void setInt(char **buf, const char *section, const char *key, int value)
{
	char svalue[21];
	sprintf(svalue, "%d", value);
	setString(buf, section, key, svalue);
}

int saveFile(const char *buf, const char *fileName)
{
	FILE *fp;
	int result;
	if ((fp=fopen(fileName, "wb"))==NULL) return -1;
	result = fwrite(buf, strlen(buf), 1, fp)<1 ? -1 : 0;
	fclose(fp);
	return result;
}
