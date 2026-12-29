#include "ruijie_data.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RUIJIE_DATA_HEADER_SIZE 16U
#define RUIJIE_FILL_PREFIX_SIZE 0x17U
#define RUIJIE_FILL_MIN_SIZE    0x80U
#define RUIJIE_FILL_MAX_SIZE    0x397U

static uint32_t read_le32(const unsigned char *p)
{
	return (uint32_t)p[0]
		| ((uint32_t)p[1] << 8)
		| ((uint32_t)p[2] << 16)
		| ((uint32_t)p[3] << 24);
}

static void set_error(char *error, size_t error_size, const char *message)
{
	if (error != NULL && error_size != 0)
		snprintf(error, error_size, "%s", message);
}

static void set_errno_error(char *error, size_t error_size, const char *operation)
{
	if (error != NULL && error_size != 0)
		snprintf(error, error_size, "%s: %s", operation, strerror(errno));
}

const char *ruijie_data_format_name(enum ruijie_data_format format)
{
	switch (format) {
	case RUIJIE_DATA_HUST: return "HUST";
	case RUIJIE_DATA_RPLK: return "RPLK";
	default: return "unknown";
	}
}

int ruijie_data_inspect(const char *path, struct ruijie_data_info *info,
			char *error, size_t error_size)
{
	unsigned char header[RUIJIE_DATA_HEADER_SIZE];
	long file_size, payload_size, data_offset;
	size_t block_size, fill_size;
	FILE *fp;

	if (path == NULL || info == NULL) {
		set_error(error, error_size, "invalid argument");
		return -1;
	}

	memset(info, 0, sizeof(*info));
	fp = fopen(path, "rb");
	if (fp == NULL) {
		set_errno_error(error, error_size, "open data file");
		return -1;
	}
	if (fread(header, sizeof(header), 1, fp) != 1) {
		set_error(error, error_size, "data file header is truncated");
		fclose(fp);
		return -1;
	}

	if (memcmp(header, "HUST", 4) == 0) {
		info->format = RUIJIE_DATA_HUST;
		data_offset = (long)(read_le32(header) ^ read_le32(header + 8))
			+ RUIJIE_DATA_HEADER_SIZE;
	} else if (memcmp(header, "RPLKRPLKRPLK", 12) == 0) {
		/* GSConfig exports use a fixed 16-byte header followed by two
		 * same-sized packet templates.  Bytes 12..15 are exporter metadata. */
		info->format = RUIJIE_DATA_RPLK;
		data_offset = RUIJIE_DATA_HEADER_SIZE;
	} else {
		set_error(error, error_size, "unsupported data file signature");
		fclose(fp);
		return -1;
	}

	if (fseek(fp, 0, SEEK_END) != 0 || (file_size = ftell(fp)) < 0) {
		set_errno_error(error, error_size, "measure data file");
		fclose(fp);
		return -1;
	}
	fclose(fp);

	if (data_offset < (long)RUIJIE_DATA_HEADER_SIZE || data_offset >= file_size) {
		set_error(error, error_size, "invalid packet data offset");
		return -1;
	}
	payload_size = file_size - data_offset;
	if ((payload_size & 1) != 0) {
		set_error(error, error_size, "packet payload is not two equal blocks");
		return -1;
	}

	block_size = (size_t)payload_size / 2;
	fill_size = block_size + RUIJIE_FILL_PREFIX_SIZE;
	if (fill_size < RUIJIE_FILL_MIN_SIZE || fill_size > RUIJIE_FILL_MAX_SIZE) {
		set_error(error, error_size, "packet block size is outside firmware limits");
		return -1;
	}

	info->data_offset = data_offset;
	info->block_size = block_size;
	info->fill_size = fill_size;
	return 0;
}

int ruijie_data_read_block(const char *path,
			   const struct ruijie_data_info *info,
			   unsigned block_index, unsigned char *buffer,
			   size_t buffer_size, char *error, size_t error_size)
{
	long offset;
	FILE *fp;

	if (path == NULL || info == NULL || buffer == NULL || block_index > 1) {
		set_error(error, error_size, "invalid argument");
		return -1;
	}
	if (buffer_size < info->block_size) {
		set_error(error, error_size, "packet output buffer is too small");
		return -1;
	}

	offset = info->data_offset + (long)(info->block_size * block_index);
	fp = fopen(path, "rb");
	if (fp == NULL) {
		set_errno_error(error, error_size, "open data file");
		return -1;
	}
	if (fseek(fp, offset, SEEK_SET) != 0
		|| fread(buffer, info->block_size, 1, fp) != 1) {
		set_error(error, error_size, "packet block is truncated");
		fclose(fp);
		return -1;
	}
	fclose(fp);
	return 0;
}
