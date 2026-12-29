#ifndef MENHUST_PLUS_RUIJIE_DATA_H
#define MENHUST_PLUS_RUIJIE_DATA_H

#include <stddef.h>

enum ruijie_data_format {
	RUIJIE_DATA_UNKNOWN = 0,
	RUIJIE_DATA_HUST,
	RUIJIE_DATA_RPLK,
};

struct ruijie_data_info {
	enum ruijie_data_format format;
	long data_offset;
	size_t block_size;
	size_t fill_size;
};

/* Inspect an exported MentoHUST/GSConfig packet file without changing it. */
int ruijie_data_inspect(const char *path, struct ruijie_data_info *info,
			char *error, size_t error_size);

/* Read one of the two captured client packet templates (0=start, 1=MD5). */
int ruijie_data_read_block(const char *path,
			   const struct ruijie_data_info *info,
			   unsigned block_index, unsigned char *buffer,
			   size_t buffer_size, char *error, size_t error_size);

const char *ruijie_data_format_name(enum ruijie_data_format format);

#endif
