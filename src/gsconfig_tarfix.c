/*
 * Safe extractor for GSConfig's legacy "Ustar  " archives.
 *
 * New BusyBox tar rejects the uppercase signature emitted by the original
 * Windows exporter.  This helper parses the archive itself, validates header
 * checksums and member extents, and extracts only the files used by GSWIFI.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define TAR_BLOCK 512

static const char *const allowed_files[] = {
    "etc/config/mentohust",
    "etc/config/network",
    "etc/mentohust/8021x.exe",
    "etc/mentohust/W32N55.dll",
    "etc/mentohust/SuConfig.dat",
    "etc/mentohust/DataPackA.mpf",
    "etc/mentohust/DataPackB.mpf",
    "etc/mentohust/iNode.vif",
    "etc/mentohust/DrAuthSvr.dll",
    "etc/mentohust/inode-gs.dat",
    "etc/mentohust/ruijie-gs.dat",
    NULL
};

static int all_zero(const unsigned char *block)
{
    size_t i;
    for (i = 0; i < TAR_BLOCK; ++i)
        if (block[i] != 0)
            return 0;
    return 1;
}

static int read_octal(const unsigned char *field, size_t length,
                      uint64_t *value)
{
    size_t i = 0;
    uint64_t result = 0;
    int digit = 0;

    while (i < length && (field[i] == ' ' || field[i] == '\0'))
        ++i;
    for (; i < length && field[i] >= '0' && field[i] <= '7'; ++i) {
        if (result > (UINT64_MAX >> 3))
            return -1;
        result = (result << 3) + (uint64_t)(field[i] - '0');
        digit = 1;
    }
    while (i < length && (field[i] == ' ' || field[i] == '\0'))
        ++i;
    if (!digit || i != length)
        return -1;
    *value = result;
    return 0;
}

static unsigned long header_sum(const unsigned char *block)
{
    size_t i;
    unsigned long sum = 0;
    for (i = 0; i < TAR_BLOCK; ++i)
        sum += (i >= 148 && i < 156) ? (unsigned char)' ' : block[i];
    return sum;
}

static int allowed_path(const char *path)
{
    size_t i;
    for (i = 0; allowed_files[i]; ++i)
        if (strcmp(path, allowed_files[i]) == 0)
            return 1;
    return 0;
}

static int unsafe_path(const char *path)
{
    const char *part = path;
    if (!path[0] || path[0] == '/')
        return 1;
    while (*part) {
        const char *end = strchr(part, '/');
        size_t length = end ? (size_t)(end - part) : strlen(part);
        if (length == 0 || (length == 1 && part[0] == '.') ||
            (length == 2 && part[0] == '.' && part[1] == '.'))
            return 1;
        if (!end)
            break;
        part = end + 1;
    }
    return 0;
}

static int make_output_dirs(const char *root)
{
    char path[1024];
    const char *dirs[] = { "etc", "etc/config", "etc/mentohust", NULL };
    size_t i;
    for (i = 0; dirs[i]; ++i) {
        int n = snprintf(path, sizeof(path), "%s/%s", root, dirs[i]);
        if (n < 0 || (size_t)n >= sizeof(path))
            return -1;
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            return -1;
    }
    return 0;
}

static size_t bounded_strlen(const char *text, size_t limit)
{
    size_t length = 0;
    while (length < limit && text[length] != '\0')
        ++length;
    return length;
}

static int member_name(const unsigned char *header, char *path, size_t size)
{
    char name[101], prefix[156];
    size_t name_len, prefix_len;
    int n;

    memcpy(name, header, 100);
    name[100] = '\0';
    memcpy(prefix, header + 345, 155);
    prefix[155] = '\0';
    name_len = bounded_strlen(name, sizeof(name));
    prefix_len = bounded_strlen(prefix, sizeof(prefix));
    if (name_len == 0 || name_len == sizeof(name) ||
        prefix_len == sizeof(prefix))
        return -1;
    n = prefix_len
        ? snprintf(path, size, "%s/%s", prefix, name)
        : snprintf(path, size, "%s", name);
    return (n < 0 || (size_t)n >= size) ? -1 : 0;
}

static int extract_member(FILE *archive, uint64_t data_offset,
                          uint64_t file_size, const char *root,
                          const char *name)
{
    unsigned char buffer[8192];
    char output_path[1024];
    uint64_t remaining = file_size;
    FILE *output;
    int n = snprintf(output_path, sizeof(output_path), "%s/%s", root, name);

    if (n < 0 || (size_t)n >= sizeof(output_path) ||
        fseek(archive, (long)data_offset, SEEK_SET) != 0)
        return -1;
    output = fopen(output_path, "wb");
    if (!output)
        return -1;
    while (remaining) {
        size_t chunk = remaining > sizeof(buffer)
            ? sizeof(buffer) : (size_t)remaining;
        if (fread(buffer, 1, chunk, archive) != chunk ||
            fwrite(buffer, 1, chunk, output) != chunk) {
            fclose(output);
            remove(output_path);
            return -1;
        }
        remaining -= chunk;
    }
    if (fclose(output) != 0) {
        remove(output_path);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    unsigned char block[TAR_BLOCK];
    uint64_t archive_size, offset = 0;
    FILE *fp;

    if (argc != 3) {
        fprintf(stderr, "usage: %s archive.tar output-directory\n", argv[0]);
        return 2;
    }
    fp = fopen(argv[1], "rb");
    if (!fp) {
        fprintf(stderr, "%s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fprintf(stderr, "cannot seek archive\n");
        fclose(fp);
        return 1;
    }
    {
        long end = ftell(fp);
        if (end < 0) {
            fprintf(stderr, "cannot determine archive size\n");
            fclose(fp);
            return 1;
        }
        archive_size = (uint64_t)end;
    }
    if (make_output_dirs(argv[2]) != 0) {
        fprintf(stderr, "cannot create extraction directories: %s\n",
                strerror(errno));
        fclose(fp);
        return 1;
    }

    while (offset + TAR_BLOCK <= archive_size) {
        uint64_t stored_sum, file_size, next;
        unsigned long sum;
        char path[300];
        unsigned char type;

        if (fseek(fp, (long)offset, SEEK_SET) != 0 ||
            fread(block, 1, TAR_BLOCK, fp) != TAR_BLOCK) {
            fprintf(stderr, "cannot read tar header at offset %llu\n",
                    (unsigned long long)offset);
            fclose(fp);
            return 1;
        }
        if (all_zero(block)) {
            fclose(fp);
            return 0;
        }
        if (read_octal(block + 148, 8, &stored_sum) != 0 ||
            read_octal(block + 124, 12, &file_size) != 0 ||
            member_name(block, path, sizeof(path)) != 0) {
            fprintf(stderr, "invalid tar header at offset %llu\n",
                    (unsigned long long)offset);
            fclose(fp);
            return 1;
        }
        sum = header_sum(block);
        if (stored_sum != sum) {
            fprintf(stderr, "tar checksum mismatch at offset %llu\n",
                    (unsigned long long)offset);
            fclose(fp);
            return 1;
        }
        if (memcmp(block + 257, "Ustar  \0", 8) != 0 &&
            memcmp(block + 257, "ustar\0", 6) != 0) {
            fprintf(stderr, "unsupported tar format at offset %llu\n",
                    (unsigned long long)offset);
            fclose(fp);
            return 1;
        }
        if (unsafe_path(path)) {
            fprintf(stderr, "unsafe tar path: %s\n", path);
            fclose(fp);
            return 1;
        }

        if (file_size > UINT64_MAX - 511) {
            fprintf(stderr, "invalid tar member size\n");
            fclose(fp);
            return 1;
        }
        next = offset + TAR_BLOCK + ((file_size + 511) & ~(uint64_t)511);
        if (next <= offset || next > archive_size) {
            fprintf(stderr, "truncated tar member: %s\n", path);
            fclose(fp);
            return 1;
        }

        type = block[156];
        if (allowed_path(path)) {
            if (type != '\0' && type != '0') {
                fprintf(stderr, "GSConfig member is not a regular file: %s\n",
                        path);
                fclose(fp);
                return 1;
            }
            if (extract_member(fp, offset + TAR_BLOCK, file_size,
                               argv[2], path) != 0) {
                fprintf(stderr, "cannot extract %s: %s\n", path,
                        strerror(errno));
                fclose(fp);
                return 1;
            }
        }
        offset = next;
    }

    /* GSConfig may omit the optional trailing zero records. */
    if (offset == archive_size) {
        fclose(fp);
        return 0;
    }
    fprintf(stderr, "incomplete tar header\n");
    fclose(fp);
    return 1;
}
