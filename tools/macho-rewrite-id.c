#define _DARWIN_C_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MH_DYLIB 0x6U
#define LC_ID_DYLIB 0x0dU
#define LC_CODE_SIGNATURE 0x1dU

struct slice_range {
    size_t offset;
    size_t length;
    uint32_t cpu_type;
    uint32_t cpu_subtype;
};

static uint32_t get32(const unsigned char *p, int little)
{
    if (little)
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
            ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put32(unsigned char *p, uint32_t value, int little)
{
    if (little) {
        p[0] = (unsigned char)value;
        p[1] = (unsigned char)(value >> 8);
        p[2] = (unsigned char)(value >> 16);
        p[3] = (unsigned char)(value >> 24);
    } else {
        p[3] = (unsigned char)value;
        p[2] = (unsigned char)(value >> 8);
        p[1] = (unsigned char)(value >> 16);
        p[0] = (unsigned char)(value >> 24);
    }
}

static uint64_t get64(const unsigned char *p, int little)
{
    if (little)
        return (uint64_t)get32(p, 1) | ((uint64_t)get32(p + 4, 1) << 32);
    return ((uint64_t)get32(p, 0) << 32) | (uint64_t)get32(p + 4, 0);
}

static int range_ok(size_t offset, size_t length, size_t total)
{
    return offset <= total && length <= total - offset;
}

static int u64_to_size(uint64_t value, size_t *result)
{
    if (value > (uint64_t)SIZE_MAX)
        return -1;
    *result = (size_t)value;
    return 0;
}

static int thin_format(const unsigned char *bytes, size_t length,
    int *little, int *is64)
{
    if (length < 4U)
        return -1;
    if (bytes[0] == 0xce && bytes[1] == 0xfa && bytes[2] == 0xed && bytes[3] == 0xfe) {
        *little = 1; *is64 = 0; return 0;
    }
    if (bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa && bytes[3] == 0xce) {
        *little = 0; *is64 = 0; return 0;
    }
    if (bytes[0] == 0xcf && bytes[1] == 0xfa && bytes[2] == 0xed && bytes[3] == 0xfe) {
        *little = 1; *is64 = 1; return 0;
    }
    if (bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa && bytes[3] == 0xcf) {
        *little = 0; *is64 = 1; return 0;
    }
    return -1;
}

static int process_slice(unsigned char *bytes, size_t length,
    const char *old_id, const char *new_id, size_t id_length,
    uint32_t expected_cpu, uint32_t expected_subtype, int check_cpu, int apply)
{
    int little, is64;
    size_t header_size, commands_offset, commands_size, commands_end, cursor;
    uint32_t cpu_type, cpu_subtype, ncmds, i;
    unsigned id_count = 0;
    size_t id_offset = 0, signature_offset = 0;
    uint32_t signature_size = 0;

    if (thin_format(bytes, length, &little, &is64) != 0)
        return -1;
    header_size = is64 ? 32U : 28U;
    if (length < header_size)
        return -1;
    cpu_type = get32(bytes + 4, little);
    cpu_subtype = get32(bytes + 8, little);
    if (check_cpu && (cpu_type != expected_cpu || cpu_subtype != expected_subtype))
        return -1;
    if (get32(bytes + 12, little) != MH_DYLIB)
        return -1;
    ncmds = get32(bytes + 16, little);
    commands_size = (size_t)get32(bytes + 20, little);
    commands_offset = header_size;
    if (!range_ok(commands_offset, commands_size, length))
        return -1;
    if ((size_t)ncmds > commands_size / 8U)
        return -1;
    commands_end = commands_offset + commands_size;
    cursor = commands_offset;
    for (i = 0; i < ncmds; i++) {
        uint32_t command, command_size;
        size_t name_offset, available;
        const unsigned char *nul;

        if (!range_ok(cursor, 8U, commands_end))
            return -1;
        command = get32(bytes + cursor, little);
        command_size = get32(bytes + cursor + 4, little);
        if (command_size < 8U || (command_size & (is64 ? 7U : 3U)) != 0U ||
            !range_ok(cursor, (size_t)command_size, commands_end))
            return -1;
        if (command == LC_CODE_SIGNATURE) {
            uint32_t data_offset, data_size;
            if (signature_size != 0U || command_size != 16U)
                return -1;
            data_offset = get32(bytes + cursor + 8, little);
            data_size = get32(bytes + cursor + 12, little);
            if (data_size == 0U || (size_t)data_offset < commands_end ||
                !range_ok((size_t)data_offset, (size_t)data_size, length))
                return -1;
            signature_offset = cursor;
            signature_size = command_size;
        }
        if (command == LC_ID_DYLIB) {
            if (command_size < 24U)
                return -1;
            name_offset = (size_t)get32(bytes + cursor + 8, little);
            if (name_offset < 24U || name_offset >= (size_t)command_size)
                return -1;
            available = (size_t)command_size - name_offset;
            nul = (const unsigned char *)memchr(bytes + cursor + name_offset, '\0', available);
            if (nul == NULL || (size_t)(nul - (bytes + cursor + name_offset)) + 1U != id_length)
                return -1;
            if (memcmp(bytes + cursor + name_offset, old_id, id_length) != 0)
                return -1;
            id_count++;
            if (id_count != 1U)
                return -1;
            id_offset = cursor + name_offset;
        }
        cursor += (size_t)command_size;
    }
    if (cursor != commands_end || id_count != 1U)
        return -1;
    if (!apply)
        return 0;
    memcpy(bytes + id_offset, new_id, id_length);
    if (signature_size != 0U) {
        size_t after_signature = signature_offset + (size_t)signature_size;
        memmove(bytes + signature_offset, bytes + after_signature,
            commands_end - after_signature);
        memset(bytes + commands_end - (size_t)signature_size, 0,
            (size_t)signature_size);
        put32(bytes + 16, ncmds - 1U, little);
        put32(bytes + 20, (uint32_t)(commands_size - (size_t)signature_size), little);
    }
    return 0;
}

static int fat_format(const unsigned char *bytes, size_t length,
    int *little, int *is64)
{
    if (length < 4U)
        return -1;
    if (bytes[0] == 0xca && bytes[1] == 0xfe && bytes[2] == 0xba && bytes[3] == 0xbe) {
        *little = 0; *is64 = 0; return 0;
    }
    if (bytes[0] == 0xbe && bytes[1] == 0xba && bytes[2] == 0xfe && bytes[3] == 0xca) {
        *little = 1; *is64 = 0; return 0;
    }
    if (bytes[0] == 0xca && bytes[1] == 0xfe && bytes[2] == 0xba && bytes[3] == 0xbf) {
        *little = 0; *is64 = 1; return 0;
    }
    if (bytes[0] == 0xbf && bytes[1] == 0xba && bytes[2] == 0xfe && bytes[3] == 0xca) {
        *little = 1; *is64 = 1; return 0;
    }
    return -1;
}

static int ranges_overlap(const struct slice_range *a, const struct slice_range *b)
{
    return a->offset < b->offset + b->length &&
        b->offset < a->offset + a->length;
}

static int rewrite_image(unsigned char *bytes, size_t length,
    const char *old_id, const char *new_id, size_t id_length)
{
    int little, fat64;
    uint32_t nfat, i, j;
    size_t entry_size, table_size;
    struct slice_range *slices;

    if (thin_format(bytes, length, &little, &fat64) == 0) {
        if (process_slice(bytes, length, old_id, new_id, id_length,
                0U, 0U, 0, 0) != 0)
            return -1;
        return process_slice(bytes, length, old_id, new_id, id_length,
            0U, 0U, 0, 1);
    }
    if (fat_format(bytes, length, &little, &fat64) != 0 || length < 8U)
        return -1;
    nfat = get32(bytes + 4, little);
    entry_size = fat64 ? 32U : 20U;
    if (nfat == 0U || (size_t)nfat > (length - 8U) / entry_size)
        return -1;
    table_size = 8U + (size_t)nfat * entry_size;
    slices = (struct slice_range *)calloc((size_t)nfat, sizeof(*slices));
    if (slices == NULL)
        return -1;
    for (i = 0; i < nfat; i++) {
        const unsigned char *entry = bytes + 8U + (size_t)i * entry_size;
        uint64_t offset64, length64;
        uint32_t align;

        slices[i].cpu_type = get32(entry, little);
        slices[i].cpu_subtype = get32(entry + 4, little);
        if (fat64) {
            offset64 = get64(entry + 8, little);
            length64 = get64(entry + 16, little);
            align = get32(entry + 24, little);
            if (get32(entry + 28, little) != 0U)
                goto fail;
        } else {
            offset64 = get32(entry + 8, little);
            length64 = get32(entry + 12, little);
            align = get32(entry + 16, little);
        }
        if (u64_to_size(offset64, &slices[i].offset) != 0 ||
            u64_to_size(length64, &slices[i].length) != 0 ||
            slices[i].length == 0U || slices[i].offset < table_size ||
            !range_ok(slices[i].offset, slices[i].length, length) ||
            align >= 64U || (align >= sizeof(size_t) * 8U) ||
            (slices[i].offset & (((size_t)1U << align) - 1U)) != 0U)
            goto fail;
        for (j = 0; j < i; j++) {
            if (ranges_overlap(&slices[i], &slices[j]))
                goto fail;
        }
    }
    for (i = 0; i < nfat; i++) {
        if (process_slice(bytes + slices[i].offset, slices[i].length,
                old_id, new_id, id_length, slices[i].cpu_type,
                slices[i].cpu_subtype, 1, 0) != 0)
            goto fail;
    }
    for (i = 0; i < nfat; i++) {
        if (process_slice(bytes + slices[i].offset, slices[i].length,
                old_id, new_id, id_length, slices[i].cpu_type,
                slices[i].cpu_subtype, 1, 1) != 0)
            goto fail;
    }
    free(slices);
    return 0;

fail:
    free(slices);
    return -1;
}

static int read_input(const char *path, unsigned char **bytes, size_t *length)
{
    struct stat st;
    unsigned char *buffer;
    size_t done = 0;
    int fd = open(path, O_RDONLY);

    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
        (uintmax_t)st.st_size > (uintmax_t)SIZE_MAX) {
        close(fd);
        return -1;
    }
    *length = (size_t)st.st_size;
    buffer = (unsigned char *)malloc(*length);
    if (buffer == NULL) {
        close(fd);
        return -1;
    }
    while (done < *length) {
        size_t chunk = *length - done;
        ssize_t got;
        if (chunk > 1024U * 1024U)
            chunk = 1024U * 1024U;
        got = read(fd, buffer + done, chunk);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            free(buffer); close(fd); return -1;
        }
        done += (size_t)got;
    }
    {
        unsigned char extra;
        ssize_t got;
        do { got = read(fd, &extra, 1U); } while (got < 0 && errno == EINTR);
        if (got != 0) {
            free(buffer); close(fd); return -1;
        }
    }
    if (close(fd) != 0) {
        free(buffer); return -1;
    }
    *bytes = buffer;
    return 0;
}

static int write_output(const char *path, const unsigned char *bytes, size_t length)
{
    size_t done = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    int saved_errno;

    if (fd < 0)
        return -1;
    while (done < length) {
        size_t chunk = length - done;
        ssize_t written;
        if (chunk > 1024U * 1024U)
            chunk = 1024U * 1024U;
        written = write(fd, bytes + done, chunk);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            goto fail;
        done += (size_t)written;
    }
    if (fsync(fd) != 0)
        goto fail;
    if (close(fd) != 0)
        goto fail_closed;
    return 0;

fail:
    saved_errno = errno;
    close(fd);
    errno = saved_errno;
fail_closed:
    saved_errno = errno;
    unlink(path);
    errno = saved_errno;
    return -1;
}

int main(int argc, char **argv)
{
    unsigned char *bytes = NULL;
    size_t length = 0, old_length, new_length;
    int result = 1;

    if (argc != 5) {
        fprintf(stderr, "usage: %s INPUT OUTPUT OLD_ID NEW_ID\n", argv[0]);
        return 2;
    }
    old_length = strlen(argv[3]);
    new_length = strlen(argv[4]);
    if (old_length == SIZE_MAX || new_length == SIZE_MAX || old_length != new_length) {
        fprintf(stderr, "Mach-O IDs must have equal lengths\n");
        return 1;
    }
    old_length++;
    if (read_input(argv[1], &bytes, &length) != 0) {
        fprintf(stderr, "cannot read input: %s\n", argv[1]);
        goto out;
    }
    if (rewrite_image(bytes, length, argv[3], argv[4], old_length) != 0) {
        fprintf(stderr, "input is not a supported pristine Mach-O dylib\n");
        goto out;
    }
    if (write_output(argv[2], bytes, length) != 0) {
        fprintf(stderr, "cannot create complete output: %s\n", argv[2]);
        goto out;
    }
    result = 0;

out:
    free(bytes);
    return result;
}
