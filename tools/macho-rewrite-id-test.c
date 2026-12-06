#define _DARWIN_C_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define OLD_ID "/usr/lib/libssl.0.9.8.dylib"
#define NEW_ID "/usr/lib/libssl.0.9.8.apple"
#define DEP_ID "/usr/lib/libcrypto.0.9.8.dylib"

#define MH_MAGIC 0xfeedfaceU
#define MH_MAGIC_64 0xfeedfacfU
#define MH_DYLIB 6U
#define LC_ID_DYLIB 0x0dU
#define LC_LOAD_DYLIB 0x0cU
#define LC_UUID 0x1bU
#define LC_CODE_SIGNATURE 0x1dU

struct span {
    size_t offset;
    size_t length;
};

struct image {
    unsigned char *bytes;
    size_t length;
    struct span spans[8];
    size_t span_count;
    size_t signature_offset;
    size_t signature_size;
};

static int failures;

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        failures++; \
    } \
} while (0)

static void put32(unsigned char *p, uint32_t v, int little)
{
    if (little) {
        p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
        p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
    } else {
        p[3] = (unsigned char)v; p[2] = (unsigned char)(v >> 8);
        p[1] = (unsigned char)(v >> 16); p[0] = (unsigned char)(v >> 24);
    }
}

static void put64(unsigned char *p, uint64_t v, int little)
{
    if (little) {
        put32(p, (uint32_t)v, 1); put32(p + 4, (uint32_t)(v >> 32), 1);
    } else {
        put32(p, (uint32_t)(v >> 32), 0); put32(p + 4, (uint32_t)v, 0);
    }
}

static size_t align8(size_t n)
{
    return (n + 7U) & ~(size_t)7U;
}

static size_t add_dylib_command(unsigned char *p, uint32_t command,
    const char *name, int little)
{
    size_t string_length = strlen(name) + 1U;
    size_t command_size = align8(24U + string_length);
    memset(p, 0xa5, command_size);
    put32(p, command, little);
    put32(p + 4, (uint32_t)command_size, little);
    put32(p + 8, 24U, little);
    put32(p + 12, 0U, little);
    put32(p + 16, 0x00090800U, little);
    put32(p + 20, 0x00090800U, little);
    memcpy(p + 24, name, string_length);
    return command_size;
}

static struct image make_thin(int is64, int little, uint32_t cpu,
    const char *id, unsigned id_count, unsigned signature_count)
{
    struct image image;
    size_t header = is64 ? 32U : 28U;
    size_t cursor = header;
    unsigned ncmds = 0;
    size_t signature_offsets[2];
    unsigned i;

    memset(&image, 0, sizeof(image));
    image.bytes = (unsigned char *)calloc(1U, 1024U);
    if (image.bytes == NULL)
        return image;
    put32(image.bytes, is64 ? MH_MAGIC_64 : MH_MAGIC, little);
    put32(image.bytes + 4, cpu, little);
    put32(image.bytes + 8, 3U, little);
    put32(image.bytes + 12, MH_DYLIB, little);

    for (i = 0; i < id_count; i++) {
        size_t size = add_dylib_command(image.bytes + cursor, LC_ID_DYLIB, id, little);
        image.spans[image.span_count].offset = cursor + 24U;
        image.spans[image.span_count].length = strlen(id) + 1U;
        image.span_count++;
        cursor += size;
        ncmds++;
    }
    cursor += add_dylib_command(image.bytes + cursor, LC_LOAD_DYLIB, DEP_ID, little);
    ncmds++;
    for (i = 0; i < signature_count && i < 2U; i++) {
        signature_offsets[i] = cursor;
        put32(image.bytes + cursor, LC_CODE_SIGNATURE, little);
        put32(image.bytes + cursor + 4, 16U, little);
        cursor += 16U;
        ncmds++;
    }
    put32(image.bytes + cursor, LC_UUID, little);
    put32(image.bytes + cursor + 4, 24U, little);
    memset(image.bytes + cursor + 8, 0x3c, 16U);
    cursor += 24U;
    ncmds++;
    put32(image.bytes + 16, ncmds, little);
    put32(image.bytes + 20, (uint32_t)(cursor - header), little);
    image.length = cursor + 37U;
    memset(image.bytes + cursor, 0x6d, 37U);
    for (i = 0; i < signature_count && i < 2U; i++) {
        put32(image.bytes + signature_offsets[i] + 8, (uint32_t)cursor, little);
        put32(image.bytes + signature_offsets[i] + 12, 16U, little);
    }
    if (signature_count != 0U) {
        image.signature_offset = signature_offsets[0];
        image.signature_size = 16U;
    }
    return image;
}

static void free_image(struct image *image)
{
    free(image->bytes);
    memset(image, 0, sizeof(*image));
}

static struct image make_fat(int fat64)
{
    struct image slices[3];
    struct image fat;
    size_t entry_size = fat64 ? 32U : 20U;
    size_t cursor = align8(8U + 3U * entry_size);
    size_t i;

    memset(&fat, 0, sizeof(fat));
    slices[0] = make_thin(0, 1, 7U, OLD_ID, 1U, 0);
    slices[1] = make_thin(1, 1, 0x01000007U, OLD_ID, 1U, 0);
    slices[2] = make_thin(0, 0, 18U, OLD_ID, 1U, 0);
    fat.bytes = (unsigned char *)calloc(1U, 8192U);
    if (fat.bytes == NULL)
        return fat;
    put32(fat.bytes, fat64 ? 0xcafebabfU : 0xcafebabeU, 0);
    put32(fat.bytes + 4, 3U, 0);
    for (i = 0; i < 3U; i++) {
        unsigned char *entry = fat.bytes + 8U + i * entry_size;
        size_t j;
        put32(entry, i == 0 ? 7U : (i == 1 ? 0x01000007U : 18U), 0);
        put32(entry + 4, 3U, 0);
        if (fat64) {
            put64(entry + 8, cursor, 0);
            put64(entry + 16, slices[i].length, 0);
            put32(entry + 24, 3U, 0);
            put32(entry + 28, 0U, 0);
        } else {
            put32(entry + 8, (uint32_t)cursor, 0);
            put32(entry + 12, (uint32_t)slices[i].length, 0);
            put32(entry + 16, 3U, 0);
        }
        memcpy(fat.bytes + cursor, slices[i].bytes, slices[i].length);
        for (j = 0; j < slices[i].span_count; j++) {
            fat.spans[fat.span_count] = slices[i].spans[j];
            fat.spans[fat.span_count].offset += cursor;
            fat.span_count++;
        }
        cursor = align8(cursor + slices[i].length);
        free_image(&slices[i]);
    }
    fat.length = cursor;
    return fat;
}

static int write_file(const char *path, const unsigned char *bytes, size_t length)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    size_t done = 0;
    if (fd < 0)
        return -1;
    while (done < length) {
        ssize_t written = write(fd, bytes + done, length - done);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)written;
    }
    return close(fd);
}

static unsigned char *read_file(const char *path, size_t *length)
{
    struct stat st;
    unsigned char *bytes;
    size_t done = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_size < 0) {
        if (fd >= 0) close(fd);
        return NULL;
    }
    *length = (size_t)st.st_size;
    bytes = (unsigned char *)malloc(*length == 0 ? 1U : *length);
    if (bytes == NULL) {
        close(fd);
        return NULL;
    }
    while (done < *length) {
        ssize_t got = read(fd, bytes + done, *length - done);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            free(bytes); close(fd); return NULL;
        }
        done += (size_t)got;
    }
    close(fd);
    return bytes;
}

static int run_helper(const char *helper, const char *input, const char *output,
    const char *old_id, const char *new_id)
{
    pid_t pid = fork();
    int status;
    if (pid == 0) {
        execl(helper, helper, input, output, old_id, new_id, (char *)NULL);
        _exit(127);
    }
    if (pid < 0)
        return -1;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int byte_is_in_span(const struct image *image, size_t offset)
{
    size_t i;
    for (i = 0; i < image->span_count; i++) {
        if (offset >= image->spans[i].offset &&
            offset < image->spans[i].offset + image->spans[i].length)
            return 1;
    }
    return 0;
}

static void check_success(const char *helper, const char *dir, const char *name,
    const struct image *image)
{
    char input[1024], output[1024];
    unsigned char *rewritten;
    size_t rewritten_length = 0, i, j;
    snprintf(input, sizeof(input), "%s/%s.in", dir, name);
    snprintf(output, sizeof(output), "%s/%s.out", dir, name);
    unlink(output);
    CHECK(write_file(input, image->bytes, image->length) == 0);
    CHECK(run_helper(helper, input, output, OLD_ID, NEW_ID) == 0);
    rewritten = read_file(output, &rewritten_length);
    CHECK(rewritten != NULL);
    if (rewritten == NULL)
        return;
    CHECK(rewritten_length == image->length);
    if (rewritten_length == image->length) {
        for (i = 0; i < image->length; i++) {
            if (!byte_is_in_span(image, i))
                CHECK(rewritten[i] == image->bytes[i]);
        }
        for (j = 0; j < image->span_count; j++) {
            CHECK(image->spans[j].length == sizeof(NEW_ID));
            CHECK(memcmp(rewritten + image->spans[j].offset,
                NEW_ID, sizeof(NEW_ID)) == 0);
        }
    }
    free(rewritten);
}

static void check_failure(const char *helper, const char *dir, const char *name,
    const struct image *image, size_t input_length, const char *old_id, const char *new_id)
{
    char input[1024], output[1024];
    unsigned char *after;
    size_t after_length = 0;
    snprintf(input, sizeof(input), "%s/%s.in", dir, name);
    snprintf(output, sizeof(output), "%s/%s.out", dir, name);
    unlink(output);
    CHECK(write_file(input, image->bytes, input_length) == 0);
    CHECK(run_helper(helper, input, output, old_id, new_id) != 0);
    CHECK(access(output, F_OK) != 0);
    after = read_file(input, &after_length);
    CHECK(after != NULL);
    if (after != NULL) {
        CHECK(after_length == input_length);
        CHECK(memcmp(after, image->bytes, input_length) == 0);
    }
    free(after);
}

static void check_signed_success(const char *helper, const char *dir,
    const struct image *image)
{
    char input[1024], output[1024];
    unsigned char *rewritten, *expected, *unchanged;
    size_t rewritten_length = 0, unchanged_length = 0;
    size_t commands_end = image->length - 37U;
    size_t after_signature = image->signature_offset + image->signature_size;
    uint32_t original_commands_size;

    snprintf(input, sizeof(input), "%s/signed.in", dir);
    snprintf(output, sizeof(output), "%s/signed.out", dir);
    unlink(output);
    CHECK(write_file(input, image->bytes, image->length) == 0);
    CHECK(run_helper(helper, input, output, OLD_ID, NEW_ID) == 0);
    unchanged = read_file(input, &unchanged_length);
    CHECK(unchanged != NULL);
    if (unchanged != NULL) {
        CHECK(unchanged_length == image->length);
        CHECK(memcmp(unchanged, image->bytes, image->length) == 0);
    }
    free(unchanged);
    rewritten = read_file(output, &rewritten_length);
    CHECK(rewritten != NULL);
    if (rewritten == NULL)
        return;
    expected = (unsigned char *)malloc(image->length);
    CHECK(expected != NULL);
    if (expected != NULL) {
        memcpy(expected, image->bytes, image->length);
        memcpy(expected + image->spans[0].offset, NEW_ID, sizeof(NEW_ID));
        put32(expected + 16, 3U, 1);
        original_commands_size = (uint32_t)expected[20] |
            ((uint32_t)expected[21] << 8) | ((uint32_t)expected[22] << 16) |
            ((uint32_t)expected[23] << 24);
        put32(expected + 20, original_commands_size - (uint32_t)image->signature_size, 1);
        memmove(expected + image->signature_offset, expected + after_signature,
            commands_end - after_signature);
        memset(expected + commands_end - image->signature_size, 0,
            image->signature_size);
        CHECK(rewritten_length == image->length);
        if (rewritten_length == image->length)
            CHECK(memcmp(rewritten, expected, image->length) == 0);
        free(expected);
    }
    free(rewritten);
}

static void synthetic_tests(const char *helper, const char *dir)
{
    struct image thin32 = make_thin(0, 1, 7U, OLD_ID, 1U, 0);
    struct image thin64 = make_thin(1, 1, 0x01000007U, OLD_ID, 1U, 0);
    struct image fat32 = make_fat(0);
    struct image fat64 = make_fat(1);
    struct image wrong = make_thin(0, 1, 7U, "/usr/lib/notssl.0.9.8.dylib", 1U, 0);
    struct image missing = make_thin(0, 1, 7U, OLD_ID, 0U, 0);
    struct image multiple = make_thin(0, 1, 7U, OLD_ID, 2U, 0);
    struct image signed_image = make_thin(0, 1, 7U, OLD_ID, 1U, 1);
    struct image multiple_signatures = make_thin(0, 1, 7U, OLD_ID, 1U, 2);
    struct image malformed_signature = make_thin(0, 1, 7U, OLD_ID, 1U, 1);
    struct image outside_signature = make_thin(0, 1, 7U, OLD_ID, 1U, 1);
    struct image overlapping_signature = make_thin(0, 1, 7U, OLD_ID, 1U, 1);
    struct image malformed = make_thin(0, 1, 7U, OLD_ID, 1U, 0);
    struct image bad_fat = make_fat(0);

    check_success(helper, dir, "thin32", &thin32);
    check_success(helper, dir, "thin64", &thin64);
    check_success(helper, dir, "fat32", &fat32);
    check_success(helper, dir, "fat64", &fat64);
    check_failure(helper, dir, "wrong-old", &wrong, wrong.length, OLD_ID, NEW_ID);
    check_failure(helper, dir, "different-length", &thin32, thin32.length,
        OLD_ID, "/usr/lib/libssl.0.9.8.apple-long");
    check_failure(helper, dir, "truncated", &thin32, 27U, OLD_ID, NEW_ID);
    check_failure(helper, dir, "missing-id", &missing, missing.length, OLD_ID, NEW_ID);
    check_failure(helper, dir, "multiple-id", &multiple, multiple.length, OLD_ID, NEW_ID);
    check_signed_success(helper, dir, &signed_image);
    check_failure(helper, dir, "multiple-signatures", &multiple_signatures,
        multiple_signatures.length, OLD_ID, NEW_ID);
    put32(malformed_signature.bytes + malformed_signature.signature_offset + 4U, 12U, 1);
    check_failure(helper, dir, "malformed-signature", &malformed_signature,
        malformed_signature.length, OLD_ID, NEW_ID);
    put32(outside_signature.bytes + outside_signature.signature_offset + 8U,
        (uint32_t)(outside_signature.length - 8U), 1);
    put32(outside_signature.bytes + outside_signature.signature_offset + 12U, 16U, 1);
    check_failure(helper, dir, "outside-signature", &outside_signature,
        outside_signature.length, OLD_ID, NEW_ID);
    put32(overlapping_signature.bytes + overlapping_signature.signature_offset + 8U,
        28U, 1);
    check_failure(helper, dir, "overlapping-signature", &overlapping_signature,
        overlapping_signature.length, OLD_ID, NEW_ID);
    put32(malformed.bytes + 28U + 4U, 0xfffffff8U, 1);
    check_failure(helper, dir, "load-command-overflow", &malformed,
        malformed.length, OLD_ID, NEW_ID);
    put32(bad_fat.bytes + 8U + 12U, 0xffffffffU, 0);
    check_failure(helper, dir, "fat-slice-overflow", &bad_fat,
        bad_fat.length, OLD_ID, NEW_ID);

    free_image(&thin32); free_image(&thin64); free_image(&fat32); free_image(&fat64);
    free_image(&wrong); free_image(&missing); free_image(&multiple);
    free_image(&signed_image); free_image(&multiple_signatures);
    free_image(&malformed_signature); free_image(&outside_signature);
    free_image(&overlapping_signature);
    free_image(&malformed); free_image(&bad_fat);
}

static void local_pristine_test(const char *helper, const char *dir)
{
    const char *path = getenv("AQUATRANSPORT_PRISTINE_LIBSSL");
    char output[1024];
    struct stat st;
    if (path == NULL || path[0] == '\0')
        return;
    snprintf(output, sizeof(output), "%s/local-pristine.out", dir);
    unlink(output);
    CHECK(stat(path, &st) == 0);
    CHECK(run_helper(helper, path, output, OLD_ID, NEW_ID) == 0);
    CHECK(stat(output, &st) == 0);
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s HELPER TMPDIR\n", argv[0]);
        return 2;
    }
    CHECK(sizeof(OLD_ID) == sizeof(NEW_ID));
    synthetic_tests(argv[1], argv[2]);
    local_pristine_test(argv[1], argv[2]);
    if (failures != 0) {
        fprintf(stderr, "%d Mach-O rewrite checks failed\n", failures);
        return 1;
    }
    printf("PASS: synthetic and local Mach-O rewrite checks\n");
    return 0;
}
