/* Test-only PNG/JPEG color oracle. Reads at most 4 MiB from stdin. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jpeglib.h>
#include <png.h>
#include <setjmp.h>
#include <stdint.h>

#define MAX_INPUT (4U * 1024U * 1024U)
#define MAX_PIXELS (4U * 1024U * 1024U)
#define MAX_COLORS 4096U
#define COLOR_SLOTS 8192U

struct proof {
    unsigned char wanted[3];
    uint32_t colors[COLOR_SLOTS];
    size_t unique;
    int matched;
};

static void pixel(struct proof *proof, const unsigned char *rgb)
{
    uint32_t key = 1U + ((uint32_t)rgb[0] << 16) + ((uint32_t)rgb[1] << 8) + rgb[2];
    size_t slot = (key * UINT32_C(2654435761)) & (COLOR_SLOTS - 1U);
    size_t i;

    if (proof->unique > MAX_COLORS)
        return;
    for (i = 0; i < COLOR_SLOTS; i++) {
        if (proof->colors[slot] == key)
            break;
        if (proof->colors[slot] == 0) {
            proof->colors[slot] = key;
            proof->unique++;
            break;
        }
        slot = (slot + 1U) & (COLOR_SLOTS - 1U);
    }
    if (i == COLOR_SLOTS || proof->unique > MAX_COLORS)
        return;
    if (abs((int)rgb[0] - proof->wanted[0]) <= 8 &&
        abs((int)rgb[1] - proof->wanted[1]) <= 8 &&
        abs((int)rgb[2] - proof->wanted[2]) <= 8)
        proof->matched = 1;
}

static int png_proof(const unsigned char *input, size_t length, struct proof *proof)
{
    png_image image;
    unsigned char *rgb;
    size_t count, i;
    int ok = 0;

    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, input, length))
        return 2;
    if (!image.width || !image.height || image.width > MAX_PIXELS / image.height)
        goto done;
    image.format = PNG_FORMAT_RGB;
    count = (size_t)image.width * image.height;
    rgb = malloc(count * 3U);
    if (rgb == NULL)
        goto done;
    if (png_image_finish_read(&image, NULL, rgb, 0, NULL)) {
        for (i = 0; i < count; i++)
            pixel(proof, rgb + i * 3U);
        ok = 1;
    }
    free(rgb);
done:
    png_image_free(&image);
    return ok ? (proof->matched && proof->unique <= MAX_COLORS ? 0 : 1) : 2;
}

struct jpeg_error {
    struct jpeg_error_mgr base;
    jmp_buf jump;
};

static void proof_jpeg_error(struct jpeg_common_struct *context)
{
    struct jpeg_error *error = (struct jpeg_error *)context->err;
    longjmp(error->jump, 1);
}

static int jpeg_proof(const unsigned char *input, size_t length, struct proof *proof)
{
    struct jpeg_decompress_struct *image;
    struct jpeg_error error;
    JSAMPARRAY row;
    unsigned int x;
    volatile int created = 0;
    volatile int result = 2;

    image = calloc(1, sizeof(*image));
    if (image == NULL)
        return 2;
    image->err = jpeg_std_error(&error.base);
    error.base.error_exit = proof_jpeg_error;
    if (setjmp(error.jump)) {
        if (created)
            jpeg_destroy_decompress(image);
        free(image);
        return 2;
    }
    jpeg_create_decompress(image);
    created = 1;
    jpeg_mem_src(image, input, (unsigned long)length);
    if (jpeg_read_header(image, TRUE) != JPEG_HEADER_OK ||
        !image->image_width || !image->image_height ||
        image->image_width > MAX_PIXELS / image->image_height)
        goto done;
    image->out_color_space = JCS_RGB;
    if (!jpeg_start_decompress(image) || image->output_components != 3 ||
        !image->output_width || !image->output_height ||
        image->output_width > MAX_PIXELS / image->output_height)
        goto done;
    row = (*image->mem->alloc_sarray)((j_common_ptr)image, JPOOL_IMAGE,
                                     image->output_width * 3U, 1);
    while (image->output_scanline < image->output_height) {
        if (jpeg_read_scanlines(image, row, 1) != 1)
            goto done;
        for (x = 0; x < image->output_width; x++)
            pixel(proof, row[0] + x * 3U);
    }
    if (jpeg_finish_decompress(image))
        result = proof->matched && proof->unique <= MAX_COLORS ? 0 : 1;
done:
    jpeg_destroy_decompress(image);
    free(image);
    return result;
}

static int color(const char *text, unsigned char *value)
{
    char *end;
    long number;
    size_t i;
    if (text == NULL || !*text || strlen(text) > 3)
        return 0;
    for (i = 0; text[i]; i++) {
        if (text[i] < '0' || text[i] > '9')
            return 0;
    }
    number = strtol(text, &end, 10);
    if (*end || number < 0 || number > 255)
        return 0;
    *value = (unsigned char)number;
    return 1;
}

int main(int argc, char **argv)
{
    struct proof proof = {0};
    unsigned char *input;
    size_t length;
    int result = 2;

    if (argc != 4 || !color(argv[1], &proof.wanted[0]) ||
        !color(argv[2], &proof.wanted[1]) || !color(argv[3], &proof.wanted[2]))
        return 2;
    input = malloc(MAX_INPUT + 1U);
    if (input == NULL)
        return 2;
    length = fread(input, 1, MAX_INPUT + 1U, stdin);
    if (ferror(stdin) || length == 0 || length > MAX_INPUT || !feof(stdin))
        goto done;
    if (length >= 8 && !memcmp(input, "\211PNG\r\n\032\n", 8))
        result = png_proof(input, length, &proof);
    else if (length >= 2 && input[0] == 0xff && input[1] == 0xd8)
        result = jpeg_proof(input, length, &proof);
done:
    free(input);
    return result;
}
