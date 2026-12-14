#include "pqc/enrollment_wire.h"

#include <string.h>

#include <nanopb/pb_decode.h>
#include <nanopb/pb_encode.h>

static bool encode_uint32(pb_encode_ctx_t *ctx, pb_tag_t tag, uint32_t value)
{
    return pb_encode_tag(ctx, PB_WT_VARINT, tag) &&
           pb_encode_varint(ctx, value);
}

static bool encode_bytes(pb_encode_ctx_t *ctx, pb_tag_t tag,
    const uint8_t *data, size_t len)
{
    if (len > PB_SIZE_MAX || (len > 0u && data == NULL))
        return false;
    return pb_encode_tag(ctx, PB_WT_STRING, tag) &&
           pb_encode_string(ctx, data, (pb_size_t)len);
}

static bool encode_text(pb_encode_ctx_t *ctx, pb_tag_t tag,
    const char *data, size_t capacity)
{
    size_t len = 0u;
    while (len < capacity && data[len] != '\0')
        ++len;
    if (len == capacity)
        return false;
    return encode_bytes(ctx, tag, (const uint8_t *)data, len);
}

static bool decode_bytes(pb_decode_ctx_t *ctx, uint8_t *out, size_t capacity,
    size_t *out_len)
{
    pb_size_t old_length;
    size_t len;

    if (!pb_decode_open_substream(ctx, &old_length))
        return false;
    len = ctx->bytes_left;
    if (len > capacity) {
        (void)pb_decode_close_substream(ctx, old_length);
        return false;
    }
    if (len > 0u && !pb_read(ctx, out, (pb_size_t)len))
        return false;
    if (!pb_decode_close_substream(ctx, old_length))
        return false;
    *out_len = len;
    return true;
}

static bool decode_text(pb_decode_ctx_t *ctx, char *out, size_t capacity)
{
    size_t len = 0;
    if (capacity == 0u || !decode_bytes(ctx, (uint8_t *)out, capacity - 1u,
            &len))
        return false;
    if (memchr(out, '\0', len) != NULL)
        return false;
    out[len] = '\0';
    return true;
}

static bool read_varint_field(pb_decode_ctx_t *ctx, pb_wire_type_t wire,
    uint32_t *value)
{
    return wire == PB_WT_VARINT && pb_decode_varint32(ctx, value);
}

bool pqc_enrollment_request_encode(const PqcEnrollmentRequest *message,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    pb_encode_ctx_t ctx;

    if (message == NULL || out == NULL || out_len == NULL ||
            out_cap > PB_SIZE_MAX || message->csr_der_len > PQC_CSR_MAX_DER ||
            message->protocol_version != PQC_ENROLLMENT_VERSION ||
            message->csr_der_len == 0u)
        return false;

    pb_init_encode_ctx_for_buffer(&ctx, out, (pb_size_t)out_cap);
    if (!encode_uint32(&ctx, 1u, message->protocol_version) ||
            !encode_bytes(&ctx, 2u, message->csr_der, message->csr_der_len) ||
            !encode_text(&ctx, 3u, message->username,
                sizeof(message->username)) ||
            !encode_text(&ctx, 4u, message->password,
                sizeof(message->password)))
        return false;
    *out_len = ctx.bytes_written;
    return *out_len <= PQC_ENROLLMENT_MAX_FRAME;
}

bool pqc_enrollment_request_decode(const uint8_t *data, size_t data_len,
    PqcEnrollmentRequest *message)
{
    pb_decode_ctx_t ctx;
    uint8_t seen = 0u;

    if (data == NULL || message == NULL || data_len > PQC_ENROLLMENT_MAX_FRAME ||
            data_len > PB_SIZE_MAX)
        return false;
    memset(message, 0, sizeof(*message));
    pb_init_decode_ctx_for_buffer(&ctx, data, (pb_size_t)data_len);
    while (ctx.bytes_left > 0u) {
        pb_wire_type_t wire;
        pb_tag_t tag;
        bool eof = false;
        if (!pb_decode_tag(&ctx, &wire, &tag, &eof))
            return false;
        if (tag == 0u || tag > 0x1fffffffu)
            return false;
        if (tag > 4u) {
            if (!pb_skip_field(&ctx, wire))
                return false;
            continue;
        }
        if ((seen & (uint8_t)(1u << tag)) != 0u)
            return false;
        seen |= (uint8_t)(1u << tag);
        switch (tag) {
        case 1:
            if (!read_varint_field(&ctx, wire, &message->protocol_version))
                return false;
            break;
        case 2:
            if (wire != PB_WT_STRING || !decode_bytes(&ctx,
                    message->csr_der, sizeof(message->csr_der),
                    &message->csr_der_len))
                return false;
            break;
        case 3:
            if (wire != PB_WT_STRING || !decode_text(&ctx,
                    message->username, sizeof(message->username)))
                return false;
            break;
        case 4:
            if (wire != PB_WT_STRING || !decode_text(&ctx,
                    message->password, sizeof(message->password)))
                return false;
            break;
        default:
            return false;
        }
    }
    return (seen & 0x1eu) == 0x1eu &&
           message->protocol_version == PQC_ENROLLMENT_VERSION &&
           message->csr_der_len > 0u;
}

static bool valid_response(const PqcEnrollmentResponse *message)
{
    return message->protocol_version == PQC_ENROLLMENT_VERSION &&
           message->result_code <= PQC_RESULT_INTERNAL &&
           ((message->result_code == PQC_RESULT_OK) ==
            (message->certificate_der_len > 0u));
}

bool pqc_enrollment_response_encode(const PqcEnrollmentResponse *message,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    pb_encode_ctx_t ctx;

    if (message == NULL || out == NULL || out_len == NULL ||
            out_cap > PB_SIZE_MAX || message->certificate_der_len > PQC_CERT_MAX_DER ||
            !valid_response(message))
        return false;
    pb_init_encode_ctx_for_buffer(&ctx, out, (pb_size_t)out_cap);
    if (!encode_uint32(&ctx, 1u, message->protocol_version) ||
            !encode_uint32(&ctx, 2u, message->result_code) ||
            !encode_text(&ctx, 3u, message->diagnostic,
                sizeof(message->diagnostic)) ||
            !encode_bytes(&ctx, 4u, message->certificate_der,
                message->certificate_der_len))
        return false;
    *out_len = ctx.bytes_written;
    return *out_len <= PQC_ENROLLMENT_MAX_FRAME;
}

bool pqc_enrollment_response_decode(const uint8_t *data, size_t data_len,
    PqcEnrollmentResponse *message)
{
    pb_decode_ctx_t ctx;
    uint8_t seen = 0u;

    if (data == NULL || message == NULL || data_len > PQC_ENROLLMENT_MAX_FRAME ||
            data_len > PB_SIZE_MAX)
        return false;
    memset(message, 0, sizeof(*message));
    pb_init_decode_ctx_for_buffer(&ctx, data, (pb_size_t)data_len);
    while (ctx.bytes_left > 0u) {
        pb_wire_type_t wire;
        pb_tag_t tag;
        bool eof = false;
        if (!pb_decode_tag(&ctx, &wire, &tag, &eof))
            return false;
        if (tag == 0u || tag > 0x1fffffffu)
            return false;
        if (tag > 4u) {
            if (!pb_skip_field(&ctx, wire))
                return false;
            continue;
        }
        if ((seen & (uint8_t)(1u << tag)) != 0u)
            return false;
        seen |= (uint8_t)(1u << tag);
        switch (tag) {
        case 1:
            if (!read_varint_field(&ctx, wire, &message->protocol_version))
                return false;
            break;
        case 2:
            if (!read_varint_field(&ctx, wire, &message->result_code))
                return false;
            break;
        case 3:
            if (wire != PB_WT_STRING || !decode_text(&ctx,
                    message->diagnostic, sizeof(message->diagnostic)))
                return false;
            break;
        case 4:
            if (wire != PB_WT_STRING || !decode_bytes(&ctx,
                    message->certificate_der, sizeof(message->certificate_der),
                    &message->certificate_der_len))
                return false;
            break;
        default:
            return false;
        }
    }
    return valid_response(message);
}

bool pqc_frame_encode(const uint8_t *message, size_t message_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (message == NULL || out == NULL || out_len == NULL ||
            message_len == 0u || message_len > PQC_ENROLLMENT_MAX_FRAME ||
            out_cap < message_len + 4u)
        return false;
    out[0] = (uint8_t)(message_len >> 24);
    out[1] = (uint8_t)(message_len >> 16);
    out[2] = (uint8_t)(message_len >> 8);
    out[3] = (uint8_t)message_len;
    memcpy(out + 4u, message, message_len);
    *out_len = message_len + 4u;
    return true;
}

bool pqc_frame_decode_header(const uint8_t header[4], size_t *message_len)
{
    size_t len;
    if (header == NULL || message_len == NULL)
        return false;
    len = ((size_t)header[0] << 24) | ((size_t)header[1] << 16) |
          ((size_t)header[2] << 8) | (size_t)header[3];
    if (len == 0u || len > PQC_ENROLLMENT_MAX_FRAME)
        return false;
    *message_len = len;
    return true;
}

static bool read_exact(PqcReader reader, void *ctx, uint8_t *dst, size_t left)
{
    while (left) {
        size_t n = reader(ctx, dst, left);
        if (!n || n > left)
            return false;
        dst += n;
        left -= n;
    }
    return true;
}

bool pqc_frame_read(PqcReader reader, void *ctx, uint8_t *out,
    size_t capacity, size_t *length)
{
    uint8_t header[4];
    size_t len;
    if (!reader || !out || !length || !read_exact(reader, ctx, header, 4) ||
        !pqc_frame_decode_header(header, &len) || len > capacity ||
        !read_exact(reader, ctx, out, len))
        return false;
    *length = len;
    return true;
}
