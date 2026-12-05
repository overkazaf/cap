#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#elif defined(__linux__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "devicefp.h"

#include <stdio.h>
#include <string.h>

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#elif defined(__linux__)
#include <sys/utsname.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <sys/utsname.h>
#endif

#ifndef CAP_RELAY_CLIENT_KEY
#define CAP_RELAY_CLIENT_KEY "cap-trial-relay-v1-hmac-salt"
#endif

#define CAP_FP_DOMAIN_PREFIX "cap-hw-fp-v1|"
#define CAP_SHA256_BLOCK_SIZE 64
#define CAP_SHA256_DIGEST_SIZE 32

/* ==================== Secure Memory Hygiene ==================== */

static void cap_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

/* ==================== Self-Contained C99 SHA-256 ==================== */

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t buffer[CAP_SHA256_BLOCK_SIZE];
    size_t buffer_len;
} cap_sha256_ctx;

static const uint32_t CAP_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t cap_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void cap_sha256_transform(cap_sha256_ctx *ctx, const uint8_t block[CAP_SHA256_BLOCK_SIZE]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = cap_rotr32(w[i - 15], 7) ^ cap_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = cap_rotr32(w[i - 2], 17) ^ cap_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; ++i) {
        uint32_t S1 = cap_rotr32(e, 6) ^ cap_rotr32(e, 11) ^ cap_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + CAP_SHA256_K[i] + w[i];
        uint32_t S0 = cap_rotr32(a, 2) ^ cap_rotr32(a, 13) ^ cap_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    cap_secure_zero(w, sizeof(w));
}

static void cap_sha256_init(cap_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bit_len = 0;
    ctx->buffer_len = 0;
}

static void cap_sha256_update(cap_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    size_t offset = 0;
    if (data == NULL || len == 0) {
        return;
    }

    ctx->bit_len += ((uint64_t)len) * 8u;

    if (ctx->buffer_len > 0) {
        size_t need = CAP_SHA256_BLOCK_SIZE - ctx->buffer_len;
        if (len < need) {
            memcpy(ctx->buffer + ctx->buffer_len, data, len);
            ctx->buffer_len += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buffer_len, data, need);
        cap_sha256_transform(ctx, ctx->buffer);
        ctx->buffer_len = 0;
        offset = need;
    }

    while (offset + CAP_SHA256_BLOCK_SIZE <= len) {
        cap_sha256_transform(ctx, data + offset);
        offset += CAP_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        ctx->buffer_len = len - offset;
        memcpy(ctx->buffer, data + offset, ctx->buffer_len);
    }
}

static void cap_sha256_update_str(cap_sha256_ctx *ctx, const char *s) {
    if (s == NULL) {
        return;
    }
    cap_sha256_update(ctx, (const uint8_t *)s, strlen(s));
}

static void cap_sha256_final(cap_sha256_ctx *ctx, uint8_t digest[CAP_SHA256_DIGEST_SIZE]) {
    size_t i;
    uint64_t bit_len = ctx->bit_len;

    ctx->buffer[ctx->buffer_len++] = 0x80u;
    if (ctx->buffer_len > 56) {
        memset(ctx->buffer + ctx->buffer_len, 0, CAP_SHA256_BLOCK_SIZE - ctx->buffer_len);
        cap_sha256_transform(ctx, ctx->buffer);
        ctx->buffer_len = 0;
    }
    memset(ctx->buffer + ctx->buffer_len, 0, 56 - ctx->buffer_len);

    for (i = 0; i < 8; ++i) {
        ctx->buffer[56 + i] = (uint8_t)((bit_len >> (56u - (unsigned int)(i * 8))) & 0xffu);
    }
    cap_sha256_transform(ctx, ctx->buffer);

    for (i = 0; i < 8; ++i) {
        digest[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xffu);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xffu);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xffu);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xffu);
    }

    cap_secure_zero(ctx, sizeof(*ctx));
}

static void cap_bytes_to_hex(const uint8_t *bytes, size_t len, char *out_hex) {
    static const char hex_digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; ++i) {
        out_hex[i * 2]     = hex_digits[(bytes[i] >> 4) & 0x0fu];
        out_hex[i * 2 + 1] = hex_digits[bytes[i] & 0x0fu];
    }
    out_hex[len * 2] = '\0';
}

/* ==================== Self-Contained C99 HMAC-SHA256 ==================== */

typedef struct {
    cap_sha256_ctx inner;
    uint8_t opad[CAP_SHA256_BLOCK_SIZE];
} cap_hmac_sha256_ctx;

static void cap_hmac_sha256_init(cap_hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_len) {
    uint8_t k_block[CAP_SHA256_BLOCK_SIZE];
    uint8_t ipad[CAP_SHA256_BLOCK_SIZE];
    size_t i;

    memset(k_block, 0, sizeof(k_block));
    if (key != NULL && key_len > 0) {
        if (key_len > CAP_SHA256_BLOCK_SIZE) {
            cap_sha256_ctx kctx;
            cap_sha256_init(&kctx);
            cap_sha256_update(&kctx, key, key_len);
            cap_sha256_final(&kctx, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (i = 0; i < CAP_SHA256_BLOCK_SIZE; ++i) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    }

    cap_sha256_init(&ctx->inner);
    cap_sha256_update(&ctx->inner, ipad, sizeof(ipad));

    cap_secure_zero(k_block, sizeof(k_block));
    cap_secure_zero(ipad, sizeof(ipad));
}

static void cap_hmac_sha256_update_str(cap_hmac_sha256_ctx *ctx, const char *s) {
    cap_sha256_update_str(&ctx->inner, s);
}

static void cap_hmac_sha256_final(cap_hmac_sha256_ctx *ctx, uint8_t out_mac[CAP_SHA256_DIGEST_SIZE]) {
    uint8_t inner_digest[CAP_SHA256_DIGEST_SIZE];
    cap_sha256_ctx outer;

    cap_sha256_final(&ctx->inner, inner_digest);

    cap_sha256_init(&outer);
    cap_sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    cap_sha256_update(&outer, inner_digest, sizeof(inner_digest));
    cap_sha256_final(&outer, out_mac);

    cap_secure_zero(inner_digest, sizeof(inner_digest));
    cap_secure_zero(ctx->opad, sizeof(ctx->opad));
}

/* ==================== OS Hardware Signal Collector ==================== */

#if defined(__APPLE__)

static int cap_darwin_read_iokit_prop(CFStringRef prop_key, char *buf, size_t buf_len) {
    io_service_t service = IO_OBJECT_NULL;
    CFTypeRef prop = NULL;
    int ok = 0;

    if (buf == NULL || buf_len < 2) {
        return 0;
    }
    buf[0] = '\0';

    service = IOServiceGetMatchingService(0, IOServiceMatching("IOPlatformExpertDevice"));
    if (service == IO_OBJECT_NULL) {
        service = IORegistryEntryFromPath(0, "IOService:/");
    }
    if (service == IO_OBJECT_NULL) {
        return 0;
    }

    prop = IORegistryEntryCreateCFProperty(service, prop_key, kCFAllocatorDefault, 0);
    if (prop != NULL) {
        if (CFGetTypeID(prop) == CFStringGetTypeID()) {
            if (CFStringGetCString((CFStringRef)prop, buf, (CFIndex)buf_len, kCFStringEncodingUTF8)) {
                if (buf[0] != '\0') {
                    ok = 1;
                }
            }
        }
        CFRelease(prop);
    }

    IOObjectRelease(service);
    return ok;
}

int cap_collect_hw_id(char *out, size_t out_len) {
    char uuid[128];
    char model[128];
    size_t model_len = sizeof(model) - 1;
    int32_t ncpu = 0;
    size_t ncpu_len = sizeof(ncpu);
    int written;

    if (out == NULL || out_len < 32) {
        return -1;
    }

    uuid[0] = '\0';
    model[0] = '\0';

    if (!cap_darwin_read_iokit_prop(CFSTR(kIOPlatformUUIDKey), uuid, sizeof(uuid))) {
        (void)cap_darwin_read_iokit_prop(CFSTR(kIOPlatformSerialNumberKey), uuid, sizeof(uuid));
    }

    if (sysctlbyname("hw.model", model, &model_len, NULL, 0) == 0 && model_len > 0) {
        if (model_len >= sizeof(model)) {
            model_len = sizeof(model) - 1;
        }
        model[model_len] = '\0';
    } else {
        model[0] = '\0';
    }

    if (sysctlbyname("hw.ncpu", &ncpu, &ncpu_len, NULL, 0) != 0 || ncpu < 0) {
        ncpu = 0;
    }

    if (uuid[0] == '\0' && model[0] == '\0') {
        out[0] = '\0';
        return -2;
    }

    written = snprintf(out, out_len, "darwin|uuid=%s|model=%s|ncpu=%d", uuid, model, (int)ncpu);
    cap_secure_zero(uuid, sizeof(uuid));
    cap_secure_zero(model, sizeof(model));

    if (written < 0 || (size_t)written >= out_len) {
        out[0] = '\0';
        return -3;
    }
    return 0;
}

#elif defined(__linux__)

static int cap_linux_read_trimmed_file(const char *path, char *buf, size_t buf_len) {
    FILE *fp = NULL;
    size_t n = 0;

    if (path == NULL || buf == NULL || buf_len < 2) {
        return 0;
    }
    buf[0] = '\0';

    fp = fopen(path, "r");
    if (fp == NULL) {
        return 0;
    }
    n = fread(buf, 1, buf_len - 1, fp);
    fclose(fp);

    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return n > 0 ? 1 : 0;
}

int cap_collect_hw_id(char *out, size_t out_len) {
    char mid[128];
    char dmi[128];
    struct utsname u;
    const char *sysname = "";
    const char *machine = "";
    int written;

    if (out == NULL || out_len < 32) {
        return -1;
    }

    mid[0] = '\0';
    dmi[0] = '\0';

    if (!cap_linux_read_trimmed_file("/etc/machine-id", mid, sizeof(mid))) {
        (void)cap_linux_read_trimmed_file("/var/lib/dbus/machine-id", mid, sizeof(mid));
    }
    (void)cap_linux_read_trimmed_file("/sys/class/dmi/id/product_uuid", dmi, sizeof(dmi));

    memset(&u, 0, sizeof(u));
    if (uname(&u) == 0) {
        sysname = u.sysname;
        machine = u.machine;
    }

    if (mid[0] == '\0' && dmi[0] == '\0' && machine[0] == '\0') {
        out[0] = '\0';
        return -2;
    }

    written = snprintf(
        out, out_len,
        "linux|mid=%s|dmi=%s|sys=%s|arch=%s",
        mid, dmi, sysname, machine
    );
    cap_secure_zero(mid, sizeof(mid));
    cap_secure_zero(dmi, sizeof(dmi));

    if (written < 0 || (size_t)written >= out_len) {
        out[0] = '\0';
        return -3;
    }
    return 0;
}

#elif defined(_WIN32)

int cap_collect_hw_id(char *out, size_t out_len) {
    char guid[128];
    DWORD guid_size = (DWORD)sizeof(guid);
    LONG reg_res;
    SYSTEM_INFO si;
    int written;

    if (out == NULL || out_len < 32) {
        return -1;
    }

    guid[0] = '\0';
    reg_res = RegGetValueA(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Cryptography",
        "MachineGuid",
        RRF_RT_REG_SZ,
        NULL,
        guid,
        &guid_size
    );
    if (reg_res != ERROR_SUCCESS) {
        guid[0] = '\0';
    } else {
        guid[sizeof(guid) - 1] = '\0';
    }

    memset(&si, 0, sizeof(si));
    GetSystemInfo(&si);

    if (guid[0] == '\0' && si.dwNumberOfProcessors == 0) {
        out[0] = '\0';
        return -2;
    }

    written = snprintf(
        out, out_len,
        "windows|guid=%s|arch=%u|ncpu=%lu",
        guid,
        (unsigned int)si.wProcessorArchitecture,
        (unsigned long)si.dwNumberOfProcessors
    );
    cap_secure_zero(guid, sizeof(guid));

    if (written < 0 || (size_t)written >= out_len) {
        out[0] = '\0';
        return -3;
    }
    return 0;
}

#else

int cap_collect_hw_id(char *out, size_t out_len) {
    struct utsname u;
    int written;

    if (out == NULL || out_len < 32) {
        return -1;
    }
    memset(&u, 0, sizeof(u));
    if (uname(&u) != 0) {
        out[0] = '\0';
        return -2;
    }
    written = snprintf(out, out_len, "unix|sys=%s|arch=%s", u.sysname, u.machine);
    if (written < 0 || (size_t)written >= out_len) {
        out[0] = '\0';
        return -3;
    }
    return 0;
}

#endif

/* ==================== Public C API ==================== */

const char *cap_devicefp_engine(void) {
    return "c-native-v1";
}

const char *cap_default_relay_client_key(void) {
    return CAP_RELAY_CLIENT_KEY;
}

int cap_sha256_hex(const uint8_t *data, size_t data_len, char out_hex[CAP_DEVICEFP_BUF_LEN]) {
    cap_sha256_ctx ctx;
    uint8_t digest[CAP_SHA256_DIGEST_SIZE];

    if (out_hex == NULL) {
        return -1;
    }
    if (data == NULL && data_len > 0) {
        return -1;
    }

    cap_sha256_init(&ctx);
    if (data_len > 0) {
        cap_sha256_update(&ctx, data, data_len);
    }
    cap_sha256_final(&ctx, digest);
    cap_bytes_to_hex(digest, sizeof(digest), out_hex);
    cap_secure_zero(digest, sizeof(digest));
    return 0;
}

int cap_device_fingerprint(char out_hex[CAP_DEVICEFP_BUF_LEN]) {
    char hw_buf[512];
    cap_sha256_ctx ctx;
    uint8_t digest[CAP_SHA256_DIGEST_SIZE];
    int rc;

    if (out_hex == NULL) {
        return -1;
    }

    rc = cap_collect_hw_id(hw_buf, sizeof(hw_buf));
    if (rc != 0) {
        cap_secure_zero(hw_buf, sizeof(hw_buf));
        out_hex[0] = '\0';
        return rc;
    }

    cap_sha256_init(&ctx);
    cap_sha256_update_str(&ctx, CAP_FP_DOMAIN_PREFIX);
    cap_sha256_update_str(&ctx, hw_buf);
    cap_sha256_final(&ctx, digest);

    cap_secure_zero(hw_buf, sizeof(hw_buf));
    cap_bytes_to_hex(digest, sizeof(digest), out_hex);
    cap_secure_zero(digest, sizeof(digest));
    return 0;
}

int cap_sign_relay_request(
    const char *client_key,
    const char *device_fp,
    const char *timestamp,
    const char *nonce,
    const char *method,
    const char *path,
    const char *model,
    const char *body_sha256,
    char out_sig_hex[CAP_DEVICEFP_BUF_LEN]
) {
    const char *effective_key = client_key;
    cap_hmac_sha256_ctx hmac;
    uint8_t mac[CAP_SHA256_DIGEST_SIZE];

    if (out_sig_hex == NULL ||
        device_fp == NULL || device_fp[0] == '\0' ||
        timestamp == NULL || nonce == NULL ||
        method == NULL || path == NULL ||
        model == NULL || body_sha256 == NULL) {
        return -1;
    }

    if (effective_key == NULL || effective_key[0] == '\0') {
        effective_key = CAP_RELAY_CLIENT_KEY;
    }

    cap_hmac_sha256_init(&hmac, (const uint8_t *)effective_key, strlen(effective_key));
    cap_hmac_sha256_update_str(&hmac, "v1|");
    cap_hmac_sha256_update_str(&hmac, device_fp);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, timestamp);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, nonce);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, method);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, path);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, model);
    cap_hmac_sha256_update_str(&hmac, "|");
    cap_hmac_sha256_update_str(&hmac, body_sha256);
    cap_hmac_sha256_final(&hmac, mac);

    cap_bytes_to_hex(mac, sizeof(mac), out_sig_hex);
    cap_secure_zero(mac, sizeof(mac));
    return 0;
}
