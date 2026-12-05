#ifndef CAP_DEVICEFP_H
#define CAP_DEVICEFP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CAP_DEVICEFP_HEX_LEN 64
#define CAP_DEVICEFP_BUF_LEN 65

/*
 * Returns the static identifier of this native fingerprint/auth engine
 * ("c-native-v1").
 */
const char *cap_devicefp_engine(void);

/*
 * Returns the built-in fallback relay signing key (overridable at compile time
 * via -DCAP_RELAY_CLIENT_KEY="...").
 */
const char *cap_default_relay_client_key(void);

/*
 * Collects platform hardware signals into `out` (NUL-terminated).
 * Raw signals are intended only for internal hashing and must never be exposed
 * directly over the network.
 * Returns 0 on success, negative error code on failure.
 */
int cap_collect_hw_id(char *out, size_t out_len);

/*
 * Computes lowercase 64-char hex SHA-256 of `data[0..data_len)` into `out_hex`.
 * Returns 0 on success, negative error code on failure.
 */
int cap_sha256_hex(const uint8_t *data, size_t data_len, char out_hex[CAP_DEVICEFP_BUF_LEN]);

/*
 * Computes the irreversible, domain-separated device fingerprint:
 *   SHA256("cap-hw-fp-v1|" + hw_signals)
 * Writes 64 lowercase hex characters plus a NUL terminator into `out_hex`.
 * Returns 0 on success, negative error code on failure.
 */
int cap_device_fingerprint(char out_hex[CAP_DEVICEFP_BUF_LEN]);

/*
 * Computes the relay request authentication signature:
 *   HMAC-SHA256(key, "v1|" + device_fp + "|" + timestamp + "|" + nonce + "|" +
 *                    method + "|" + path + "|" + model + "|" + body_sha256)
 * If `client_key` is NULL or empty, falls back to cap_default_relay_client_key().
 * Writes 64 lowercase hex characters plus a NUL terminator into `out_sig_hex`.
 * Returns 0 on success, negative error code on failure.
 */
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
);

#ifdef __cplusplus
}
#endif

#endif /* CAP_DEVICEFP_H */
