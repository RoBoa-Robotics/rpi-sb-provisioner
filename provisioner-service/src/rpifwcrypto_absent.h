#pragma once

// Stand-in for <rpifwcrypto.h> on hosts that are not a Raspberry Pi. Every call
// fails as the real library does without /dev/vcio_crypto, so keywrap reports
// NoService and refuses to store secrets.

#include <cstddef>
#include <cstdint>

#define ARM_CRYPTO_KEY_STATUS_TYPE_DEVICE_PRIVATE_KEY 0u
#define ARM_CRYPTO_KEY_STATUS_GEN_LOCKED 0u
// Not the library's value: only has to admit keywrap's salt, as HMAC then fails.
#define RPI_FW_CRYPTO_HMAC_MSG_MAX_SIZE 4096u

enum {
    RPI_FW_CRYPTO_KEY_NOT_SET = 1,
    RPI_FW_CRYPTO_KEY_LOCKED = 2,
};

inline int rpi_fw_crypto_get_num_otp_keys() { return -1; }
inline int rpi_fw_crypto_get_key_status(uint32_t, uint32_t*) { return -1; }
inline int rpi_fw_crypto_hmac_sha256(uint32_t, uint32_t, const uint8_t*, size_t, uint8_t*) { return -1; }
inline int rpi_fw_crypto_gen_ecdsa_key(uint32_t, uint32_t) { return -1; }
inline int rpi_fw_crypto_get_last_error() { return 0; }
inline const char* rpi_fw_crypto_strerror(int) { return "not a Raspberry Pi"; }
