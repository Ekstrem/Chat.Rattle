// Each borrowed Rattle slice crosses the ABI as an address followed by size_t.
#include <limits.h>
#include <stdint.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#if OPENSSL_VERSION_MAJOR != 3
#error Messages requires OpenSSL 3
#endif

int messages_hs256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                   const uint8_t *signature, size_t signature_len) {
    if (!key || key_len < 32 || key_len > INT_MAX || !data || !data_len ||
        !signature || signature_len != SHA256_DIGEST_LENGTH) return 0;

    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    int valid = HMAC(EVP_sha256(), key, (int)key_len, data, data_len, mac, &len) != NULL &&
                len == SHA256_DIGEST_LENGTH && CRYPTO_memcmp(mac, signature, len) == 0;
    OPENSSL_cleanse(mac, sizeof mac);
    return valid;
}
