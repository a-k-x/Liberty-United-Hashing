#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "bcrypt.h"
#include "../third_party/Bcrypt.cpp/src/node_blf.h"

static bool HasBcryptPrefix(const char* value)
{
    if (!value || value[0] != '$' || value[1] != '2' ||
        (value[2] != 'a' && value[2] != 'b') ||
        value[3] != '$' || value[4] < '0' || value[4] > '1' ||
        value[5] < '0' || value[5] > '6' || value[6] != '$')
        return false;
    const unsigned int cost = (unsigned int)(value[4] - '0') * 10u + (unsigned int)(value[5] - '0');
    return cost >= 4 && cost <= 16;
}

static bool ValidBcrypt(const char* value, size_t expectedLength)
{
    if (!value || strlen(value) != expectedLength || !HasBcryptPrefix(value)) return false;
    static const char alphabet[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for (size_t i = 7; i < expectedLength; i++)
    {
        if (!strchr(alphabet, value[i])) return false;
    }
    return true;
}

extern "C" int bcrypt_gensalt(int workfactor, char salt[BCRYPT_HASHSIZE])
{
    if (!salt || workfactor < 4 || workfactor > 16) return 1;
    uint8_t seed[16];
    if (RAND_bytes(seed, sizeof(seed)) != 1) return 1;
    memset(salt, 0, BCRYPT_HASHSIZE);
    node_bcrypt_gensalt('b', (uint8_t)workfactor, seed, salt);
    OPENSSL_cleanse(seed, sizeof(seed));
    return strlen(salt) == 29 ? 0 : 1;
}

extern "C" int bcrypt_hashpw(const char* password, const char* salt, char hash[BCRYPT_HASHSIZE])
{
    if (!password || !hash || (!ValidBcrypt(salt, 29) && !ValidBcrypt(salt, 60))) return 1;
    memset(hash, 0, BCRYPT_HASHSIZE);
    node_bcrypt(password, strlen(password), salt, hash);
    return ValidBcrypt(hash, 60) ? 0 : 1;
}

extern "C" int bcrypt_checkpw(const char* password, const char* hash)
{
    if (!password || !ValidBcrypt(hash, 60)) return -1;
    char computed[BCRYPT_HASHSIZE] = { 0 };
    if (bcrypt_hashpw(password, hash, computed) != 0) return -1;
    return CRYPTO_memcmp(hash, computed, 60) == 0 ? 0 : 1;
}
