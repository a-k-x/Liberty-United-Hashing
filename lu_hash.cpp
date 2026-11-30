// lu_hash - hashing helpers for LU server scripts. LoadModule("lu_hash");
//
//   MD5 SHA1 SHA224 SHA256 SHA384 SHA512 RIPEMD128 RIPEMD160 RIPEMD256 RIPEMD320 WHIRLPOOL
//     (text) -> lowercase hex digest
//   BcryptHash(password [, cost]) -> salted bcrypt hash (default cost: 12)
//   BcryptVerify(password, hash) -> bool
//   Argon2Hash(password) -> salted Argon2id hash (3 iterations, 64 MiB, 1 lane)
//   Argon2Verify(password, hash) -> bool
//
// MD5, SHA-1, and RIPEMD are provided for compatibility/checksums only, not password storage.
// Requires OpenSSL, Crypto++, the Argon2 reference library, and a bcrypt library exposing bcrypt.h.
#include <string>
#include <stdint.h>
#include <string.h>

#include "sqapi.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    #include <openssl/provider.h>
#endif
#include <argon2.h>
#include <bcrypt.h>
#include <cryptopp/ripemd.h>

#ifdef _WIN32
    #define LU_EXPORT extern "C" __declspec(dllexport)
#else
    #define LU_EXPORT extern "C" __attribute__((visibility("default")))
#endif

static SQAPI g_api = NULL;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static OSSL_PROVIDER* g_defaultProvider = NULL;
static OSSL_PROVIDER* g_legacyProvider = NULL;
#endif

static SQInteger Throw(HSQUIRRELVM v, const char* message)
{
    return g_api->throwerror(v, message);
}

static bool GetStr(HSQUIRRELVM v, SQInteger idx, std::string& out)
{
    if (g_api->gettype(v, idx) != OT_STRING) return false;
    const SQChar* s = NULL;
    if (SQ_FAILED(g_api->getstring(v, idx, &s)) || !s) return false;
    out.assign(s, (size_t)g_api->getsize(v, idx));
    return true;
}

static void PushStr(HSQUIRRELVM v, const std::string& value)
{
    g_api->pushstring(v, value.data(), (SQInteger)value.size());
}

static bool Digest(const char* name, const std::string& input, std::string& output)
{
    const EVP_MD* md = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MD* fetched = EVP_MD_fetch(NULL, name, NULL);
    md = fetched;
#else
    md = EVP_get_digestbyname(name);
#endif
    if (!md) return false;

    unsigned char bytes[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    const int ok = EVP_Digest(input.data(), input.size(), bytes, &length, md, NULL);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MD_free(fetched);
#endif
    if (ok != 1) return false;

    static const char hex[] = "0123456789abcdef";
    output.clear();
    output.reserve((size_t)length * 2);
    for (unsigned int i = 0; i < length; i++)
    {
        output += hex[bytes[i] >> 4];
        output += hex[bytes[i] & 15];
    }
    return true;
}

template <typename Hash>
static void CryptoDigest(const std::string& input, std::string& output)
{
    Hash hash;
    unsigned char bytes[Hash::DIGESTSIZE];
    hash.CalculateDigest(bytes, reinterpret_cast<const CryptoPP::byte*>(input.data()), input.size());

    static const char hex[] = "0123456789abcdef";
    output.clear();
    output.reserve((size_t)Hash::DIGESTSIZE * 2);
    for (unsigned int i = 0; i < Hash::DIGESTSIZE; i++)
    {
        output += hex[bytes[i] >> 4];
        output += hex[bytes[i] & 15];
    }
}

template <typename Hash>
static SQInteger HashCryptoPP(HSQUIRRELVM v)
{
    std::string input, output;
    if (!GetStr(v, 2, input)) return Throw(v, "hash input must be a string");
    CryptoDigest<Hash>(input, output);
    PushStr(v, output);
    return 1;
}

static SQInteger HashDigest(HSQUIRRELVM v, const char* algorithm)
{
    std::string input, output;
    if (!GetStr(v, 2, input)) return Throw(v, "hash input must be a string");
    if (!Digest(algorithm, input, output))
    {
        if (strcmp(algorithm, "WHIRLPOOL") == 0)
            return Throw(v, "Whirlpool is unavailable; enable the OpenSSL legacy provider");
        return Throw(v, "OpenSSL digest operation failed");
    }
    PushStr(v, output);
    return 1;
}

static SQInteger fnMD5(HSQUIRRELVM v) { return HashDigest(v, "MD5"); }
static SQInteger fnSHA1(HSQUIRRELVM v) { return HashDigest(v, "SHA1"); }
static SQInteger fnSHA224(HSQUIRRELVM v) { return HashDigest(v, "SHA224"); }
static SQInteger fnSHA256(HSQUIRRELVM v) { return HashDigest(v, "SHA256"); }
static SQInteger fnSHA384(HSQUIRRELVM v) { return HashDigest(v, "SHA384"); }
static SQInteger fnSHA512(HSQUIRRELVM v) { return HashDigest(v, "SHA512"); }
static SQInteger fnWhirlpool(HSQUIRRELVM v) { return HashDigest(v, "WHIRLPOOL"); }

static bool HasNul(const std::string& value)
{
    return value.find('\0') != std::string::npos;
}

static bool BcryptInputValid(const std::string& password)
{
    return !HasNul(password) && password.size() <= 72;
}

static SQInteger fnBcryptHash(HSQUIRRELVM v)
{
    std::string password;
    if (!GetStr(v, 2, password)) return Throw(v, "BcryptHash(password [, cost])");
    if (!BcryptInputValid(password))
        return Throw(v, "bcrypt passwords must be NUL-free and at most 72 bytes");

    if (g_api->gettop(v) > 3) return Throw(v, "BcryptHash accepts only a password and optional cost");
    int cost = 12;
    if (g_api->gettop(v) >= 3)
    {
        SQInteger value = 0;
        if (SQ_FAILED(g_api->getinteger(v, 3, &value)) || value < 4 || value > 16)
            return Throw(v, "BcryptHash cost must be between 4 and 16");
        cost = (int)value;
    }

    char salt[BCRYPT_HASHSIZE] = { 0 };
    char hash[BCRYPT_HASHSIZE] = { 0 };
    if (bcrypt_gensalt(cost, salt) != 0 || bcrypt_hashpw(password.c_str(), salt, hash) != 0)
        return Throw(v, "bcrypt hashing failed");
    g_api->pushstring(v, hash, -1);
    return 1;
}

static SQInteger fnBcryptVerify(HSQUIRRELVM v)
{
    std::string password, hash;
    if (!GetStr(v, 2, password) || !GetStr(v, 3, hash))
        return Throw(v, "BcryptVerify(password, hash)");
    if (!BcryptInputValid(password) || HasNul(hash))
        return Throw(v, "invalid bcrypt password or hash");

    const int result = bcrypt_checkpw(password.c_str(), hash.c_str());
    if (result < 0) return Throw(v, "bcrypt hash is invalid or verification failed");
    g_api->pushbool(v, result == 0 ? SQTrue : SQFalse);
    return 1;
}

static SQInteger fnArgon2Hash(HSQUIRRELVM v)
{
    std::string password;
    if (!GetStr(v, 2, password)) return Throw(v, "Argon2Hash(password)");

    const uint32_t timeCost = 3;
    const uint32_t memoryKiB = 65536;
    const uint32_t parallelism = 1;
    const uint32_t saltLength = 16;
    const uint32_t hashLength = 32;
    unsigned char salt[saltLength];
    if (RAND_bytes(salt, (int)saltLength) != 1)
        return Throw(v, "secure salt generation failed");

    const size_t encodedLength = argon2_encodedlen(
        timeCost, memoryKiB, parallelism, saltLength, hashLength, Argon2_id);
    std::string encoded(encodedLength, '\0');
    const int result = argon2id_hash_encoded(
        timeCost, memoryKiB, parallelism,
        password.data(), password.size(),
        salt, saltLength, hashLength,
        &encoded[0], encoded.size());
    if (result != ARGON2_OK)
        return Throw(v, argon2_error_message(result));

    encoded.resize(strlen(encoded.c_str()));
    PushStr(v, encoded);
    return 1;
}

static SQInteger fnArgon2Verify(HSQUIRRELVM v)
{
    std::string password, hash;
    if (!GetStr(v, 2, password) || !GetStr(v, 3, hash) || HasNul(hash))
        return Throw(v, "Argon2Verify(password, hash)");

    const int result = argon2id_verify(hash.c_str(), password.data(), password.size());
    if (result == ARGON2_VERIFY_MISMATCH)
    {
        g_api->pushbool(v, SQFalse);
        return 1;
    }
    if (result != ARGON2_OK)
        return Throw(v, argon2_error_message(result));
    g_api->pushbool(v, SQTrue);
    return 1;
}

static void Register(HSQUIRRELVM v, const char* name, SQFUNCTION fn, SQInteger nargs)
{
    g_api->pushroottable(v);
    g_api->pushstring(v, name, -1);
    g_api->newclosure(v, fn, 0);
    g_api->setparamscheck(v, nargs, NULL);
    g_api->setnativeclosurename(v, -1, name);
    g_api->newslot(v, -3, SQFalse);
    g_api->pop(v, 1);
}

LU_EXPORT SQRESULT SQLoad(HSQUIRRELVM v, SQAPI api)
{
    g_api = api;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    g_defaultProvider = OSSL_PROVIDER_load(NULL, "default");
    g_legacyProvider = OSSL_PROVIDER_load(NULL, "legacy");
    if (!g_defaultProvider)
    {
        if (g_legacyProvider) { OSSL_PROVIDER_unload(g_legacyProvider); g_legacyProvider = NULL; }
        return Throw(v, "failed to load the OpenSSL default provider");
    }
#endif
    Register(v, "MD5", fnMD5, 2);
    Register(v, "SHA1", fnSHA1, 2);
    Register(v, "SHA224", fnSHA224, 2);
    Register(v, "SHA256", fnSHA256, 2);
    Register(v, "SHA384", fnSHA384, 2);
    Register(v, "SHA512", fnSHA512, 2);
    Register(v, "Whirlpool", fnWhirlpool, 2);
    Register(v, "WHIRLPOOL", fnWhirlpool, 2);
    Register(v, "RIPEMD128", HashCryptoPP<CryptoPP::RIPEMD128>, 2);
    Register(v, "RIPEMD160", HashCryptoPP<CryptoPP::RIPEMD160>, 2);
    Register(v, "RIPEMD256", HashCryptoPP<CryptoPP::RIPEMD256>, 2);
    Register(v, "RIPEMD320", HashCryptoPP<CryptoPP::RIPEMD320>, 2);
    Register(v, "BcryptHash", fnBcryptHash, -2);
    Register(v, "BcryptVerify", fnBcryptVerify, 3);
    Register(v, "Argon2Hash", fnArgon2Hash, 2);
    Register(v, "Argon2Verify", fnArgon2Verify, 3);
    return 0;
}

LU_EXPORT SQRESULT SQUnload(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (g_legacyProvider) { OSSL_PROVIDER_unload(g_legacyProvider); g_legacyProvider = NULL; }
    if (g_defaultProvider) { OSSL_PROVIDER_unload(g_defaultProvider); g_defaultProvider = NULL; }
#endif
    g_api = NULL;
    return 0;
}

LU_EXPORT SQRESULT SQCallback(unsigned int callback, void* data)
{
    (void)callback;
    (void)data;
    return 0;
}

LU_EXPORT SQRESULT SQPulse(void)
{
    return 0;
}
