#ifndef LU_BCRYPT_COMPAT_H
#define LU_BCRYPT_COMPAT_H

#define BCRYPT_HASHSIZE 64

#ifdef __cplusplus
extern "C" {
#endif

int bcrypt_gensalt(int workfactor, char salt[BCRYPT_HASHSIZE]);
int bcrypt_hashpw(const char* password, const char* salt, char hash[BCRYPT_HASHSIZE]);
int bcrypt_checkpw(const char* password, const char* hash);

#ifdef __cplusplus
}
#endif

#endif
