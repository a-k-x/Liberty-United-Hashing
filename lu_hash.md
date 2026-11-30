# `lu_hash` - Squirrel Hashing Module

Adds digest functions and password-hashing helpers to LU server scripts.

## Install

Copy the module matching your server into its `Modules` directory, then load it:

```squirrel
LoadModule("lu_hash");
```

The provided binaries are **32-bit (x86)**:

- Windows: `lu_hash.dll`
- Linux: `lu_hash.so`

The Linux module needs the 32-bit C++ runtime (`libstdc++.so.6`, `libgcc_s.so.1`, and glibc). Make sure these are available on the server. No 64-bit Linux binary is included.

## Digest functions

Each function takes one string and returns a lowercase hexadecimal digest. Names are case-sensitive.

- `MD5(text)`
- `SHA1(text)`
- `SHA224(text)`
- `SHA256(text)`
- `SHA384(text)`
- `SHA512(text)`
- `RIPEMD128(text)`
- `RIPEMD160(text)`
- `RIPEMD256(text)`
- `RIPEMD320(text)`
- `WHIRLPOOL(text)` (`Whirlpool(text)` is also accepted)

Example:

```squirrel
local text = "lol";

print("MD5: " + MD5(text));
print("SHA1: " + SHA1(text));
print("SHA224: " + SHA224(text));
print("SHA256: " + SHA256(text));
print("SHA384: " + SHA384(text));
print("SHA512: " + SHA512(text));
print("RIPEMD128: " + RIPEMD128(text));
print("RIPEMD160: " + RIPEMD160(text));
print("RIPEMD256: " + RIPEMD256(text));
print("RIPEMD320: " + RIPEMD320(text));
print("WHIRLPOOL: " + WHIRLPOOL(text));
print("Whirlpool alias: " + Whirlpool(text));
```

## Password hashing

Use these functions for passwords instead of a plain digest. Both generate and return a salted hash string; store that string as-is. The salt and parameters are included in the hash.

### bcrypt

```squirrel
local password = "example-password";
local hash = BcryptHash(password);       // default cost: 12
print("bcrypt hash: " + hash);
print("matches: " + (BcryptVerify(password, hash) ? "true" : "false"));
```

- `BcryptHash(password [, cost])` returns a salted bcrypt hash.
- Cost defaults to `12`; accepted values are `4` through `16`. Higher costs take longer.
- bcrypt passwords must be NUL-free and no longer than **72 bytes** (UTF-8 characters may use more than one byte).
- `BcryptVerify(password, hash)` returns `true` for a match and `false` for a non-match.

### Argon2id

```squirrel
local password = "example-password";
local hash = Argon2Hash(password);
print("Argon2id hash: " + hash);
print("matches: " + (Argon2Verify(password, hash) ? "true" : "false"));
```

- `Argon2Hash(password)` returns a salted Argon2id hash.
- Current parameters: 3 iterations, 64 MiB memory, 1 lane, 16-byte salt, and 32-byte output.
- `Argon2Verify(password, hash)` returns `true` for a match and `false` for a non-match.

## Security notes

- MD5, SHA-1, and RIPEMD are for legacy compatibility or checksums, **not** password storage.
- SHA-2 and Whirlpool digest functions are also unsalted, fast digests; do not use them to store passwords. Use Argon2id or bcrypt.
- Password hashes contain random salts, so hashing the same password again produces a different string. Verify passwords with the matching `*Verify` function.
- Invalid argument types, malformed hashes, or hashing failures raise a Squirrel error.

When redistributing the binaries, include `lu_hash-THIRD-PARTY-NOTICES.txt`.
