# Liberty United Hashing Module

`lu_hashing2` adds digest and password-hashing functions to Liberty United Squirrel scripts. It was rewritten from the original Liberty Unleashed module `lu_hashing` to contain more modern hashing functions.

This repository contains the C++ source, x86 Windows and Linux binaries, build instructions, documentation, and third-party notices.

- [Function reference and usage](lu_hash.md)
- [Build instructions](BUILDING.md)
- [Third-party notices](lu_hash-THIRD-PARTY-NOTICES.txt)

**Download:** https://github.com/a-k-x/Liberty-United-Hashing/releases/tag/v1.0.0

**Source:** https://github.com/a-k-x/Liberty-United-Hashing

Includes **32-bit (x86)** Windows (`lu_hash.dll`) and Linux (`lu_hash.so`) binaries. Linux requires 32-bit `glibc`, `libstdc++.so.6`, and `libgcc_s.so.1`.

## Install

Copy the matching binary into your server's `Modules` folder:

```squirrel
LoadModule("lu_hash");
```

## Digest functions

`MD5`, `SHA1`, `SHA224`, `SHA256`, `SHA384`, `SHA512`, `RIPEMD128`, `RIPEMD160`, `RIPEMD256`, `RIPEMD320`, `WHIRLPOOL`

`Whirlpool(text)` is also an alias for `WHIRLPOOL(text)`. Functions return lowercase hex digests.

## Password hashing

```squirrel
local hash = BcryptHash("password"); // optional cost: 4-16, default 12
print(BcryptVerify("password", hash));

local argonHash = Argon2Hash("password");
print(Argon2Verify("password", argonHash));
```

Argon2id uses 3 iterations, 64 MiB memory, 1 lane, a 16-byte salt, and 32-byte output. Store the returned salted hashes as-is.

**Security:** Digest functions are unsalted and should not be used for password storage. Use bcrypt or Argon2id.
