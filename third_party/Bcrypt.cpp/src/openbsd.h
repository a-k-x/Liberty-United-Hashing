#ifndef ARC4RANDOM_H_INCLUDED
#define ARC4RANDOM_H_INCLUDED

#include <limits.h>
#include <cstddef>
#include <stdexcept>
#include <openssl/rand.h>

inline
void arc4random_buf(void *buf, size_t nbytes)
{

    if (nbytes > INT_MAX || RAND_bytes((unsigned char*)buf, (int)nbytes) != 1)
        throw std::runtime_error("secure bcrypt salt generation failed");
}

inline
void arc4random_init(void)
{
}


#endif // ARC4RANDOM_H_INCLUDED
