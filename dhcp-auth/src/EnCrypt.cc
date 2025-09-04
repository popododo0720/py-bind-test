#include "EnCrypt.h"
#include "md5.h"
#include <memory.h>

ENCRYPT_API void GetEncryptedMessage(const unsigned char* data,
    int length,
    unsigned char result[16])
{
    md5_state_t state; // Local state for thread safety
    md5_init(&state);
    md5_append(&state,data,length);
    md5_finish(&state,result);
}

ENCRYPT_API bool IsEqual(const unsigned char* data, /* string to compare. */
    int length,
    /* length of the string. */
    unsigned char encrypted[16]) /* encrypted string to compare. */
{
    unsigned char result[16];
    GetEncryptedMessage(data,length,result);
    if ( !memcmp( result,encrypted, 16) ) return true;
    else return false;
}