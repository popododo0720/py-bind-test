#ifdef WIN32
    #ifdef ENCRYPT_EXPORTS
        #define ENCRYPT_API __declspec(dllexport)
    #else
        #define ENCRYPT_API __declspec(dllimport)
    #endif
#else
    #define ENCRYPT_API extern
#endif

#ifdef __cplusplus
extern "C"
{
#endif

ENCRYPT_API void GetEncryptedMessage(const unsigned char* mesg, /* stringtoencryption*/
    int length,
    /* lengthof the string*/
    unsigned char result[16]); /*digest tostore*/

/*
* Function for comparing raw message with encrypted message.
*/
ENCRYPT_API bool IsEqual(const unsigned char* data, /* string to compare. */
    int length,
    /* length of the string. */
    unsigned char encrypted[16]); /* encrypted string to compare. */

#ifdef __cplusplus
}

/* end extern "C" */
#endif