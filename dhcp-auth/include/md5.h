#ifndef md5_INCLUDED
#define md5_INCLUDED
#ifndef MD5_STATE_S
#define MD5_STATE_S

typedef unsigned char md5_byte_t; /* 8-bit byte */
typedef unsigned int md5_word_t; /* 32-bit word */

/* Define the state of the MD5 Algorithm. */

typedef struct md5_state_s {
    md5_word_t count[2];
    /* message length in bits, lsw first */ 
    md5_word_t abcd[4];
    md5_byte_t buf[64];
} md5_state_t;

#endif

#ifdef __cplusplus
extern "C"
{
#endif

/* Initialize the algorithm. */

#ifdef P1
/* digest buffer */
/* accumulate block */
void md5_init(P1(md5_state_t *pms));
#else
void md5_init(md5_state_t *pms);
#endif

/* Append a string to the message. */

#ifdef P3
void md5_append(P3(md5_state_t *pms, const md5_byte_t *data, int nbytes));
#else
void md5_append(md5_state_t *pms, const md5_byte_t *data, int nbytes);
#endif

/* Finish the message and return the digest. */

#ifdef P2
void md5_finish(P2(md5_state_t *pms, md5_byte_t digest[16]));
#else
void md5_finish(md5_state_t *pms, md5_byte_t digest[16]);
#endif

#ifdef __cplusplus
}

/* end extern "C" */
#endif
#endif /* md5_INCLUDED */