// Apple's OpenSSL 0.9.8, as the hooks in aquatransport_openssl098.c see it.
//
// The engine compiles against OpenSSL 3.5's headers, which name the same types and functions
// with a different layout and ABI. So 0.9.8's headers cannot be included alongside them, and
// nothing here is: every 0.9.8 object is an opaque pointer, and the few constants the bridge
// needs are restated below with 0.9.8's values. A caller's objects stay genuine 0.9.8 ones; this
// side asks 0.9.8's own accessors about them, and looks inside only where 0.9.8 has none: the
// field below, checked at run time against what 0.9.8 itself does before it is used.

#ifndef AQUATRANSPORT_OPENSSL098_H
#define AQUATRANSPORT_OPENSSL098_H

typedef struct ssl098_st         ssl098;          // SSL
typedef struct ssl098_ctx_st     ssl098_ctx;      // SSL_CTX
typedef struct ssl098_session_st ssl098_session;  // SSL_SESSION
typedef struct ssl098_cipher_st  ssl098_cipher;   // SSL_CIPHER
typedef struct x509_098_st       x509_098;        // X509
typedef struct stack098_st       stack098;        // STACK_OF(X509)
typedef struct bio098_st         bio098;          // BIO

// The one field of SSL that 0.9.8 has no accessor for and the bridge reads, its handshake_func,
// which SSL_connect reads to tell an SSL that has not been given a role yet (NULL), at its offset
// in 0.9.8y's ssl.h (measured from the 10.9 SDK's headers, compiled for each architecture),
// checked on an SSL of the bridge's own (layout098_check).
#if defined(__LP64__)
#define SSL098_HANDSHAKE_FUNC_AT      48   // SSL: int (*handshake_func)(SSL *)
#else
#define SSL098_HANDSHAKE_FUNC_AT      32
#endif

// ERR_STRING_DATA. ERR_load_strings keeps a pointer to it, not a copy.
typedef struct { unsigned long error; const char *string; } err098_string;

// 0.9.8's values, from its ssl.h, err.h, bio.h and x509_vfy.h. Where 3.5 has a constant of the
// same name it is not always the same number, so these are spelled separately.
#define ERR098_PACK(l, f, r)  ((((unsigned long)(l) & 0xffUL) << 24) | \
                               (((unsigned long)(f) & 0xfffUL) << 12) | ((unsigned long)(r) & 0xfffUL))
#define ERR098_GET_LIB(e)     ((int)(((unsigned long)(e) >> 24) & 0xffUL))
#define ERR098_LIB_SYS                         2
#define ERR098_LIB_SSL                        20
#define SSL098_F_SSL3_CONNECT                132
#define SSL098_F_SSL3_GET_SERVER_CERTIFICATE 144
#define SSL098_F_SSL3_READ_BYTES             148
#define SSL098_F_SSL_WRITE                   208
#define SSL098_F_SSL_READ                    223
#define SSL098_F_SSL_SHUTDOWN                224
#define SSL098_R_CERTIFICATE_VERIFY_FAILED   134
#define SSL098_AD_REASON_OFFSET             1000
#define SSL098_ERROR_NONE                      0
#define SSL098_ERROR_SSL                       1
#define SSL098_ERROR_WANT_READ                 2
#define SSL098_ERROR_WANT_WRITE                3
#define SSL098_ERROR_SYSCALL                   5
#define SSL098_ERROR_ZERO_RETURN               6
#define SSL098_NOTHING                         1
#define SSL098_WRITING                         2
#define SSL098_READING                         3
#define SSL098_ST_CONNECT                 0x1000
#define SSL098_ST_ACCEPT                  0x2000
#define SSL098_ST_BEFORE                  0x4000
#define SSL098_ST_OK                        0x03
#define SSL098_VERIFY_PEER                  0x01
#define SSL098_CTRL_MODE                      33
#define SSL098_MODE_ENABLE_PARTIAL_WRITE   0x01L
#define SSL098_TLSEXT_NAMETYPE_host_name       0
#define BIO098_TYPE_SOCKET     (5 | 0x0400 | 0x0100)
#define X509098_V_OK                           0
#define X509098_V_ERR_CERT_UNTRUSTED          27

#endif
