// Apple's OpenSSL 0.9.8, as the hooks in aquatransport_openssl098.c see it.
//
// The engine compiles against OpenSSL 3.5's headers, which name the same types and functions
// with a different layout and ABI. So 0.9.8's headers cannot be included alongside them, and
// nothing here is: every 0.9.8 object is an opaque pointer, which is all a pass-through needs.
// A caller's objects stay genuine 0.9.8 ones; this side never looks inside them.

#ifndef AQUATRANSPORT_OPENSSL098_H
#define AQUATRANSPORT_OPENSSL098_H

typedef struct ssl098_st         ssl098;          // SSL
typedef struct ssl098_ctx_st     ssl098_ctx;      // SSL_CTX
typedef struct ssl098_session_st ssl098_session;  // SSL_SESSION
typedef struct ssl098_cipher_st  ssl098_cipher;   // SSL_CIPHER
typedef struct x509_098_st       x509_098;        // X509
typedef struct stack098_st       stack098;        // STACK_OF(X509)

#endif
