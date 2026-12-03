// Apple's OpenSSL 0.9.8, as the facade bridge in aquatransport_openssl098.c sees it.
//
// The engine compiles against OpenSSL 3.5's headers, which name the same types and functions
// with a different layout and ABI. So 0.9.8's headers cannot be included alongside them, and
// nothing here is: every 0.9.8 object is an opaque pointer, and the few constants the bridge
// needs are restated below with 0.9.8's values. A caller's objects stay genuine 0.9.8 ones; this
// side asks 0.9.8's own accessors about them, and looks inside only where 0.9.8 has none: the
// fields below, each checked at run time against what 0.9.8 itself reports before it is used.

#ifndef AQUATRANSPORT_OPENSSL098_H
#define AQUATRANSPORT_OPENSSL098_H

typedef struct ssl098_st         ssl098;          // SSL
typedef struct ssl098_ctx_st     ssl098_ctx;      // SSL_CTX
typedef struct ssl098_session_st ssl098_session;  // SSL_SESSION
typedef struct ssl098_cipher_st  ssl098_cipher;   // SSL_CIPHER
typedef struct x509_098_st       x509_098;        // X509
typedef struct stack098_st       stack098;        // STACK_OF(X509)
typedef struct bio098_st         bio098;          // BIO
typedef struct x509_store098_st  x509_store098;   // X509_STORE
typedef struct x509_sctx098_st   x509_sctx098;    // X509_STORE_CTX
typedef int (*verify_cb098)(int, x509_sctx098 *); // a verify callback, as SSL_set_verify takes

// X509_STORE_CTX and X509_VERIFY_PARAM, as far as the bridge reads or writes them. Both are public
// structures in 0.9.8, which callers allocate and read directly, so their layout is part of its
// ABI; 0.9.8 has no setters for the fields a verify callback reads (the chain, the certificate,
// its depth). Spelled from 0.9.8y's x509_vfy.h, and checked against 0.9.8's own accessors at
// run time before the bridge relies on them (sctx098_check).
typedef void (*fn098)(void);
typedef struct {
    x509_store098 *ctx;
    int            current_method;
    x509_098      *cert;
    stack098      *untrusted;
    void          *crls;
    void          *param;            // X509_VERIFY_PARAM, below
    void          *other_ctx;
    fn098          verify;
    verify_cb098   verify_cb;
    fn098          get_issuer, check_issued, check_revocation, get_crl, check_crl, cert_crl,
                   check_policy, cleanup;
    int            valid, last_untrusted;
    stack098      *chain;
    void          *tree;
    int            explicit_policy;
    int            error_depth, error;
    x509_098      *current_cert, *current_issuer;
    void          *current_crl;
    stack098      *ex_data_sk;       // CRYPTO_EX_DATA ex_data: its stack, and an int
    int            ex_data_dummy;
} sctx098_fields;

// The three fields of SSL and SSL_CTX that 0.9.8 has no accessor for and ssl_verify_cert_chain
// reads, at their offsets in 0.9.8y's ssl.h (measured from the 10.9 SDK's headers, compiled for
// each architecture), checked on an SSL and context of the bridge's own (layout098_check). With
// them the SSL's handshake_func, which SSL_connect reads to tell an SSL that has not been given a
// role yet (NULL) -- and has no accessor either.
//
// And, the same way, the two X509 fields check098 needs and 0.9.8 has no accessor for: its
// reference count, which X509_STORE_CTX's chain holds a reference through (CRYPTO_add_lock, as
// 0.9.8 counts one), and its dates, which X509_get_notBefore and X509_get_notAfter only reach as
// macros: cert_info->validity->notBefore and ->notAfter (x509.h).
#if defined(__LP64__)
#define SSL098_HANDSHAKE_FUNC_AT      48   // SSL: int (*handshake_func)(SSL *)
#define SSL098_PARAM_AT              176   // SSL: X509_VERIFY_PARAM *param
#define SSL098_CTX_CERT_STORE_AT      24   // SSL_CTX: X509_STORE *cert_store
#define SSL098_CTX_APP_VERIFY_AT     152   // SSL_CTX: int (*app_verify_callback)(X509_STORE_CTX *, void *)
#define X509098_REFERENCES_AT         28   // X509: int references
#else
#define SSL098_HANDSHAKE_FUNC_AT      32
#define SSL098_PARAM_AT              112
#define SSL098_CTX_CERT_STORE_AT      12
#define SSL098_CTX_APP_VERIFY_AT     100
#define X509098_REFERENCES_AT         16
#endif
#define X509098_CERT_INFO_AT           0                       // X509: X509_CINF *cert_info
#define X509098_CINF_VALIDITY_AT      (4 * sizeof(void *))     // X509_CINF: X509_VAL *validity
                                                               // X509_VAL: ASN1_TIME *notBefore, *notAfter
#define CRYPTO098_LOCK_X509            3
#define NID098_basic_constraints      87
#define NID098_proxyCertInfo         663
typedef struct { int ca; void *pathlen; } basic_constraints098;   // BASIC_CONSTRAINTS
typedef struct { void *pathlen; void *policy; } proxy_cert_info098;   // PROXY_CERT_INFO_EXTENSION

typedef struct {
    char          *name;
    long           check_time;       // time_t
    unsigned long  inh_flags, flags;
    int            purpose, trust, depth;
    void          *policies;
} param098_fields;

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
#define SSL098_CTRL_GET_SESSION_REUSED         8
#define SSL098_MODE_ENABLE_PARTIAL_WRITE   0x01L
#define SSL098_TLSEXT_NAMETYPE_host_name       0
#define BIO098_TYPE_SOCKET     (5 | 0x0400 | 0x0100)
#define X509098_V_OK                           0
#define X509098_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY 6
#define X509098_V_ERR_CERT_SIGNATURE_FAILURE   7
#define X509098_V_ERR_CERT_NOT_YET_VALID       9
#define X509098_V_ERR_CERT_HAS_EXPIRED        10
#define X509098_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD 13
#define X509098_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD  14
#define X509098_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define X509098_V_ERR_SELF_SIGNED_CERT_IN_CHAIN   19
#define X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT    2
#define X509098_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE 21
#define X509098_V_ERR_INVALID_CA              24
#define X509098_V_ERR_PATH_LENGTH_EXCEEDED    25
#define X509098_V_ERR_INVALID_PURPOSE         26
#define X509098_V_ERR_UNHANDLED_CRITICAL_EXTENSION 34
#define X509098_V_ERR_INVALID_NON_CA          37
#define X509098_V_ERR_PROXY_PATH_LENGTH_EXCEEDED 38
#define X509098_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED 40
#define X509098_V_ERR_CERT_UNTRUSTED          27
#define X509098_V_ERR_CERT_REJECTED           28
#define X509098_V_FLAG_CRL_CHECK_ALL         0x8
#define X509098_V_FLAG_IGNORE_CRITICAL      0x10
#define X509098_V_FLAG_ALLOW_PROXY_CERTS    0x40
#define X509098_V_FLAG_NOTIFY_POLICY       0x800
#define X509098_V_FLAG_CHECK_SS_SIGNATURE 0x4000
#define X509098_TRUST_TRUSTED                  1
#define X509098_TRUST_REJECTED                 2

#endif
