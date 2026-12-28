/* Offline end-to-end tests. The catch-all NSURLProtocol ensures no request reaches
 * a socket; every credential, anisette value and server key below is synthetic. */
#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <assert.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <zlib.h>
#include <openssl/bn.h>
#include <openssl/srp.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include "../src/mac/aquatransport_anisette_service.h"
#define AQ_PENDING_STATE_IMPLEMENTATION 1
#include "../src/mac/aquatransport_pending_state.h"
#include "local-anisette-fixture.h"

static NSString *mode;
static int unexpected, anisetteCalls, initCalls, completeCalls, accountCalls, codeCalls, syncCalls, syncHTTPCalls, routingCalls;
static int pendingStores, pendingLoads, pendingRemoves;
static NSData *serverB, *serverKey, *serverProof;
static NSString *grandSlamRequestUUID;
static BOOL verified, changedPassword;
static NSString *refusedOperation;
static NSMutableDictionary *pendingSessions;
static const char *pendingSocket;
static BOOL fixture(NSString *name) { return [mode isEqual:name] || [mode isEqual:[@"ids-" stringByAppendingString:name]]; }
static BOOL twoFactor(void) { return [mode hasPrefix:@"2fa"] || [mode hasPrefix:@"ids-2fa"]; }
static BOOL restartPhase(NSString *phase) {
    return [mode isEqual:[@"ids-2fa-process-restart-" stringByAppendingString:phase]];
}
static BOOL scopedTwoFactor(void) {
    return fixture(@"2fa-scope-url") || fixture(@"2fa-scope-client") || fixture(@"2fa-scope-protocol");
}
static BOOL codeOnlyTwoFactor(void) {
    return fixture(@"2fa-code-only") || fixture(@"2fa-remove-failure") ||
        fixture(@"2fa-process-restart") || scopedTwoFactor();
}
static id parse(NSData *d);
static NSString *testPassword(void) {
    if (fixture(@"2fa-changed-nondigit") && changedPassword) return @"Alternate:PassWordABCDEF";
    if (fixture(@"2fa-unicode")) return @"P\u00e4ss\U0001f511123456";
    if (fixture(@"2fa-changed") && changedPassword) return @"Alternate:PassWord1234567";
    if (fixture(@"2fa-digits")) return @"iamcool123456";
    if (fixture(@"2fa-long-digits")) return @"iamcool123456789";
    if (fixture(@"2fa-six-digits")) return @"654321";
    if (fixture(@"2fa-numeric")) return @"12345678";
    return @"Synthetic:PassWord";
}
static BOOL opaqueSettings(void) { return [mode hasSuffix:@"-opaque"]; }
static NSString *settingsAuth(void) {
    return opaqueSettings() ? @"Basic MTIzNDU6b3BhcXVlLWZpeHR1cmU=" : @"Basic MTIzNDU6RS1maXh0dXJlLW1tZQ==";
}

static NSString *expectedClient(void) {
    return AQTestClient;
}
static NSString *expectedVerificationClient(void) {
    NSString *client = expectedClient();
    NSRange application = [client rangeOfString:@" <" options:NSBackwardsSearch];
    assert(application.location != NSNotFound);
    return [[client substringToIndex:application.location] stringByAppendingString:
        @" <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"];
}
static NSData *bytes(NSString *s);

static id localOTP(id self, SEL selector, id owner, NSError **error) {
    anisetteCalls++;
    if (fixture(@"missing-anisette") || [mode isEqual:@"settings-missing"]) return @{};
    NSString *otp = [mode hasPrefix:@"resync"] && syncCalls ? @"fresh-otp" : @"fake-otp";
    return @{@"X-Apple-MD": otp, @"X-Apple-MD-M": @"fake-machine", @"X-Apple-I-MD-RINFO": @"12345",
        @"device": @"00000000-0000-4000-8000-000000000001",
        @"Authorization": @"MUST-NOT-BE-FORWARDED", @"X-MMe-Client-Info": @"MUST-NOT-BE-FORWARDED"};
}
static id localSync(id self, SEL selector, NSData *server, id owner, NSError **error) {
    syncCalls++; assert([server isEqual:bytes(@"server-sync")]);
    if ([mode isEqual:@"resync-native-failure"]) {
        *error = [NSError errorWithDomain:@"fixture" code:29 userInfo:@{NSLocalizedDescriptionKey:@"fixture sync failure"}];
        return nil;
    }
    return @{@"mid":bytes(@"fresh-mid"), @"srm":bytes(@"client-sync")};
}
static BOOL localStoreRouting(id self, SEL selector, NSString *routing, id owner, NSError **error) {
    routingCalls++; assert([routing isEqual:@"67890"]); return YES;
}
static BOOL brokerIO(int fd, void *bytes, size_t length, BOOL writing) {
    while (length) {
        ssize_t count = writing ? send(fd, bytes, length, 0) : recv(fd, bytes, length, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return NO;
        bytes = (char *)bytes + count; length -= count;
    }
    return YES;
}
static NSData *pendingBrokerRequest(unsigned char operation, NSData *key, NSData *payload) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0); assert(fd >= 0);
    struct sockaddr_un address; memset(&address, 0, sizeof address); address.sun_family = AF_UNIX;
    assert(pendingSocket && strlen(pendingSocket) < sizeof address.sun_path);
    strlcpy(address.sun_path, pendingSocket, sizeof address.sun_path);
    assert(!connect(fd, (struct sockaddr *)&address, sizeof address));
    uid_t uid; gid_t gid; assert(!getpeereid(fd, &uid, &gid) && uid == geteuid());
    NSMutableData *request = [NSMutableData dataWithData:key];
    if (payload) [request appendData:payload];
    uint32_t length = htonl((uint32_t)[request length]);
    struct aq_pending_peer_claim claim = {
        htonl((uint32_t)getpid()), htonl((uint32_t)fd)
    };
    assert(brokerIO(fd, &operation, 1, YES) && brokerIO(fd, &claim, sizeof claim, YES) &&
        brokerIO(fd, &length, sizeof length, YES) &&
        brokerIO(fd, (void *)[request bytes], [request length], YES) && brokerIO(fd, &length, sizeof length, NO));
    length = ntohl(length); assert(length && length <= AQ_PENDING_MAX_PAYLOAD + 1);
    NSMutableData *reply = [NSMutableData dataWithLength:length];
    assert(brokerIO(fd, [reply mutableBytes], length, NO));
    close(fd); return reply;
}
static BOOL localStorePending(id self, SEL selector, NSData *pending, NSData *key, id owner, NSError **error) {
    pendingStores++; assert([pending length] && [key length] == 32);
    assert([[parse(pending) objectForKey:@"DsPrsId"] isEqual:@"67890"]);
    if (pendingSocket) {
        NSData *reply = pendingBrokerRequest(4, key, pending);
        return [reply length] == 1 && *(const unsigned char *)[reply bytes] == 1;
    }
    if (!pendingSessions) pendingSessions = [NSMutableDictionary new];
    [pendingSessions setObject:pending forKey:key]; return YES;
}
static id localLoadPending(id self, SEL selector, NSData *key, id owner, NSError **error) {
    pendingLoads++; assert([key length] == 32);
    if (pendingSocket) {
        NSData *reply = pendingBrokerRequest(5, key, nil);
        const unsigned char *bytes = [reply bytes];
        if ([reply length] == 1 && bytes[0] == 0) return nil;
        assert([reply length] > 1 && bytes[0] == 1);
        return [reply subdataWithRange:NSMakeRange(1, [reply length]-1)];
    }
    return [pendingSessions objectForKey:key];
}
static BOOL localRemovePending(id self, SEL selector, NSData *key, id owner, NSError **error) {
    pendingRemoves++; assert([key length] == 32);
    if (fixture(@"2fa-remove-failure")) {
        *error = [NSError errorWithDomain:@"fixture" code:48 userInfo:
            @{NSLocalizedDescriptionKey:@"fixture pending removal failure"}];
        return NO;
    }
    if (pendingSocket) {
        NSData *reply = pendingBrokerRequest(6, key, nil);
        return [reply length] == 1 && *(const unsigned char *)[reply bytes] == 1;
    }
    [pendingSessions removeObjectForKey:key]; return YES;
}

static int runPendingBroker(const char *path) {
    NSAutoreleasePool *pool = [NSAutoreleasePool new];
    int listener = socket(AF_UNIX, SOCK_STREAM, 0); assert(listener >= 0);
    struct sockaddr_un address; memset(&address, 0, sizeof address); address.sun_family = AF_UNIX;
    assert(path && strlen(path) < sizeof address.sun_path);
    strlcpy(address.sun_path, path, sizeof address.sun_path);
    assert(!bind(listener, (struct sockaddr *)&address, sizeof address) && !listen(listener, 4));
    alarm(30);
    struct aq_pending_state sessions; memset(&sessions, 0, sizeof sessions);
    struct aq_pending_identity identity = {geteuid(), 10, 20};
    int storeAttempts = 0, stores = 0, loads = 0, removes = 0;
    BOOL finished = NO;
    while (!finished) {
        int client = accept(listener, NULL, NULL); assert(client >= 0);
        uid_t uid; gid_t gid; assert(!getpeereid(client, &uid, &gid) && uid == geteuid());
        unsigned char operation = 0; struct aq_pending_peer_claim claim;
        uint32_t wireLength = 0;
        assert(brokerIO(client, &operation, 1, NO) && operation >= 4 && operation <= 6 &&
            brokerIO(client, &claim, sizeof claim, NO) &&
            (pid_t)ntohl(claim.pid) > 0 && (int)ntohl(claim.descriptor) >= 0 &&
            brokerIO(client, &wireLength, sizeof wireLength, NO));
        uint32_t requestLength = ntohl(wireLength);
        assert(requestLength >= AQ_PENDING_KEY_LENGTH && requestLength <= AQ_PENDING_KEY_LENGTH + AQ_PENDING_MAX_PAYLOAD);
        NSMutableData *request = [NSMutableData dataWithLength:requestLength];
        assert(brokerIO(client, [request mutableBytes], requestLength, NO));
        const unsigned char *requestBytes = [request bytes];
        NSMutableData *reply = [NSMutableData dataWithBytes:"\0" length:1];
        if (operation == 4) {
            assert(requestLength > AQ_PENDING_KEY_LENGTH); storeAttempts++;
            if (removes) {
                /* The post-consumption process must start fresh. Reject its
                 * replacement handoff so the fixture can finish with no state. */
                finished = YES;
            } else {
                int stored = aq_pending_put(&sessions, &identity, requestBytes,
                    requestBytes + AQ_PENDING_KEY_LENGTH,
                    requestLength - AQ_PENDING_KEY_LENGTH, 1.0);
                assert(stored); stores += stored;
                *(unsigned char *)[reply mutableBytes] = 1;
            }
        } else if (operation == 5) {
            assert(requestLength == AQ_PENDING_KEY_LENGTH); loads++;
            const struct aq_pending_record *record = aq_pending_get(
                &sessions, &identity, requestBytes, 1.0);
            if (record) {
                *(unsigned char *)[reply mutableBytes] = 1;
                [reply appendBytes:record->payload length:record->length];
            }
        } else {
            assert(requestLength == AQ_PENDING_KEY_LENGTH && aq_pending_get(
                &sessions, &identity, requestBytes, 1.0));
            assert(aq_pending_remove(&sessions, &identity, requestBytes, 1.0));
            assert(!aq_pending_get(&sessions, &identity, requestBytes, 1.0));
            *(unsigned char *)[reply mutableBytes] = 1; removes++;
        }
        wireLength = htonl((uint32_t)[reply length]);
        assert(brokerIO(client, &wireLength, sizeof wireLength, YES) &&
            brokerIO(client, [reply mutableBytes], [reply length], YES));
        close(client);
    }
    assert(storeAttempts == 2 && stores == 1 && loads == 4 && removes == 1 &&
        !aq_pending_active(&sessions, 1.0));
    aq_pending_clear(&sessions);
    close(listener); unlink(path);
    puts("PASS: temporary pending broker preserved one bounded session across client processes");
    [pool drain]; return 0;
}

static NSData *plist(id obj) { return [NSPropertyListSerialization dataWithPropertyList:obj format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL]; }
static id parse(NSData *d) { return [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL]; }
static NSData *hash(NSData *data) { unsigned char h[32]; SHA256([data bytes], [data length], h); return [NSData dataWithBytes:h length:32]; }
static NSData *cat(NSArray *parts) { NSMutableData *out = [NSMutableData data]; for (NSData *p in parts) [out appendData:p]; return out; }
static NSData *bytes(NSString *s) { return [s dataUsingEncoding:NSUTF8StringEncoding]; }
static NSData *gzip(NSData *data) {
    z_stream stream; memset(&stream, 0, sizeof stream);
    assert(deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16+MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    NSMutableData *out = [NSMutableData dataWithLength:deflateBound(&stream, (uLong)[data length])];
    stream.next_in = (Bytef *)[data bytes]; stream.avail_in = (uInt)[data length];
    stream.next_out = [out mutableBytes]; stream.avail_out = (uInt)[out length];
    assert(deflate(&stream, Z_FINISH) == Z_STREAM_END);
    [out setLength:stream.total_out]; deflateEnd(&stream); return out;
}
static NSData *bnbytes(const BIGNUM *b, BOOL pad) {
    unsigned char buf[256]; int n = pad ? BN_bn2binpad(b, buf, 256) : BN_bn2bin(b, buf);
    return [NSData dataWithBytes:buf length:n];
}
static BIGNUM *number(NSData *d) { return BN_bin2bn([d bytes], (int)[d length], NULL); }
static void server_start(NSData *clientA, NSString *submittedPassword) {
    const SRP_gN *gn = SRP_get_default_gN("2048"); BN_CTX *ctx = BN_CTX_new();
    BIGNUM *A = number(clientA), *b = BN_new(), *v = BN_new(), *B = BN_new(), *tmp = BN_new(), *S = BN_new();
    BN_set_word(b, 1234567);
    unsigned char derived[32]; NSData *password = hash(bytes(submittedPassword));
    PKCS5_PBKDF2_HMAC([password bytes], 32, (unsigned char *)"ordinarysalt1234", 16, 5, EVP_sha256(), 32, derived);
    NSData *inner = hash(cat([NSArray arrayWithObjects:bytes(@":"), [NSData dataWithBytes:derived length:32], nil]));
    BIGNUM *x = number(hash(cat([NSArray arrayWithObjects:bytes(@"ordinarysalt1234"), inner, nil])));
    BIGNUM *k = number(hash(cat([NSArray arrayWithObjects:bnbytes(gn->N, YES), bnbytes(gn->g, YES), nil])));
    BN_mod_exp(v, gn->g, x, gn->N, ctx); BN_mod_exp(B, gn->g, b, gn->N, ctx);
    BN_mod_mul(tmp, k, v, gn->N, ctx); BN_mod_add(B, B, tmp, gn->N, ctx);
    BIGNUM *u = number(hash(cat([NSArray arrayWithObjects:bnbytes(A, YES), bnbytes(B, YES), nil])));
    BN_mod_exp(tmp, v, u, gn->N, ctx); BN_mod_mul(tmp, A, tmp, gn->N, ctx); BN_mod_exp(S, tmp, b, gn->N, ctx);
    [serverB release]; serverB = [bnbytes(B, YES) retain];
    [serverKey release]; serverKey = [hash(bnbytes(S, YES)) retain];
    NSData *hn = hash(bnbytes(gn->N, YES)), *hg = hash(bnbytes(gn->g, YES)); unsigned char xor[32];
    for (int i = 0; i < 32; i++) xor[i] = ((unsigned char *)[hn bytes])[i] ^ ((unsigned char *)[hg bytes])[i];
    NSData *m = hash(cat([NSArray arrayWithObjects:[NSData dataWithBytes:xor length:32], hash(bytes(@"test@example.invalid")),
        bytes(@"ordinarysalt1234"), bnbytes(A, YES), bnbytes(B, YES), serverKey, nil]));
    [serverProof release]; serverProof = [cat([NSArray arrayWithObjects:m,
        hash(cat([NSArray arrayWithObjects:bnbytes(A, YES), m, serverKey, nil])), nil]) retain];
    BN_free(A); BN_free(b); BN_free(v); BN_free(B); BN_free(tmp); BN_free(S); BN_free(x); BN_free(k); BN_free(u); BN_CTX_free(ctx);
}
static NSData *encrypted_session(void) {
    NSMutableDictionary *session = [NSMutableDictionary dictionaryWithObjectsAndKeys:@"12345", @"adsid",
        @67890, @"DsPrsId", @"fake-idms", @"GsIdmsToken", nil];
    if (twoFactor() && !verified) {
        [session setObject:hash(bytes(@"application-session-key")) forKey:@"sk"];
        [session setObject:@"application-continuation" forKey:@"c"];
    } else [session setObject:[NSDictionary dictionaryWithObject:
        [NSDictionary dictionaryWithObject:@"fake-pet" forKey:@"token"] forKey:@"com.apple.gs.idms.pet"] forKey:@"t"];
    /* Cover both known layouts: the basic 2FA fixtures carry au inside spd,
     * while the variants reproduce current hsc-409 responses with no au. */
    if (fixture(@"2fa") && !verified) [session setObject:@"trustedDeviceSecondaryAuth" forKey:@"au"];
    if (fixture(@"2fa-notify-failure") && !verified) [session setObject:@"futureSecondaryAuth" forKey:@"au"];
    NSData *plain = plist(session); unsigned char aes[32], iv[32]; unsigned int len;
    HMAC(EVP_sha256(), [serverKey bytes], 32, (unsigned char *)"extra data key:", 15, aes, &len);
    HMAC(EVP_sha256(), [serverKey bytes], 32, (unsigned char *)"extra data iv:", 14, iv, &len);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(); NSMutableData *out = [NSMutableData dataWithLength:[plain length]+16]; int a,b;
    assert(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes, iv));
    assert(EVP_EncryptUpdate(ctx, [out mutableBytes], &a, [plain bytes], (int)[plain length]));
    assert(EVP_EncryptFinal_ex(ctx, (unsigned char *)[out mutableBytes]+a, &b));
    [out setLength:a+b]; EVP_CIPHER_CTX_free(ctx); return out;
}
@interface AQMock : NSURLProtocol @end
@implementation AQMock
+ (BOOL)canInitWithRequest:(NSURLRequest *)r { return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (void)stopLoading {}
- (void)startLoading {
    NSURLRequest *req = [self request]; NSString *host = [[req URL] host], *path = [[req URL] path];
    NSData *data = nil; NSDictionary *result = nil, *responseHeaders = nil; int status = 200;
    if (fixture(@"disabled")) {
        assert(![NSURLProtocol propertyForKey:@"AquaTransportGSAHandled" inRequest:req]);
        assert([[[parse([req HTTPBody]) objectForKey:@"password"] description] isEqual:@"Synthetic:PassWord"]);
        NSHTTPURLResponse *r = [[[NSHTTPURLResponse alloc] initWithURL:[req URL] statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
        [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [[self client] URLProtocol:self didLoadData:plist([NSDictionary dictionaryWithObject:@"native" forKey:@"fixture"])];
        [[self client] URLProtocolDidFinishLoading:self]; return;
    }
    assert([NSURLProtocol propertyForKey:@"AquaTransportGSAHandled" inRequest:req]);
    assert(![req HTTPShouldHandleCookies]);
    assert([[req valueForHTTPHeaderField:@"X-Mme-Device-Id"] isEqual:@"00000000-0000-4000-8000-000000000001"]);
    if ([host isEqual:@"gsa.apple.com"] && [path isEqual:@"/grandslam/GsService2"]) {
        assert(![req valueForHTTPHeaderField:@"Authorization"]);
        assert([[req valueForHTTPHeaderField:@"Accept"] isEqual:@"*/*"]);
        assert([[req valueForHTTPHeaderField:@"User-Agent"] isEqual:AQTestUserAgent]);
        NSDictionary *payload = [parse([req HTTPBody]) objectForKey:@"Request"];
        NSString *operation = [payload objectForKey:@"o"];
        assert([operation isEqual:@"init"] || [operation isEqual:@"complete"]);
        assert([[payload objectForKey:@"u"] isEqual:@"test@example.invalid"]);
        NSString *expectedOTP = [mode hasPrefix:@"resync"] && syncCalls ? @"fresh-otp" : @"fake-otp";
        assert([[[payload objectForKey:@"cpd"] objectForKey:@"X-Apple-I-MD"] isEqual:expectedOTP]);
        assert(![[payload objectForKey:@"cpd"] objectForKey:@"Authorization"]);
        NSDictionary *cpd = [payload objectForKey:@"cpd"];
        assert([[cpd objectForKey:@"X-Mme-Device-Id"] isEqual:@"00000000-0000-4000-8000-000000000001"]);
        assert([[cpd objectForKey:@"X-Apple-I-MD-LU"] isEqual:@"MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAx"]);
        assert(![req valueForHTTPHeaderField:@"X-Apple-I-MD"] && ![req valueForHTTPHeaderField:@"X-Apple-I-MD-LU"]);
        assert(![req valueForHTTPHeaderField:@"X-Apple-AK-Context-Type"] && ![cpd objectForKey:@"ckgen"]);
        NSString *requestUUID = [cpd objectForKey:@"X-Apple-I-Request-UUID"];
        assert([requestUUID length] == 36 && [requestUUID characterAtIndex:8] == '-' && [requestUUID characterAtIndex:13] == '-' &&
            [requestUUID characterAtIndex:18] == '-' && [requestUUID characterAtIndex:23] == '-' && [requestUUID characterAtIndex:14] == '4' &&
            [requestUUID isEqual:[requestUUID uppercaseString]]);
        if ([operation isEqual:refusedOperation]) {
            NSHTTPURLResponse *busy = [[[NSHTTPURLResponse alloc] initWithURL:[req URL] statusCode:503 HTTPVersion:@"HTTP/1.1"
                headerFields:@{@"Content-Type":@"text/html"}] autorelease];
            [[self client] URLProtocol:self didReceiveResponse:busy cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [[self client] URLProtocol:self didLoadData:bytes(@"<html>503 Service Temporarily Unavailable</html>")];
            [[self client] URLProtocolDidFinishLoading:self]; return;
        }
        BOOL initOperation = [operation isEqual:@"init"];
        if (!grandSlamRequestUUID || (initOperation && !([mode hasPrefix:@"resync"] && syncCalls)))
            grandSlamRequestUUID = [requestUUID copy];
        else assert([requestUUID isEqual:grandSlamRequestUUID]);
        assert([[cpd objectForKey:@"svct"] isEqual:@"iCloud"] && [[cpd objectForKey:@"prkgen"] boolValue]);
        /* Apple rejects init and complete requests that name no application. */
        assert([[cpd objectForKey:@"capp"] isEqual:@"Setup"]);
        assert([[req valueForHTTPHeaderField:@"X-Apple-Client-App-Name"] isEqual:@"Setup"]);
        assert([[cpd objectForKey:@"X-MMe-Client-Info"] isEqual:expectedClient()]);
        assert([[req valueForHTTPHeaderField:@"X-Mme-Client-Info"] isEqual:[cpd objectForKey:@"X-MMe-Client-Info"]]);
        if (initOperation) {
            initCalls++;
            server_start([payload objectForKey:@"A2k"],
                restartPhase(@"consumed") || (scopedTwoFactor() && initCalls == 2) ? @"123456" : testPassword());
            result = [NSDictionary dictionaryWithObjectsAndKeys:@"s2k", @"sp", @5, @"i", bytes(@"ordinarysalt1234"), @"s",
                [mode isEqual:@"malformed"] ? bytes(@"oversized-invalid") : serverB, @"B", @"continuation", @"c", nil];
            if ([mode isEqual:@"malformed"]) result = [NSDictionary dictionaryWithObject:@"invalid" forKey:@"s"];
        } else {
            completeCalls++;
            BOOL matches = [[payload objectForKey:@"M1"] isEqual:[serverProof subdataWithRange:NSMakeRange(0,32)]];
            assert(matches);
            NSMutableData *m2 = [[[serverProof subdataWithRange:NSMakeRange(32,32)] mutableCopy] autorelease];
            if (fixture(@"bad-proof")) ((unsigned char *)[m2 mutableBytes])[0] ^= 1;
            if ([mode isEqual:@"short-proof"]) [m2 setLength:1];
            result = [NSDictionary dictionaryWithObjectsAndKeys:m2, @"M2", encrypted_session(), @"spd", nil];
        }
        NSMutableDictionary *r = [[result mutableCopy] autorelease];
        NSMutableDictionary *s = [NSMutableDictionary dictionaryWithObjectsAndKeys:@0, @"ec", @200, @"hsc", nil];
        BOOL resyncInit = [mode hasPrefix:@"resync"] && ![mode isEqual:@"resync-complete"] &&
            ([[payload objectForKey:@"o"] isEqual:@"init"] && (initCalls == 1 || [mode isEqual:@"resync-repeat"]));
        BOOL resyncComplete = [mode isEqual:@"resync-complete"] && [[payload objectForKey:@"o"] isEqual:@"complete"] && completeCalls == 1;
        if (resyncInit || resyncComplete) {
            [r removeAllObjects]; [s setObject:@-22421 forKey:@"ec"]; [s setObject:@434 forKey:@"hsc"];
            if (![mode isEqual:@"resync-missing"] && ![mode isEqual:@"resync-header"])
                [s setObject:[mode isEqual:@"resync-malformed"] ? @"***=" : @"c2VydmVyLXN5bmM=" forKey:@"X-Apple-I-MD-DATA"];
            if ([mode isEqual:@"resync-header"]) responseHeaders = @{@"x-apple-i-md-data":@"c2VydmVyLXN5bmM="};
        }
        if (completeCalls && twoFactor() && !verified) {
            [s setObject:fixture(@"2fa-old-status-200") ? @200 : @409 forKey:@"hsc"];
            if (fixture(@"2fa-old-status") || fixture(@"2fa-old-status-200"))
                [s setObject:@"trustedDeviceSecondaryAuth" forKey:@"au"];
        }
        [r setObject:s forKey:@"Status"]; result = [NSDictionary dictionaryWithObject:r forKey:@"Response"];
    } else if ([host isEqual:@"gsa.apple.com"] && [path isEqual:@"/grandslam/GsService2/lookup"]) {
        assert(syncCalls == 1 && ![req HTTPBody] && ![req valueForHTTPHeaderField:@"Authorization"]);
        result = @{@"urls":@{@"midSyncMachine":[mode isEqual:@"resync-invalid-url"] ?
            @"https://other.invalid/grandslam/syncMachine" : @"https://gsa.apple.com/grandslam/syncMachine"}};
    } else if ([host isEqual:@"gsa.apple.com"] && [path isEqual:@"/grandslam/syncMachine"]) {
        syncHTTPCalls++;
        NSDictionary *outer = parse([req HTTPBody]), *body = [outer objectForKey:@"Request"];
        assert([[req HTTPMethod] isEqual:@"POST"] && [[[outer objectForKey:@"Header"] allKeys] count] == 0);
        assert([[body objectForKey:@"srm"] isEqual:@"Y2xpZW50LXN5bmM="] && [[body objectForKey:@"X-Apple-I-MD-M"] isEqual:@"ZnJlc2gtbWlk"]);
        assert([[body objectForKey:@"X-Apple-I-MD-RINFO"] unsignedLongLongValue] == 12345);
        assert(![req valueForHTTPHeaderField:@"Authorization"] && ![req valueForHTTPHeaderField:@"X-Apple-I-MD"]);
        NSMutableDictionary *reply = [NSMutableDictionary dictionaryWithObject:
            @{@"ec":[mode isEqual:@"resync-server-failure"] ? @-1 : @0} forKey:@"Status"];
        if ([mode isEqual:@"resync-routing"]) [reply setObject:@"67890" forKey:@"X-Apple-I-MD-RINFO"];
        result = @{@"Response":reply};
    } else if ([host isEqual:@"gsa.apple.com"] && [path isEqual:@"/auth/verify/trusteddevice"]) {
        codeCalls++; assert([req valueForHTTPHeaderField:@"X-Apple-Identity-Token"] &&
            [[req valueForHTTPHeaderField:@"X-MMe-Client-Info"] isEqual:expectedVerificationClient()]);
        result = fixture(@"2fa-notify-failure") ?
            [NSDictionary dictionaryWithObject:[NSDictionary dictionaryWithObject:@-1 forKey:@"ec"] forKey:@"Status"] :
            [NSDictionary dictionary];
    } else if ([host isEqual:@"gsa.apple.com"] && [path isEqual:@"/grandslam/GsService2/validate"]) {
        codeCalls++;
        assert([[req valueForHTTPHeaderField:@"X-MMe-Client-Info"] isEqual:expectedVerificationClient()]);
        NSString *code = [req valueForHTTPHeaderField:@"security-code"];
        assert([code isEqual:@"123456"] || [code isEqual:@"000000"]);
        verified = [code isEqual:@"123456"];
        /* Apple's header wraps the service label and token in base64. The
         * downstream setup assertions require only the decoded token. */
        if (verified && !fixture(@"2fa-missing-token")) responseHeaders = @{@"x-apple-pe-token":@"Y29tLmFwcGxlLmdzLmlkbXMucGV0OmZha2UtcGV0"};
        result = [NSDictionary dictionaryWithObject:verified ? @0 : @-21669 forKey:@"ec"];
    } else if ([host isEqual:@"setup.icloud.com"] && [path isEqual:@"/setup/iosbuddy/loginDelegates"]) {
        accountCalls++;
        NSDictionary *body = parse([req HTTPBody]);
        assert([[body objectForKey:@"apple-id"] isEqual:@"test@example.invalid"]);
        assert([[body objectForKey:@"password"] isEqual:@"fake-pet"]);
        assert([[body objectForKey:@"client-id"] length] && [[body objectForKey:@"client-id"] isEqual:[req valueForHTTPHeaderField:@"X-Mme-Device-Id"]]);
        NSDictionary *delegates = [body objectForKey:@"delegates"];
        assert([delegates count] == 1 && [[delegates objectForKey:@"com.apple.madrid"] isKindOfClass:[NSDictionary class]]);
        assert([[req valueForHTTPHeaderField:@"Authorization"] isEqual:@"Basic dGVzdEBleGFtcGxlLmludmFsaWQ6ZmFrZS1wZXQ="]);
        assert([[req valueForHTTPHeaderField:@"X-Apple-I-MD"] isEqual:[mode hasPrefix:@"resync"] ? @"fresh-otp" : @"fake-otp"]);
        assert([[req valueForHTTPHeaderField:@"X-Apple-I-MD-M"] isEqual:@"fake-machine"]);
        assert([[req valueForHTTPHeaderField:@"X-Apple-ADSID"] isEqual:@"12345"]);
        assert(![req valueForHTTPHeaderField:@"Content-Encoding"]);
        NSMutableDictionary *service = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"D:12345", @"profile-id", @"fixture-ids-token", @"auth-token", nil];
        if (fixture(@"missing-token")) [service removeObjectForKey:@"auth-token"];
        if (fixture(@"missing-profile")) [service removeObjectForKey:@"profile-id"];
        id delegateStatus = fixture(@"bad-delegate") ? (id)@5000 : fixture(@"bad-status-type") ? (id)@"0" : (id)@0;
        NSDictionary *delegate = [NSDictionary dictionaryWithObjectsAndKeys:delegateStatus, @"status", service, @"service-data", nil];
        result = [NSDictionary dictionaryWithObjectsAndKeys:fixture(@"rejected") ? @5068 : @0, @"status",
            [NSDictionary dictionaryWithObject:delegate forKey:@"com.apple.madrid"], @"delegates", nil];
    } else if ([host isEqual:@"setup.icloud.com"] && [path hasPrefix:@"/setup/authenticate/"]) {
        accountCalls++;
        assert([[req valueForHTTPHeaderField:@"Authorization"] isEqual:@"Basic dGVzdEBleGFtcGxlLmludmFsaWQ6ZmFrZS1wZXQ="]);
        result = [NSDictionary dictionaryWithObjectsAndKeys:[NSDictionary dictionaryWithObject:@"12345" forKey:@"dsid"], @"appleAccountInfo",
            [NSDictionary dictionaryWithObject:@"fake-mme" forKey:@"mmeAuthToken"], @"tokens", nil];
    } else if ([host isEqual:@"setup.icloud.com"] && [path isEqual:@"/setup/get_account_settings"]) {
        accountCalls++;
        if ([mode rangeOfString:@"settings"].location != NSNotFound) {
            assert([[req valueForHTTPHeaderField:@"Authorization"] isEqual:settingsAuth()]);
            assert([[req valueForHTTPHeaderField:@"X-Apple-I-MD"] isEqual:@"fake-otp"]);
            assert([[req valueForHTTPHeaderField:@"X-Apple-I-MD-M"] isEqual:@"fake-machine"]);
            assert([[req valueForHTTPHeaderField:@"X-Mme-Device-Id"] length] == 36);
            assert([[req valueForHTTPHeaderField:@"X-Mme-Client-Info"] isEqual:expectedClient()]);
            assert([[req HTTPMethod] isEqual:@"POST"] && [[req HTTPBody] isEqual:bytes(@"refresh-body-fixture")]);
        } else assert([[req valueForHTTPHeaderField:@"Authorization"] isEqual:@"Basic MTIzNDU6ZmFrZS1tbWU="]);
        result = [NSDictionary dictionaryWithObject:@"ok" forKey:@"fixture"];
    } else { unexpected++; status = 599; result = [NSDictionary dictionary]; }
    if (!data) data = plist(result);
    if (([mode isEqual:@"redirect"] && initCalls) || (([mode isEqual:@"settings-redirect"] || [mode isEqual:@"ids-redirect"]) && accountCalls)) {
        NSHTTPURLResponse *r = [[[NSHTTPURLResponse alloc] initWithURL:[req URL] statusCode:302 HTTPVersion:@"HTTP/1.1"
            headerFields:[NSDictionary dictionaryWithObject:@"https://example.invalid/collect" forKey:@"Location"]] autorelease];
        [[self client] URLProtocol:self wasRedirectedToRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"https://example.invalid/collect"]] redirectResponse:r];
        return;
    }
    NSHTTPURLResponse *r = [[[NSHTTPURLResponse alloc] initWithURL:[req URL] statusCode:status HTTPVersion:@"HTTP/1.1" headerFields:responseHeaders] autorelease];
    [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [[self client] URLProtocol:self didLoadData:data]; [[self client] URLProtocolDidFinishLoading:self];
}
@end

@interface AQCancelClient : NSObject <NSURLProtocolClient> { @public int callbacks; } @end
@implementation AQCancelClient
- (void)URLProtocol:(NSURLProtocol *)p wasRedirectedToRequest:(NSURLRequest *)r redirectResponse:(NSURLResponse *)s { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p cachedResponseIsValid:(NSCachedURLResponse *)r { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p didReceiveResponse:(NSURLResponse *)r cacheStoragePolicy:(NSURLCacheStoragePolicy)s { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p didLoadData:(NSData *)d { callbacks++; }
- (void)URLProtocolDidFinishLoading:(NSURLProtocol *)p { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p didFailWithError:(NSError *)e { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)c { callbacks++; }
- (void)URLProtocol:(NSURLProtocol *)p didCancelAuthenticationChallenge:(NSURLAuthenticationChallenge *)c { callbacks++; }
@end

static NSMutableURLRequest *login(NSString *password) {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/login_or_create_account"]];
    [req setHTTPMethod:@"POST"];
    [req setHTTPBody:plist([NSDictionary dictionaryWithObjectsAndKeys:@"test@example.invalid", @"username", password, @"password", nil])];
    return req;
}
static NSMutableURLRequest *settings(void) {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/get_account_settings"]];
    [req setHTTPMethod:@"POST"]; [req setHTTPBody:bytes(@"refresh-body-fixture")];
    [req setValue:settingsAuth() forHTTPHeaderField:@"Authorization"];
    return req;
}
static NSMutableURLRequest *idsLogin(NSString *password) {
    NSMutableURLRequest *req = login(password);
    [req setURL:[NSURL URLWithString:@"https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUser"]];
    [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"fixture-client-id" forHTTPHeaderField:@"x-ds-client-id"];
    [req setValue:@"7" forHTTPHeaderField:@"x-protocol-version"];
    if (fixture(@"gzip") || twoFactor() || fixture(@"bad-gzip") || fixture(@"gzip-limit") || fixture(@"gzip-trailing")) {
        NSData *plain = fixture(@"gzip-limit") ? [NSMutableData dataWithLength:1024*1024+1] : [req HTTPBody];
        NSMutableData *compressed = [[gzip(plain) mutableCopy] autorelease];
        if (fixture(@"bad-gzip")) [compressed setLength:[compressed length]-4];
        if (fixture(@"gzip-trailing")) [compressed appendData:bytes(@"trailing")];
        [req setHTTPBody:compressed]; [req setValue:@"gzip" forHTTPHeaderField:@"Content-Encoding"];
    }
    return req;
}
/* Moves the waiting sessions past the interval in which a repeated IDS password
 * is answered locally, still well inside their lifetime. */
static void ageSessions(void) {
    assert([pendingSessions count]);
    for (NSData *key in [pendingSessions allKeys]) {
        NSMutableDictionary *session = [[parse([pendingSessions objectForKey:key]) mutableCopy] autorelease];
        [session setObject:[NSDate dateWithTimeIntervalSinceNow:AQ_PENDING_LIFETIME-60] forKey:@"expires"];
        [pendingSessions setObject:plist(session) forKey:key];
    }
}
static NSData *finishTwoFactor(BOOL ids, NSURLResponse **response, NSError **error) {
    if (ids && !fixture(@"2fa-missing-token") && !scopedTwoFactor()) {
        /* Each IDS service repeats the password. Every repeat must report that a
         * code is needed without another exchange, prompt or replacement session. */
        int stores = pendingStores, removes = pendingRemoves;
        for (int repeat = 0; repeat < 3; repeat++) {
            *response = nil; *error = nil;
            NSData *repeated = [NSURLConnection sendSynchronousRequest:idsLogin(testPassword()) returningResponse:response error:error];
            assert(!*error && [[parse(repeated) objectForKey:@"status"] integerValue] == 5000);
        }
        assert(initCalls == 1 && completeCalls == 1 && codeCalls == 1 && !accountCalls);
        assert(pendingStores == stores && pendingRemoves == removes);
        ageSessions();
    }
    if (fixture(@"2fa-unavailable")) {
        /* Apple refusing a fresh exchange must not discard the waiting session. */
        for (NSString *operation in @[@"init", @"complete"]) {
            refusedOperation = operation;
            *response = nil; *error = nil;
            NSData *refused = [NSURLConnection sendSynchronousRequest:ids ? idsLogin(testPassword()) : login(testPassword())
                returningResponse:response error:error];
            assert(!refused && *error && [*error code] == 20);
        }
        refusedOperation = nil;
        assert(initCalls == 2 && completeCalls == 1 && codeCalls == 1 && !accountCalls && !pendingRemoves);
        *response = nil; *error = nil;
        NSString *input = [testPassword() stringByAppendingString:@"123456"];
        NSData *result = [NSURLConnection sendSynchronousRequest:ids ? idsLogin(input) : login(input) returningResponse:response error:error];
        assert(!*error && verified && codeCalls == 2 && initCalls == 2 && completeCalls == 1 && pendingRemoves == 1);
        return result;
    }
    if (fixture(@"2fa-missing-token")) {
        *response = nil; *error = nil;
        NSString *input = [testPassword() stringByAppendingString:@"123456"];
        NSData *result = [NSURLConnection sendSynchronousRequest:ids ? idsLogin(input) : login(input) returningResponse:response error:error];
        assert(!result && *error && codeCalls == 2 && initCalls == 1 && completeCalls == 1 && !accountCalls);
        return nil;
    }
    if (ids && scopedTwoFactor()) {
        NSMutableURLRequest *mismatched = idsLogin(@"123456");
        if (fixture(@"2fa-scope-url"))
            [mismatched setURL:[NSURL URLWithString:@"https://service.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUser"]];
        else if (fixture(@"2fa-scope-client"))
            [mismatched setValue:@"other-client-id" forHTTPHeaderField:@"x-ds-client-id"];
        else
            [mismatched setValue:@"8" forHTTPHeaderField:@"x-protocol-version"];
        *response = nil; *error = nil;
        NSData *rejected = [NSURLConnection sendSynchronousRequest:mismatched returningResponse:response error:error];
        assert(!*error && [[parse(rejected) objectForKey:@"status"] integerValue] == 5000);
        assert(!verified && initCalls == 2 && completeCalls == 2 && codeCalls == 2 && !accountCalls);

        *response = nil; *error = nil;
        NSData *result = [NSURLConnection sendSynchronousRequest:idsLogin(@"123456")
            returningResponse:response error:error];
        assert(!*error && verified && codeCalls == 3 && initCalls == 2 && completeCalls == 2);
        return result;
    }
    if (ids && fixture(@"2fa-remove-failure")) {
        *response = nil; *error = nil;
        NSData *result = [NSURLConnection sendSynchronousRequest:idsLogin(@"123456")
            returningResponse:response error:error];
        assert(*error || [[parse(result) objectForKey:@"status"] integerValue] == 5000);
        assert(verified && codeCalls == 2 && initCalls == 1 && completeCalls == 1 &&
            !accountCalls && pendingRemoves == 1);
        return nil;
    }
    if (codeOnlyTwoFactor()) {
        /* The validation response supplies the PET; no third password request
         * or app-token exchange is necessary. */
        *response = nil; *error = nil;
        NSData *result = [NSURLConnection sendSynchronousRequest:ids ? idsLogin(@"123456") : login(@"123456")
            returningResponse:response error:error];
        assert(!*error && verified && codeCalls == 2 && initCalls == 1 && completeCalls == 1);
        return result;
    }
    /* Dismiss the first code and retry the unmodified password. Even numeric
     * passwords must complete SRP again and request a replacement code. */
    /* Changed passwords outside the appended-code format also start fresh. */
    changedPassword = YES;
    *response = nil; *error = nil;
    NSMutableURLRequest *retry = ids ? idsLogin(testPassword()) : login(testPassword());
    NSData *data = [NSURLConnection sendSynchronousRequest:retry returningResponse:response error:error];
    if (ids) assert(!*error && [[parse(data) objectForKey:@"status"] integerValue] == 5000);
    else assert([(NSHTTPURLResponse *)*response statusCode] == 401 || [*error code] == NSURLErrorUserCancelledAuthentication);
    assert(initCalls == 2 && completeCalls == 2 && codeCalls == 2 && !verified && !accountCalls);

    /* A rejected appended code must leave the session available for correction. */
    *response = nil; *error = nil;
    NSString *wrong = [testPassword() stringByAppendingString:@"000000"];
    [NSURLConnection sendSynchronousRequest:ids ? idsLogin(wrong) : login(wrong) returningResponse:response error:error];
    assert(*error && !verified && codeCalls == 3 && initCalls == 2 && !accountCalls);

    *response = nil; *error = nil;
    NSString *correct = [testPassword() stringByAppendingString:@"123456"];
    data = [NSURLConnection sendSynchronousRequest:ids ? idsLogin(correct) : login(correct) returningResponse:response error:error];
    assert(verified && codeCalls == 4 && initCalls == 2 && completeCalls == initCalls);
    return data;
}
int main(int argc, char **argv) {
    mode = argc > 1 ? [NSString stringWithUTF8String:argv[1]] : @"success";
    if (argc == 3 && restartPhase(@"broker")) return runPendingBroker(argv[2]);
    NSAutoreleasePool *pool = [NSAutoreleasePool new];
    if (argc == 3 && [mode hasPrefix:@"ids-2fa-process-restart-"]) pendingSocket = argv[2];
    else assert(argc <= 2);
#if __OBJC_GC__
    assert([NSGarbageCollector defaultCollector] != nil);
#endif
    [NSURLProtocol registerClass:[AQMock class]];
    if (!fixture(@"disabled")) {
        aq_test_install_otp((IMP)localOTP); aq_test_install_sync((IMP)localSync); aq_test_install_routing((IMP)localStoreRouting);
        aq_test_install_pending((IMP)localStorePending, (IMP)localLoadPending, (IMP)localRemovePending);
    }
    if (restartPhase(@"wrong-key")) {
        NSMutableData *key = [NSMutableData dataWithLength:AQ_PENDING_KEY_LENGTH];
        memset([key mutableBytes], 0xa5, [key length]);
        NSError *error = nil;
        assert(!localLoadPending(nil, 0, key, nil, &error) && !error);
        puts("PASS: unrelated pending key could not consume the restart handoff");
        [pool drain]; return 0;
    }
    if ([mode hasPrefix:@"ids-"]) {
        NSURLResponse *response = nil; NSError *error = nil;
        NSString *submitted = restartPhase(@"finish") || restartPhase(@"consumed") ? @"123456" : testPassword();
        NSData *data = [NSURLConnection sendSynchronousRequest:idsLogin(submitted) returningResponse:&response error:&error];
        if (restartPhase(@"begin")) {
            assert(!error && [[parse(data) objectForKey:@"status"] integerValue] == 5000);
            assert(initCalls == 1 && completeCalls == 1 && codeCalls == 1 && !accountCalls);
            assert(pendingLoads == 1 && pendingStores == 1 && !pendingRemoves);
            puts("PASS: first authentication process stored the authenticated 2FA handoff");
            [pool drain]; return 0;
        }
        if (restartPhase(@"finish")) {
            assert(!error && [(NSHTTPURLResponse *)response statusCode] == 200 && data);
            NSDictionary *body = parse(data);
            assert([[body objectForKey:@"status"] integerValue] == 0 &&
                [[body objectForKey:@"auth-token"] isEqual:@"fixture-ids-token"] &&
                [[body objectForKey:@"profile-id"] isEqual:@"D:12345"]);
            assert(!initCalls && !completeCalls && codeCalls == 1 && accountCalls == 1 && verified);
            assert(pendingLoads == 1 && !pendingStores && pendingRemoves == 1);
            puts("PASS: replacement authentication process completed code-only 2FA without SRP");
            [pool drain]; return 0;
        }
        if (restartPhase(@"consumed")) {
            assert(error || [[parse(data) objectForKey:@"status"] integerValue] == 5000);
            assert(initCalls == 1 && completeCalls == 1 && codeCalls == 1 && !accountCalls);
            assert(pendingLoads == 1 && pendingStores == 1 && !pendingRemoves);
            puts("PASS: consumed handoff could not be loaded and a fresh exchange was required");
            [pool drain]; return 0;
        }
        if (fixture(@"disabled")) {
            assert(!error && [[parse(data) objectForKey:@"fixture"] isEqual:@"native"]);
            assert(anisetteCalls == 0 && initCalls == 0 && NSClassFromString(@"AQGSAProtocol") == Nil);
        } else if (fixture(@"bad-gzip") || fixture(@"gzip-limit") || fixture(@"gzip-trailing")) {
            assert(error && !anisetteCalls && !initCalls && !accountCalls);
        } else if (fixture(@"bad-proof") || fixture(@"missing-anisette") || fixture(@"redirect")) {
            assert(error && accountCalls == (fixture(@"redirect") ? 1 : 0));
        } else if (fixture(@"rejected") || fixture(@"bad-delegate") || fixture(@"missing-token") || fixture(@"missing-profile") || fixture(@"bad-status-type")) {
            assert(error && accountCalls == 1 && !data);
        } else {
            if (twoFactor()) {
                assert(!error && [[parse(data) objectForKey:@"status"] integerValue] == 5000 && codeCalls == 1 && !accountCalls);
                data = finishTwoFactor(YES, &response, &error);
                if (fixture(@"2fa-remove-failure")) {
                    puts("PASS: failed handoff removal stopped iMessage before delegate authentication");
                    [pool drain]; return 0;
                }
                if (fixture(@"2fa-missing-token")) {
                    assert(error && !accountCalls && initCalls == 1);
                    puts("PASS: missing verification token stops IDS without another password exchange");
                    [pool drain]; return 0;
                }
            }
            assert(!error && [(NSHTTPURLResponse *)response statusCode] == 200 && accountCalls == 1);
            NSDictionary *body = parse(data);
            assert([[body objectForKey:@"status"] integerValue] == 0);
            assert([[body objectForKey:@"auth-token"] isEqual:@"fixture-ids-token"] && [[body objectForKey:@"profile-id"] isEqual:@"D:12345"]);
            if (twoFactor()) {
                /* Messages may repeat its successful code-bearing request in
                 * the same agent. It must not restart SRP with that code. */
                int previousInit=initCalls, previousComplete=completeCalls, previousCode=codeCalls;
                NSString *input = codeOnlyTwoFactor() ? @"123456" : [testPassword() stringByAppendingString:@"123456"];
                response=nil; error=nil;
                NSData *repeated=[NSURLConnection sendSynchronousRequest:idsLogin(input) returningResponse:&response error:&error];
                assert(!error && [parse(repeated) isEqual:body]);
                assert(initCalls==previousInit && completeCalls==previousComplete && codeCalls==previousCode && accountCalls==1);
            }
            Class protocol = NSClassFromString(@"AQGSAProtocol"); assert(protocol);
            for (NSString *url in [NSArray arrayWithObjects:
                @"http://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUser",
                @"https://profile.ess.apple.com.example.invalid/WebObjects/VCProfileService.woa/wa/authenticateUser",
                @"https://profile.ess.apple.com:444/WebObjects/VCProfileService.woa/wa/authenticateUser",
                @"https://user@profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUser",
                @"https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUser?extra=1",
                @"https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/getHandles", nil]) {
                NSMutableURLRequest *r = idsLogin(@"Synthetic:PassWord"); [r setURL:[NSURL URLWithString:url]];
                assert(![protocol canInitWithRequest:r]);
            }
            NSMutableURLRequest *r = idsLogin(@"Synthetic:PassWord");
            [r setURL:[NSURL URLWithString:@"https://service.ess.apple.com:443/WebObjects/VCProfileService.woa/wa/authenticateUser"]];
            assert([protocol canInitWithRequest:r]);
            [r setHTTPMethod:@"GET"]; assert(![protocol canInitWithRequest:r]);
        }
        assert(!unexpected);
        printf("PASS: offline %s through iMessage profile authentication\n", [mode UTF8String]);
        [pool drain]; return 0;
    }
    if ([mode hasPrefix:@"settings"]) {
        NSURLResponse *response = nil; NSError *error = nil;
        NSData *data = [NSURLConnection sendSynchronousRequest:settings() returningResponse:&response error:&error];
        assert(initCalls == 0 && completeCalls == 0 && codeCalls == 0 && unexpected == 0 && anisetteCalls == 1);
        if ([mode isEqual:@"settings"] || [mode isEqual:@"settings-opaque"]) {
            assert(!error && [(NSHTTPURLResponse *)response statusCode] == 200 && accountCalls == 1);
            assert([[parse(data) objectForKey:@"fixture"] isEqual:@"ok"]);
            Class protocol = NSClassFromString(@"AQGSAProtocol"); assert(protocol);
            NSMutableURLRequest *legacy = settings();
            [legacy setValue:@"Basic MTIzNDU6ZmFrZS1tbWU=" forHTTPHeaderField:@"Authorization"];
            assert([protocol canInitWithRequest:legacy]);
            // Token spelling is opaque; email/password and empty credentials
            // still must not enter the saved-account refresh path.
            [legacy setValue:@"Basic dGVzdEBleGFtcGxlLmludmFsaWQ6ZmFrZS1tbWU=" forHTTPHeaderField:@"Authorization"];
            assert(![protocol canInitWithRequest:legacy]);
            [legacy setValue:@"Basic MTIzNDU6" forHTTPHeaderField:@"Authorization"];
            assert(![protocol canInitWithRequest:legacy]);
            NSMutableURLRequest *foreign = settings();
            [foreign setURL:[NSURL URLWithString:@"https://setup.icloud.com.example.invalid/setup/get_account_settings"]];
            assert(![protocol canInitWithRequest:foreign]);
        } else assert(error && accountCalls == ([mode isEqual:@"settings-redirect"] ? 1 : 0));
        printf("PASS: offline %s without password authentication\n", [mode UTF8String]);
        [pool drain]; return 0;
    }
    if ([mode isEqual:@"aos"] || [mode isEqual:@"aos-basic"] || [mode isEqual:@"aos-mixed"] || [mode hasPrefix:@"aos-settings"]) {
        BOOL refresh = [mode hasPrefix:@"aos-settings"];
        BOOL basic = ![mode isEqual:@"aos"];
        assert(dlopen("/System/Library/PrivateFrameworks/AOSKit.framework/AOSKit", RTLD_LAZY | RTLD_LOCAL));
        Class cls = NSClassFromString(@"AOSRequest"); assert(cls);
        id request = ((id(*)(id,SEL,id,id,id,id))objc_msgSend)([cls alloc],
            NSSelectorFromString(@"initWithMessage:usingMethod:headers:url:"), refresh ? [settings() HTTPBody] : basic ? nil : [login(@"Synthetic:PassWord") HTTPBody],
            @"POST", [NSDictionary dictionary], refresh ? [settings() URL] : [login(@"Synthetic:PassWord") URL]);
        assert(request);
        if (basic) {
            ((void(*)(id,SEL,id,id))objc_msgSend)(request, NSSelectorFromString(@"setUsername:andPassword:"),
                refresh ? @"12345" : [mode isEqual:@"aos-mixed"] ? @"TeSt@Example.Invalid" : @"test@example.invalid",
                refresh ? (opaqueSettings() ? @"opaque-fixture" : @"E-fixture-mme") : @"Synthetic:PassWord");
            ((void(*)(id,SEL))objc_msgSend)(request, NSSelectorFromString(@"addBasicAuth"));
        }
        ((void(*)(id,SEL))objc_msgSend)(request, NSSelectorFromString(@"sendSynchronously"));
        int status = ((int(*)(id,SEL))objc_msgSend)(request, NSSelectorFromString(@"httpStatusCode"));
        NSData *data = ((id(*)(id,SEL))objc_msgSend)(request, NSSelectorFromString(@"responseData"));
        assert(status == 200 && [[parse(data) objectForKey:@"fixture"] isEqual:@"ok"]);
        assert(accountCalls == (refresh ? 1 : 2) && unexpected == 0);
        if (refresh) assert(initCalls == 0 && completeCalls == 0 && codeCalls == 0);
        [request release];
        puts("PASS: offline sign-in via native AOSRequest / CFURLConnection"); [pool drain]; return 0;
    }
    NSURLResponse *response = nil; NSError *error = nil;
    NSData *data = [NSURLConnection sendSynchronousRequest:login(testPassword()) returningResponse:&response error:&error];
    if ([mode isEqual:@"disabled"]) {
        assert(!error && [[parse(data) objectForKey:@"fixture"] isEqual:@"native"]);
        assert(anisetteCalls == 0 && initCalls == 0 && NSClassFromString(@"AQGSAProtocol") == Nil);
        puts("PASS: disable-icloud-gsa preserves native requests and leaves the module unloaded");
        [pool drain]; return 0;
    }
    if (twoFactor()) {
        /* CFNetwork may surface a synthetic 401 as NSURLErrorUserCancelledAuthentication. */
        assert(([(NSHTTPURLResponse *)response statusCode] == 401 || [error code] == NSURLErrorUserCancelledAuthentication) && codeCalls == 1 && accountCalls == 0);
        data = finishTwoFactor(NO, &response, &error);
        if (fixture(@"2fa-missing-token")) {
            assert(error && !accountCalls && initCalls == 1);
            puts("PASS: missing verification token stops iCloud without another password exchange");
            [pool drain]; return 0;
        }
    }
    BOOL resyncSuccess = [mode isEqual:@"resync"] || [mode isEqual:@"resync-header"] ||
        [mode isEqual:@"resync-complete"] || [mode isEqual:@"resync-routing"];
    BOOL success = [mode isEqual:@"success"] || twoFactor() || resyncSuccess;
    if (error) fprintf(stderr, "fixture error: %s (%ld), init=%d complete=%d account=%d\n", [[error localizedDescription] UTF8String], (long)[error code], initCalls, completeCalls, accountCalls);
    if (success) {
        assert(!error && [(NSHTTPURLResponse *)response statusCode] == 200);
        assert([[parse(data) objectForKey:@"fixture"] isEqual:@"ok"] && accountCalls == 2);
        Class protocol = NSClassFromString(@"AQGSAProtocol"); assert(protocol);
        for (NSString *url in [NSArray arrayWithObjects:@"http://setup.icloud.com/setup/login_or_create_account",
            @"https://setup.icloud.com.example.invalid/setup/login_or_create_account", @"https://setup.icloud.com:444/setup/login_or_create_account",
            @"https://setup.icloud.com/setup/get_account_settings", @"https://setup.icloud.com/unrelated", nil]) {
            NSMutableURLRequest *r = login(@"Synthetic:PassWord"); [r setURL:[NSURL URLWithString:url]];
            assert(![protocol canInitWithRequest:r]);
        }
        NSMutableURLRequest *r = login(@"Synthetic:PassWord");
        [NSURLProtocol setProperty:@YES forKey:@"AquaTransportGSAHandled" inRequest:r];
        assert(![protocol canInitWithRequest:r]);
        r = login(@"Synthetic:PassWord"); [r setHTTPBody:nil];
        [r setValue:@"Basic !!!=" forHTTPHeaderField:@"Authorization"];
        assert(![protocol canInitWithRequest:r]);
        /* Counted before the cancellation below, whose worker may start on its own login. */
        if (resyncSuccess) {
            assert(syncCalls == 1 && syncHTTPCalls == 1 && anisetteCalls == 3);
            assert(initCalls == ([mode isEqual:@"resync-complete"] ? 1 : 2));
            assert(completeCalls == ([mode isEqual:@"resync-complete"] ? 2 : 1));
            assert(routingCalls == ([mode isEqual:@"resync-routing"] ? 1 : 0));
        }
        AQCancelClient *client = [AQCancelClient new];
        NSURLProtocol *cancel = [[protocol alloc] initWithRequest:login(@"Synthetic:PassWord") cachedResponse:nil client:client];
        [cancel startLoading]; [cancel stopLoading];
        NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:0.2];
        while ([limit timeIntervalSinceNow] > 0) [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:limit];
        assert(client->callbacks == 0); [cancel release]; [client release];
    } else {
        assert(error && accountCalls == 0);
        if ([mode hasPrefix:@"resync"]) {
            if ([mode isEqual:@"resync-missing"] || [mode isEqual:@"resync-malformed"])
                assert(syncCalls == 0 && syncHTTPCalls == 0 && initCalls == 1);
            else if ([mode isEqual:@"resync-native-failure"])
                assert(syncCalls == 1 && syncHTTPCalls == 0 && initCalls == 1);
            else if ([mode isEqual:@"resync-server-failure"])
                assert(syncCalls == 1 && syncHTTPCalls == 1 && initCalls == 1);
            else if ([mode isEqual:@"resync-invalid-url"])
                assert(syncCalls == 1 && syncHTTPCalls == 0 && initCalls == 1);
            else if ([mode isEqual:@"resync-repeat"])
                assert(syncCalls == 1 && syncHTTPCalls == 1 && initCalls == 2 && anisetteCalls == 2);
        }
    }
    assert(anisetteCalls && (initCalls || [mode isEqual:@"missing-anisette"]) && unexpected == 0);
    printf("PASS: offline %s via lazy module and NSURLConnection\n", [mode UTF8String]);
    [pool drain]; return 0;
}
