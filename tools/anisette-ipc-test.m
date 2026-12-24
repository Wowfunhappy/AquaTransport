/* IPC fixtures use synthetic headers. --live talks only to the installed local
 * service; it neither reads credentials nor submits account requests. */
#include "../src/mac/aquatransport_gsa.m"
#include <assert.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
struct IPCFixture {
    int socket; const void *bytes; size_t length; uint32_t advertised;
    unsigned char operation; const void *request; size_t requestLength;
    size_t replyLengthBytes;
};
static void receiveFixture(int fd, void *bytes, size_t length) {
    while (length) { ssize_t n = recv(fd, bytes, length, 0); assert(n > 0); bytes = (char *)bytes+n; length -= n; }
}
static void *serveFixture(void *context) {
    struct IPCFixture *f = context;
    int client = accept(f->socket, NULL, NULL); assert(client >= 0);
    int one = 1; setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    unsigned char op; ssize_t n = recv(client, &op, 1, 0);
    if (f->replyLengthBytes < sizeof(uint32_t)) assert(n == 1);
    if (n == 1) {
        assert(op == f->operation);
        if (op != 1) {
            if (op >= 4) {
                struct aq_pending_peer_claim claim;
                receiveFixture(client, &claim, sizeof claim);
                assert(ntohl(claim.pid) == (uint32_t)getpid());
                assert((int)ntohl(claim.descriptor) >= 0);
            }
            uint32_t requestLength = 0; receiveFixture(client, &requestLength, sizeof requestLength);
            requestLength = ntohl(requestLength); assert(requestLength == f->requestLength);
            void *request = malloc(requestLength); assert(request);
            receiveFixture(client, request, requestLength);
            assert(!memcmp(request, f->request, requestLength)); free(request);
        }
        uint32_t size = htonl(f->advertised);
        assert(f->replyLengthBytes <= sizeof size);
        if (f->replyLengthBytes)
            assert(send(client, &size, f->replyLengthBytes, 0) == (ssize_t)f->replyLengthBytes);
        if (f->replyLengthBytes == sizeof size && f->length) send(client, f->bytes, f->length, 0);
    }
    close(client); return NULL;
}
@interface AQIPCCancelled : AQGSAProtocol @end
@implementation AQIPCCancelled
- (BOOL)isStopped { return YES; }
@end
@interface AQIPCNoHTTP : NSURLProtocol @end
@implementation AQIPCNoHTTP
+ (BOOL)canInitWithRequest:(NSURLRequest *)r { return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (void)stopLoading {}
- (void)startLoading { assert(!"Anisette client must never make HTTP requests"); }
@end
int main(int argc, char **argv) {
    NSAutoreleasePool *pool = [NSAutoreleasePool new];
    [NSURLProtocol registerClass:[AQIPCNoHTTP class]];
    if (argc == 2 && !strcmp(argv[1], "--live-handoff")) {
        NSMutableData *key = [NSMutableData dataWithLength:AQ_PENDING_KEY_LENGTH];
        memset([key mutableBytes], 0xa5, [key length]);
        NSData *session = [@"synthetic-live-pending-session" dataUsingEncoding:NSUTF8StringEncoding];
        NSError *error = nil;
        assert([[AQNativeAnisette pendingForKey:key owner:nil error:&error] isEqual:session] && !error);
        NSDictionary *headers=aq_anisette(nil,&error);assert(headers && !error);
        BOOL removed=[AQNativeAnisette removePendingForKey:key owner:nil error:&error];
        if(!removed || error)fprintf(stderr,"Live synthetic handoff removal failed: code=%ld (%s)\n",(long)[error code],[[error localizedDescription] UTF8String]);
        assert(removed && !error);
        puts("PASS: replacement process recovered and consumed the synthetic handoff");
        [pool drain]; return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--live")) {
        NSError *error = nil; NSDictionary *headers = aq_anisette(nil, &error);
        if (!headers) { fprintf(stderr, "Local service failed: code=%ld (%s)\n", (long)[error code], [[error localizedDescription] UTF8String]); return 1; }
        NSMutableData *key = [NSMutableData dataWithLength:AQ_PENDING_KEY_LENGTH];
        memset([key mutableBytes], 0xa5, [key length]);
        NSData *session = [@"synthetic-live-pending-session" dataUsingEncoding:NSUTF8StringEncoding];
        BOOL stored=[AQNativeAnisette storePending:session key:key owner:nil error:&error];
        if(!stored || error)fprintf(stderr,"Live synthetic handoff store failed: code=%ld (%s)\n",(long)[error code],[[error localizedDescription] UTF8String]);
        assert(stored && !error);
        pid_t child = 0; char *arguments[] = {argv[0], "--live-handoff", NULL};
        assert(!posix_spawn(&child, argv[0], NULL, NULL, arguments, environ));
        int status = 0; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(![AQNativeAnisette pendingForKey:key owner:nil error:&error] && !error);
        puts("PASS: production local IPC returned native Anisette and retained an isolated synthetic handoff; values withheld");
        [pool drain]; return 0;
    }
    assert(argc == 1);
    char directory[] = "/tmp/aq-ipc.XXXXXX"; assert(mkdtemp(directory));
    struct sockaddr_un address; memset(&address, 0, sizeof address); address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof address.sun_path, "%s/socket", directory);
    for (int mode = 0; mode < 8; mode++) {
        NSData *data = aq_encode(mode == 1 ? @{@"error":@17, @"message":@"fixture cooldown"} : @{@"headers":@{@"X-Apple-MD":@"otp"}});
        if (mode == 2) data = [@"malformed" dataUsingEncoding:NSUTF8StringEncoding];
        struct IPCFixture f = { socket(AF_UNIX, SOCK_STREAM, 0), [data bytes], [data length], (uint32_t)[data length], 1, NULL, 0, sizeof(uint32_t) };
        if (mode == 3) f.advertised = 65537;
        if (mode == 4) f.length = 2;
        assert(f.socket >= 0);
        if (bind(f.socket, (struct sockaddr *)&address, sizeof address)) { perror("bind fixture"); abort(); }
        if (listen(f.socket, 1)) { perror("listen fixture"); abort(); }
        pthread_t thread;
        if (mode == 6) close(f.socket);
        else assert(!pthread_create(&thread, NULL, serveFixture, &f));
        NSError *error = nil;
        AQIPCCancelled *cancelled = mode == 5 ? [[[AQIPCCancelled alloc] init] autorelease] : nil;
        NSDictionary *reply = aq_adi_client(cancelled, &error, address.sun_path, mode == 7 ? geteuid()+1 : geteuid(), 1, nil);
        NSDictionary *headers = aq_dict([reply objectForKey:@"headers"]);
        if (!mode) assert(headers && !error && [[headers objectForKey:@"X-Apple-MD"] isEqual:@"otp"]);
        else assert(!headers && [error code] == (mode == 1 ? 17 : mode == 5 ? NSUserCancelledError : mode >= 6 ? 10 : 19));
        if (mode == 2) assert([[error localizedDescription] isEqualToString:@"Local device authentication failed."]);
        if (mode == 4) assert([[error localizedDescription] isEqualToString:@"Incomplete local device authentication response."]);
        if (mode != 6) { pthread_join(thread, NULL); close(f.socket); }
        unlink(address.sun_path);
    }
    enum { empty_length = 0, short_length = 2 };
    const size_t prefixes[] = { empty_length, short_length };
    for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        NSData *data = aq_encode(@{@"headers":@{@"X-Apple-MD":@"otp"}});
        for (int recovery = 0; recovery <= 1; recovery++) {
            struct IPCFixture f = { socket(AF_UNIX, SOCK_STREAM, 0), [data bytes], [data length],
                (uint32_t)[data length], 1, NULL, 0, recovery ? sizeof(uint32_t) : prefixes[i] };
            assert(f.socket >= 0 && !bind(f.socket, (struct sockaddr *)&address, sizeof address) && !listen(f.socket, 1));
            pthread_t thread; assert(!pthread_create(&thread, NULL, serveFixture, &f));
            NSError *error = nil;
            NSDictionary *reply = aq_adi_client(nil, &error, address.sun_path, geteuid(), 1, nil);
            if (recovery) {
                assert(!error && [[[reply objectForKey:@"headers"] objectForKey:@"X-Apple-MD"] isEqual:@"otp"]);
            } else {
                assert(reply == nil && [error code] == 19);
                assert([[error localizedDescription] isEqualToString:
                    @"Local device authentication was cancelled or could not complete."]);
            }
            assert(!pthread_join(thread, NULL));
            close(f.socket); unlink(address.sun_path);
        }
    }
    for (unsigned char operation = 2; operation <= 3; operation++) {
        NSData *request = operation == 2 ? [@"server-sync" dataUsingEncoding:NSUTF8StringEncoding] : [@"67890" dataUsingEncoding:NSASCIIStringEncoding];
        NSDictionary *fixture = operation == 2 ? @{ @"synchronization":@{ @"mid":[@"mid" dataUsingEncoding:NSUTF8StringEncoding],
            @"srm":[@"srm" dataUsingEncoding:NSUTF8StringEncoding] } } : @{ @"stored":@YES };
        NSData *data = aq_encode(fixture);
        struct IPCFixture f = { socket(AF_UNIX, SOCK_STREAM, 0), [data bytes], [data length], (uint32_t)[data length],
            operation, [request bytes], [request length], sizeof(uint32_t) };
        assert(f.socket >= 0 && !bind(f.socket, (struct sockaddr *)&address, sizeof address) && !listen(f.socket, 1));
        pthread_t thread; assert(!pthread_create(&thread, NULL, serveFixture, &f));
        NSError *error = nil; NSDictionary *reply = aq_adi_client(nil, &error, address.sun_path, geteuid(), operation, request);
        assert(reply && !error && (operation == 2 ? [aq_dict([reply objectForKey:@"synchronization"]) count] == 2 : [[reply objectForKey:@"stored"] boolValue]));
        pthread_join(thread, NULL); close(f.socket); unlink(address.sun_path);
    }
    NSMutableData *pendingKey = [NSMutableData dataWithLength:AQ_PENDING_KEY_LENGTH];
    memset([pendingKey mutableBytes], 0x5a, [pendingKey length]);
    NSData *pendingPayload = [@"synthetic-pending-session" dataUsingEncoding:NSUTF8StringEncoding];
    for (unsigned char operation = 4; operation <= 6; operation++) {
        NSMutableData *request = [NSMutableData dataWithData:pendingKey];
        if (operation == 4) [request appendData:pendingPayload];
        NSMutableData *response = [NSMutableData dataWithBytes:"\1" length:1];
        if (operation == 5) [response appendData:pendingPayload];
        struct IPCFixture f = { socket(AF_UNIX, SOCK_STREAM, 0), [response bytes], [response length],
            (uint32_t)[response length], operation, [request bytes], [request length], sizeof(uint32_t) };
        assert(f.socket >= 0 && !bind(f.socket, (struct sockaddr *)&address, sizeof address) && !listen(f.socket, 1));
        pthread_t thread; assert(!pthread_create(&thread, NULL, serveFixture, &f));
        NSError *error = nil;
        NSData *reply = aq_adi_raw(nil, &error, address.sun_path, geteuid(), operation, request, AQ_PENDING_MAX_PAYLOAD+1);
        assert(!error && [reply isEqual:response]);
        pthread_join(thread, NULL); close(f.socket); unlink(address.sun_path);
    }
    rmdir(directory);
    puts("PASS: local IPC operations, pending-session framing, errors, malformed/oversized/truncated replies, missing/partial reply lengths and recovery, cancellation, unavailable service and wrong peer identity (17 requests)");
    [pool drain]; return 0;
}
