/* iCloud authentication adapter for OS X 10.7–10.9.
 * Loaded at request time by the C rewriter, never by Security's constructor.
 * Manual retain/release + GC support are intentional (System Preferences uses GC).
 */
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <syslog.h>
#include <zlib.h>
#include <math.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include "aquatransport_config.h"
#include "aquatransport_gsa_crypto.h"
#include "aquatransport_gsa_mail.h"
#include "aquatransport_pending_state.h"
#include "aquatransport_findmy.inc"
#include "aquatransport_client_info.inc"

static NSString *const AQHandled = @"AquaTransportGSAHandled";
static NSString *const AQErrorDomain = @"AquaTransport.iCloud";
static NSOperationQueue *AQQueue;

static id aq_dict(id v) { return [v isKindOfClass:[NSDictionary class]] ? v : nil; }
static NSString *aq_string(id v) { return [v isKindOfClass:[NSString class]] && [v length] ? v : nil; }
static NSData *aq_data(id v) { return [v isKindOfClass:[NSData class]] ? v : nil; }
static NSError *aq_error(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:AQErrorDomain code:code
                          userInfo:[NSDictionary dictionaryWithObject:message forKey:NSLocalizedDescriptionKey]];
}
static NSDictionary *aq_plist(NSData *d) {
    if (![d length]) return nil;
    return aq_dict([NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL]);
}
static id aq_detached_value(id value) {
    if ([value isKindOfClass:[NSString class]]) {
        NSUInteger length = [value length];
        unichar *characters = malloc(MAX((NSUInteger)1,length)*sizeof(*characters));
        if (!characters) return nil;
        if (length) [value getCharacters:characters range:NSMakeRange(0,length)];
        NSString *result = [[[NSString alloc] initWithCharacters:characters length:length] autorelease];
        OPENSSL_cleanse(characters,MAX((NSUInteger)1,length)*sizeof(*characters)); free(characters);
        return result;
    }
    if ([value isKindOfClass:[NSData class]])
        return [NSData dataWithBytes:[value bytes] length:[value length]];
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *result=[NSMutableArray arrayWithCapacity:[value count]];
        for (id item in value) { id copy=aq_detached_value(item); if (!copy) return nil; [result addObject:copy]; }
        return [NSArray arrayWithArray:result];
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *result=[NSMutableDictionary dictionaryWithCapacity:[value count]];
        for (id key in value) { id k=aq_detached_value(key),v=aq_detached_value([value objectForKey:key]); if (!k||!v) return nil; [result setObject:v forKey:k]; }
        return [NSDictionary dictionaryWithDictionary:result];
    }
    if ([value isKindOfClass:[NSNumber class]] || [value isKindOfClass:[NSDate class]])
        return [[value copy] autorelease];
    return nil;
}
static NSDictionary *aq_detached_plist(NSDictionary *value) {
    id copy=aq_detached_value(value);
    return [copy isKindOfClass:[NSDictionary class]] ? copy : nil;
}
static NSData *aq_encode(id d) {
    return [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
}
/* IDSProfileAuthenticationMessage travels as a gzip-compressed plist. Decode
 * only this bounded request body, never a stream or arbitrary content encoding. */
static NSDictionary *aq_request_plist(NSURLRequest *req) {
    NSData *data = [req HTTPBody];
    if ([req HTTPBodyStream] || ![data length] || [data length] > 1024*1024) return nil;
    NSString *encoding = [[req valueForHTTPHeaderField:@"Content-Encoding"] lowercaseString];
    if (![encoding length] || [encoding isEqual:@"identity"]) return aq_plist(data);
    if (![encoding isEqual:@"gzip"]) return nil;
    z_stream stream; memset(&stream, 0, sizeof stream);
    if (inflateInit2(&stream, 16 + MAX_WBITS) != Z_OK) return nil;
    NSMutableData *plain = [NSMutableData dataWithLength:1024*1024+1];
    stream.next_in = (Bytef *)[data bytes]; stream.avail_in = (uInt)[data length];
    stream.next_out = [plain mutableBytes]; stream.avail_out = (uInt)[plain length];
    int status = inflate(&stream, Z_FINISH);
    NSDictionary *body = nil;
    if (status == Z_STREAM_END && !stream.avail_in && stream.total_out <= 1024*1024) {
        [plain setLength:stream.total_out]; body = aq_plist(plain);
    }
    inflateEnd(&stream);
    OPENSSL_cleanse([plain mutableBytes], [plain length]);
    return body;
}
static NSString *aq_base64(NSData *d) {
    if (!d || [d length] > 1024*1024) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:4*(([d length]+2)/3)+1];
    int n = EVP_EncodeBlock([out mutableBytes], [d bytes], (int)[d length]);
    return [[[NSString alloc] initWithBytes:[out bytes] length:n encoding:NSASCIIStringEncoding] autorelease];
}
static NSData *aq_unbase64(id value) {
    NSString *s = aq_string(value);
    NSData *ascii = [s dataUsingEncoding:NSASCIIStringEncoding]; NSUInteger n = [ascii length];
    if (!n || n % 4 || n > 1024*1024) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:n]; const unsigned char *p = [ascii bytes];
    int length = EVP_DecodeBlock([out mutableBytes], p, (int)n);
    if (length <= 0) return nil;
    if (p[n-1] == '=') length--;
    if (p[n-2] == '=') length--;
    [out setLength:length]; return length ? out : nil;
}
static NSString *aq_request_uuid(void) {
    CFUUIDRef uuid = CFUUIDCreate(NULL); if (!uuid) return nil;
    CFStringRef value = CFUUIDCreateString(NULL, uuid); CFRelease(uuid);
    if (!value) return nil;
    NSString *result = [NSString stringWithString:[(NSString *)value uppercaseString]];
    CFRelease(value); return result;
}
static NSString *aq_basic(NSString *user, NSString *password) {
    return [@"Basic " stringByAppendingString:aq_base64([[NSString stringWithFormat:@"%@:%@", user, password] dataUsingEncoding:NSUTF8StringEncoding])];
}
static NSArray *aq_credentials(NSURLRequest *req) {
    if ([[req HTTPBody] length] > 1024*1024) return nil;
    NSString *auth = [req valueForHTTPHeaderField:@"Authorization"];
    if ([[auth lowercaseString] hasPrefix:@"basic "]) {
        NSData *ascii = [[auth substringFromIndex:6] dataUsingEncoding:NSASCIIStringEncoding];
        NSUInteger n = [ascii length];
        if (!n || n > 16384 || n%4) return nil;
        const unsigned char *in = [ascii bytes];
        NSMutableData *out = [NSMutableData dataWithLength:n];
        int len = EVP_DecodeBlock([out mutableBytes], in, (int)n);
        if (len < 0) return nil;
        if (in[n-1] == '=') len--;
        if (n > 1 && in[n-2] == '=') len--;
        NSString *decoded = [[[NSString alloc] initWithBytes:[out bytes] length:len encoding:NSUTF8StringEncoding] autorelease];
        OPENSSL_cleanse([out mutableBytes], [out length]);
        if (!decoded) return nil;
        NSRange colon = [decoded rangeOfString:@":"];
        if (colon.location != NSNotFound && colon.location && colon.location+1 < [decoded length])
            return [NSArray arrayWithObjects:[decoded substringToIndex:colon.location], [decoded substringFromIndex:colon.location+1], nil];
    }
    NSDictionary *body = aq_request_plist(req);
    NSString *u = aq_string([body objectForKey:@"apple-id"]) ?: aq_string([body objectForKey:@"username"]);
    NSString *p = aq_string([body objectForKey:@"password"]);
    return u && p ? [NSArray arrayWithObjects:u, p, nil] : nil;
}
static BOOL aq_setup_url(NSURL *url) {
    return [[[url scheme] lowercaseString] isEqual:@"https"] &&
        [[[url host] lowercaseString] isEqual:@"setup.icloud.com"] &&
        (![url port] || [[url port] intValue] == 443) && ![url user] && ![url password];
}
static BOOL aq_ids_url(NSURL *url) {
    NSString *host = [[url host] lowercaseString];
    return [[[url scheme] lowercaseString] isEqual:@"https"] &&
        ([host isEqual:@"profile.ess.apple.com"] || [host isEqual:@"service.ess.apple.com"]) &&
        (![url port] || [[url port] intValue] == 443) && ![url user] && ![url password] &&
        ![url query] && ![url fragment] &&
        [[url path] isEqual:@"/WebObjects/VCProfileService.woa/wa/authenticateUser"];
}
static BOOL aq_login_url(NSURL *url) {
    if (!aq_setup_url(url)) return NO;
    NSString *p = [url path];
    return [p isEqual:@"/setup/login_or_create_account"] ||
           [p isEqual:@"/setup/iosbuddy/loginDelegates"] ||
           [p isEqual:@"/setup/authenticate/$APPLE_ID$"] ||
           ([p hasPrefix:@"/setup/authenticate/"] && [p length] > [@"/setup/authenticate/" length]);
}
static BOOL aq_settings_request(NSURLRequest *req, NSArray *credentials) {
    if (!aq_setup_url([req URL]) || ![[[req URL] path] isEqual:@"/setup/get_account_settings"] ||
        ![[[req valueForHTTPHeaderField:@"Authorization"] lowercaseString] hasPrefix:@"basic "] ||
        [credentials count] != 2) return NO;
    NSString *dsid = [credentials objectAtIndex:0], *token = [credentials objectAtIndex:1];
    /* MME tokens are opaque. A prefix observed in one issued token is not a
     * format contract: other tokens also need device headers. Scope this to
     * the settings endpoint and a numeric DSID, never another SRP exchange. */
    return [dsid length] && [token length] &&
        [dsid rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound;
}

@interface AQGSAProtocol : NSURLProtocol {
    BOOL stopped;
    NSThread *clientThread;
}
- (BOOL)isStopped;
- (void)work;
- (void)deliver:(NSDictionary *)result;
@end

/* A bounded, cancellable transport. No redirects, cookies, credential storage,
 * automatic authentication retries, or trust exceptions. All I/O is on the worker. */
@interface AQGSAWire : NSObject <NSURLConnectionDelegate> {
@public
    NSMutableData *body;
    NSHTTPURLResponse *response;
    NSError *failure;
    BOOL done;
}
@end
@implementation AQGSAWire
- (id)init { if ((self = [super init])) body = [[NSMutableData alloc] init]; return self; }
- (void)dealloc { [body release]; [response release]; [failure release]; [super dealloc]; }
- (NSURLRequest *)connection:(NSURLConnection *)c willSendRequest:(NSURLRequest *)r redirectResponse:(NSURLResponse *)redirect {
    if (redirect) { failure = [aq_error(2, @"Authentication redirect refused.") retain]; done = YES; [c cancel]; return nil; }
    return r;
}
- (BOOL)connectionShouldUseCredentialStorage:(NSURLConnection *)c { return NO; }
- (void)connection:(NSURLConnection *)c didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    if ([[[challenge protectionSpace] authenticationMethod] isEqual:NSURLAuthenticationMethodServerTrust])
        [[challenge sender] performDefaultHandlingForAuthenticationChallenge:challenge];
    else [[challenge sender] continueWithoutCredentialForAuthenticationChallenge:challenge];
}
- (NSCachedURLResponse *)connection:(NSURLConnection *)c willCacheResponse:(NSCachedURLResponse *)r { return nil; }
- (void)connection:(NSURLConnection *)c didReceiveResponse:(NSURLResponse *)r {
    if (![r isKindOfClass:[NSHTTPURLResponse class]]) {
        failure = [aq_error(3, @"Expected an HTTP response.") retain]; done = YES; [c cancel]; return;
    }
    [response release]; response = [(NSHTTPURLResponse *)r retain]; [body setLength:0];
}
- (void)connection:(NSURLConnection *)c didReceiveData:(NSData *)d {
    if ([body length]+[d length] > 4*1024*1024) {
        failure = [aq_error(4, @"Authentication response exceeded the size limit.") retain]; done = YES; [c cancel];
    } else [body appendData:d];
}
- (void)connection:(NSURLConnection *)c didFailWithError:(NSError *)e { [failure release]; failure = [e retain]; done = YES; }
- (void)connectionDidFinishLoading:(NSURLConnection *)c { done = YES; }
@end

static NSData *aq_send(AQGSAProtocol *owner, NSMutableURLRequest *req, NSHTTPURLResponse **response, NSError **error) {
    if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
    [NSURLProtocol setProperty:[NSNumber numberWithBool:YES] forKey:AQHandled inRequest:req];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    [req setHTTPShouldHandleCookies:NO]; [req setTimeoutInterval:30];
    AQGSAWire *wire = [[[AQGSAWire alloc] init] autorelease];
    NSURLConnection *c = [[NSURLConnection alloc] initWithRequest:req delegate:wire startImmediately:NO];
    if (!c) { *error = aq_error(5, @"Could not start authentication request."); return nil; }
    [c scheduleInRunLoop:[NSRunLoop currentRunLoop] forMode:NSDefaultRunLoopMode]; [c start];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while (!wire->done && ![owner isStopped] && [deadline timeIntervalSinceNow] > 0)
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    [c cancel]; [c release];
    if (!wire->done) { *error = aq_error([owner isStopped] ? NSUserCancelledError : NSURLErrorTimedOut, @"Authentication cancelled or timed out."); return nil; }
    if (wire->failure) { *error = wire->failure; return nil; }
    if (!wire->response) { *error = aq_error(3, @"Missing HTTP response."); return nil; }
    if (response) *response = wire->response;
    return wire->body;
}

#ifdef AQ_NATIVE_DIAGNOSTIC
static NSString *aq_device_uuid(void) {
    io_service_t service = IOServiceGetMatchingService(kIOMasterPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (!service) return nil;
    CFTypeRef value = IORegistryEntryCreateCFProperty(service, CFSTR("IOPlatformUUID"), kCFAllocatorDefault, 0);
    IOObjectRelease(service);
    NSString *device = value && CFGetTypeID(value) == CFStringGetTypeID() ? [NSString stringWithString:(NSString *)value] : nil;
    if (value) CFRelease(value);
    return device;
}

#endif

static NSString *aq_device_field(id value) {
    NSString *s = aq_string(value);
    return s && [s length] <= 16384 &&
        [s rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location == NSNotFound ? s : nil;
}

static NSString *aq_account_identifier(id value) {
    NSString *identifier = [value isKindOfClass:[NSNumber class]] ? [value stringValue] : aq_string(value);
    return [identifier length] <= 32 &&
        [identifier rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound ? identifier : nil;
}

static NSMutableURLRequest *aq_apple_request(NSString *url, NSDictionary *headers);
#ifdef AQ_NATIVE_DIAGNOSTIC
#include "aquatransport_anisette.inc"
static NSMutableDictionary *AQDiagnosticPending;
@interface AQNativeAnisette : AQNativeAnisetteGenerator
+ (BOOL)storePending:(NSData *)pending key:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error;
+ (NSData *)pendingForKey:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error;
+ (BOOL)removePendingForKey:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error;
@end
@implementation AQNativeAnisette
+ (BOOL)storePending:(NSData *)pending key:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error {
    @synchronized(self) { if (!AQDiagnosticPending) AQDiagnosticPending = [NSMutableDictionary new]; [AQDiagnosticPending setObject:pending forKey:key]; }
    return YES;
}
+ (NSData *)pendingForKey:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error {
    @synchronized(self) { return [[[AQDiagnosticPending objectForKey:key] retain] autorelease]; }
}
+ (BOOL)removePendingForKey:(NSData *)key owner:(AQGSAProtocol *)owner error:(NSError **)error {
    @synchronized(self) { [AQDiagnosticPending removeObjectForKey:key]; }
    return YES;
}
@end
#else
#include "aquatransport_anisette_client.inc"
#endif

/* One provider: the Mac's native AOSKit/CoreADI state. */
static NSDictionary *aq_anisette(AQGSAProtocol *owner, NSError **error) {
    if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    @synchronized([AQGSAProtocol class]) {
        NSString *device = nil;
        @try {
            NSDictionary *d = aq_dict([AQNativeAnisette headersForOwner:owner error:error]);
            /* The helper owns both provisioning and identity. Require them
             * together instead of guessing the identity of an older helper. */
            device = aq_device_field([d objectForKey:@"device"]);
            NSString *machine = aq_device_field([d objectForKey:@"X-Apple-MD-M"]);
            NSString *oneTime = aq_device_field([d objectForKey:@"X-Apple-MD"]);
            NSString *routing = aq_adi_routing([d objectForKey:@"X-Apple-I-MD-RINFO"]);
            if (!machine || !oneTime || !routing) {
                if (!*error) *error = aq_error(12, @"Local Anisette returned no usable device authentication data."); return nil;
            }
            if (!device) {
                if (!*error) *error = aq_error(13, @"Local device authentication returned no usable device identity. Update the helper and restart.");
                return nil;
            }
            [headers setObject:machine forKey:@"X-Apple-I-MD-M"];
            [headers setObject:oneTime forKey:@"X-Apple-I-MD"];
            [headers setObject:routing forKey:@"X-Apple-I-MD-RINFO"];
        } @catch (NSException *exception) {
            *error = aq_error(11, @"Local Anisette failed inside AOSKit."); return nil;
        }
        [headers setObject:device forKey:@"X-Mme-Device-Id"];
        [headers setObject:aq_base64([device dataUsingEncoding:NSUTF8StringEncoding]) forKey:@"X-Apple-I-MD-LU"];
    }
    NSString *clientInfo = aq_client_info();
    if (!clientInfo || !aq_akd_user_agent()) { *error = aq_error(13, @"Local Anisette is unavailable: this Mac has no usable model or system version."); return nil; }
    [headers setObject:clientInfo forKey:@"X-MMe-Client-Info"];
    NSDateFormatter *date = [[[NSDateFormatter alloc] init] autorelease];
    [date setLocale:[[[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"] autorelease]];
    [date setTimeZone:[NSTimeZone timeZoneForSecondsFromGMT:0]];
    [date setDateFormat:@"yyyy-MM-dd'T'HH:mm:ss'Z'"];
    [headers setObject:[date stringFromDate:[NSDate date]] forKey:@"X-Apple-I-Client-Time"];
    [headers setObject:[[NSTimeZone localTimeZone] name] forKey:@"X-Apple-I-TimeZone"];
    [headers setObject:[[NSLocale currentLocale] localeIdentifier] forKey:@"X-Apple-Locale"];
    return headers;
}

static NSMutableURLRequest *aq_apple_request(NSString *url, NSDictionary *headers) {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    [r setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
    [r setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
    [r setValue:aq_akd_user_agent() forHTTPHeaderField:@"User-Agent"];
    [r setValue:aq_client_info() forHTTPHeaderField:@"X-Mme-Client-Info"];
    for (NSString *k in headers) [r setValue:[headers objectForKey:k] forHTTPHeaderField:k];
    return r;
}
static BOOL aq_gsa_url(NSString *value) {
    NSURL *url = aq_string(value) ? [NSURL URLWithString:value] : nil;
    return [[[url scheme] lowercaseString] isEqual:@"https"] && [[[url host] lowercaseString] isEqual:@"gsa.apple.com"] &&
        (![url port] || [[url port] intValue] == 443) && ![url user] && ![url password] && ![url query] && ![url fragment] &&
        [[url path] hasPrefix:@"/grandslam/"];
}
static NSString *aq_response_header(NSHTTPURLResponse *response, NSString *wanted) {
    for (id key in [response allHeaderFields])
        if ([key isKindOfClass:[NSString class]] && [(NSString *)key caseInsensitiveCompare:wanted] == NSOrderedSame)
            return aq_string([[response allHeaderFields] objectForKey:key]);
    return nil;
}
static BOOL aq_resynchronize(AQGSAProtocol *owner, NSDictionary *status, NSHTTPURLResponse *response,
                             NSDictionary *headers, NSError **error) {
    NSString *encoded = aq_string([status objectForKey:@"X-Apple-I-MD-DATA"]);
    if (!encoded) encoded = aq_response_header(response, @"X-Apple-I-MD-DATA");
    NSData *server = aq_unbase64(encoded);
    if (!server) { *error = aq_error(28, @"Apple requested device resynchronization without valid synchronization data."); return NO; }
    NSDictionary *native = aq_dict([AQNativeAnisette synchronizeServerData:server owner:owner error:error]);
    NSData *mid = aq_data([native objectForKey:@"mid"]), *srm = aq_data([native objectForKey:@"srm"]);
    if (!mid || !srm || ![mid length] || ![srm length] || [mid length] > 16384 || [srm length] > 16384) {
        if (!*error) *error = aq_error(29, @"Native device resynchronization returned no usable response."); return NO;
    }
    NSMutableDictionary *identity = [NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"X-Mme-Device-Id", @"X-Apple-I-MD-LU", @"X-MMe-Client-Info",
        @"X-Apple-I-Client-Time", nil]) {
        NSString *value = aq_device_field([headers objectForKey:key]);
        if (value) [identity setObject:value forKey:key];
    }
    if (![identity objectForKey:@"X-Mme-Device-Id"] || ![identity objectForKey:@"X-Apple-I-MD-LU"]) {
        *error = aq_error(28, @"Local device identity is incomplete during resynchronization."); return NO;
    }
    [identity setObject:AQClientAppName forKey:@"X-Apple-Client-App-Name"];
    NSMutableURLRequest *lookup = aq_apple_request(@"https://gsa.apple.com/grandslam/GsService2/lookup", identity);
    [lookup setValue:@"*/*" forHTTPHeaderField:@"Accept"];
    NSHTTPURLResponse *wire = nil; NSData *data = aq_send(owner, lookup, &wire, error);
    NSDictionary *urls = data && [wire statusCode] == 200 ? aq_dict([aq_plist(data) objectForKey:@"urls"]) : nil;
    NSString *syncURL = aq_string([urls objectForKey:@"midSyncMachine"]);
    if (!aq_gsa_url(syncURL)) { if (!*error) *error = aq_error(28, @"Apple returned an invalid device synchronization URL."); return NO; }
    NSString *routing = aq_adi_routing([headers objectForKey:@"X-Apple-I-MD-RINFO"]);
    if (!routing) { *error = aq_error(28, @"Local device routing is unavailable during resynchronization."); return NO; }
    errno = 0; unsigned long long route = strtoull([routing UTF8String], NULL, 10);
    if (!route || errno == ERANGE) { *error = aq_error(28, @"Local device routing is invalid during resynchronization."); return NO; }
    NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:aq_base64(srm), @"srm", aq_base64(mid), @"X-Apple-I-MD-M",
        [NSNumber numberWithUnsignedLongLong:route], @"X-Apple-I-MD-RINFO", nil];
    NSDictionary *outer = [NSDictionary dictionaryWithObjectsAndKeys:[NSDictionary dictionary], @"Header", request, @"Request", nil];
    NSMutableURLRequest *sync = aq_apple_request(syncURL, identity);
    [sync setValue:@"*/*" forHTTPHeaderField:@"Accept"];
    [sync setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
    [sync setHTTPMethod:@"POST"]; [sync setHTTPBody:aq_encode(outer)];
    data = aq_send(owner, sync, &wire, error);
    NSDictionary *reply = data ? aq_dict([aq_plist(data) objectForKey:@"Response"]) : nil;
    NSDictionary *verdict = aq_dict([reply objectForKey:@"Status"]); id ec = [verdict objectForKey:@"ec"];
    if (!data || [wire statusCode] != 200 || ![ec isKindOfClass:[NSNumber class]] || [ec integerValue] != 0) {
        if (!*error) *error = aq_error(29, @"Apple rejected device resynchronization."); return NO;
    }
    id newValue = [reply objectForKey:@"X-Apple-I-MD-RINFO"];
    if (newValue) {
        NSString *newRouting = aq_adi_routing(newValue);
        if (!newRouting || ![AQNativeAnisette storeRouting:newRouting owner:owner error:error]) {
            if (!*error) *error = aq_error(29, @"Could not save Apple's updated device routing."); return NO;
        }
    }
    syslog(LOG_NOTICE, "AquaTransport GrandSlam device resynchronization succeeded (adapter 12)");
    return YES;
}
static NSTimeInterval aq_otp_boundary_delay(NSTimeInterval now) {
    double position = fmod(now, 30.0);
    if (position < 0) position += 30.0;
    return 30.5 - position;
}
static NSDictionary *aq_anisette_after_sync(AQGSAProtocol *owner, NSDictionary *previous, NSError **error) {
    NSDictionary *fresh = aq_anisette(owner, error);
    if (!fresh) return nil;
    if (![[fresh objectForKey:@"X-Mme-Device-Id"] isEqual:[previous objectForKey:@"X-Mme-Device-Id"]]) {
        *error = aq_error(49, @"Device identity changed during synchronization. Restart sign-in."); return nil;
    }
    NSString *oldOTP = aq_device_field([previous objectForKey:@"X-Apple-I-MD"]);
    NSString *newOTP = aq_device_field([fresh objectForKey:@"X-Apple-I-MD"]);
    if (!oldOTP || !newOTP) { *error = aq_error(29, @"Device resynchronization returned no usable one-time code."); return nil; }
    if (![oldOTP isEqual:newOTP]) {
        NSMutableDictionary *result = [[fresh mutableCopy] autorelease];
        NSString *requestUUID = aq_device_field([previous objectForKey:@"X-Apple-I-Request-UUID"]);
        if (requestUUID) [result setObject:requestUUID forKey:@"X-Apple-I-Request-UUID"];
        syslog(LOG_NOTICE, "AquaTransport GrandSlam device OTP advanced immediately after resynchronization (adapter 12)");
        return result;
    }
    /* Mavericks CoreADI returns the same OTP throughout a 30-second window.
     * Reusing the OTP which caused a 434 makes Apple issue another 434 even
     * after midSyncMachine accepted the repair. Wait only to the next window. */
    NSTimeInterval delay = aq_otp_boundary_delay([[NSDate date] timeIntervalSince1970]);
    syslog(LOG_NOTICE, "AquaTransport GrandSlam resynchronization waiting %.1f seconds for a new device OTP (adapter 12)", delay);
    NSDate *until = [NSDate dateWithTimeIntervalSinceNow:delay];
    while (![owner isStopped] && [until timeIntervalSinceNow] > 0)
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:
            [NSDate dateWithTimeIntervalSinceNow:MIN(0.05, [until timeIntervalSinceNow])]];
    if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
    fresh = aq_anisette(owner, error); if (!fresh) return nil;
    if (![[fresh objectForKey:@"X-Mme-Device-Id"] isEqual:[previous objectForKey:@"X-Mme-Device-Id"]]) {
        *error = aq_error(49, @"Device identity changed during synchronization. Restart sign-in."); return nil;
    }
    newOTP = aq_device_field([fresh objectForKey:@"X-Apple-I-MD"]);
    if (!newOTP || [oldOTP isEqual:newOTP]) {
        *error = aq_error(29, @"Device one-time code did not advance after resynchronization."); return nil;
    }
    NSMutableDictionary *result = [[fresh mutableCopy] autorelease];
    NSString *requestUUID = aq_device_field([previous objectForKey:@"X-Apple-I-Request-UUID"]);
    if (requestUUID) [result setObject:requestUUID forKey:@"X-Apple-I-Request-UUID"];
    syslog(LOG_NOTICE, "AquaTransport GrandSlam device OTP advanced after resynchronization wait (adapter 12)");
    return result;
}
static NSDictionary *aq_exchange(AQGSAProtocol *owner, NSMutableDictionary *payload, NSDictionary **headers, NSError **error) {
    for (int attempt = 0; attempt < 2; attempt++) {
        NSDictionary *active = *headers;
        NSMutableDictionary *cpd = [[active mutableCopy] autorelease];
        [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"bootstrap"];
        [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"icscrec"];
        [cpd setObject:[NSNumber numberWithBool:NO] forKey:@"pbe"];
        [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"prkgen"];
        [cpd setObject:@"iCloud" forKey:@"svct"];
        [cpd setObject:@"en_US" forKey:@"loc"];
        [cpd setObject:AQClientAppName forKey:@"capp"];
        [payload setObject:cpd forKey:@"cpd"];
        NSDictionary *outer = [NSDictionary dictionaryWithObjectsAndKeys:
            [NSDictionary dictionaryWithObject:@"1.0.1" forKey:@"Version"], @"Header", payload, @"Request", nil];
        /* One request profile: OTP in cpd, machine identity in the envelope,
         * application name in both. */
        NSMutableDictionary *httpHeaders = [NSMutableDictionary dictionary];
        for (NSString *k in @[@"X-Apple-I-MD-M", @"X-Mme-Device-Id", @"X-MMe-Client-Info"])
            if ([active objectForKey:k]) [httpHeaders setObject:[active objectForKey:k] forKey:k];
        [httpHeaders setObject:AQClientAppName forKey:@"X-Apple-Client-App-Name"];
        NSMutableURLRequest *req = aq_apple_request(@"https://gsa.apple.com/grandslam/GsService2", httpHeaders);
        [req setValue:@"*/*" forHTTPHeaderField:@"Accept"];
        [req setHTTPMethod:@"POST"]; [req setHTTPBody:aq_encode(outer)];
        NSHTTPURLResponse *r = nil; NSData *data = aq_send(owner, req, &r, error);
        if (!data) return nil;
        NSDictionary *result = aq_dict([aq_plist(data) objectForKey:@"Response"]);
        NSDictionary *replyStatus = aq_dict([result objectForKey:@"Status"]);
        id ec = [replyStatus objectForKey:@"ec"], hsc = [replyStatus objectForKey:@"hsc"];
        if ([r statusCode] == 200 && result && replyStatus && [ec isKindOfClass:[NSNumber class]] && [ec integerValue] == 0) return result;
        if (!attempt && [r statusCode] == 200 && [ec isKindOfClass:[NSNumber class]] && [ec integerValue] == -22421 &&
            [hsc isKindOfClass:[NSNumber class]] && [hsc integerValue] == 434) {
            syslog(LOG_NOTICE, "AquaTransport GrandSlam requested device resynchronization (adapter 12)");
            if (!aq_resynchronize(owner, replyStatus, r, active, error)) return nil;
            NSDictionary *fresh = aq_anisette_after_sync(owner, active, error); if (!fresh) return nil;
            *headers = fresh; continue;
        }
        syslog(LOG_NOTICE, "AquaTransport GrandSlam %s failed (HTTP %ld, hsc %ld, ec %ld)",
            [[payload objectForKey:@"o"] isEqual:@"init"] ? "init" : "complete", (long)[r statusCode],
            [hsc isKindOfClass:[NSNumber class]] ? (long)[hsc integerValue] : -1L,
            [ec isKindOfClass:[NSNumber class]] ? (long)[ec integerValue] : -1L);
#ifdef AQ_GSA_EXCHANGE_FAILURE
        /* Optional diagnostic for the standalone Safari helper. Not compiled
         * into the system sign-in adapter; it cannot change the exchange. */
        AQ_GSA_EXCHANGE_FAILURE(r, replyStatus);
#endif
        *error = aq_error(20, @"Apple rejected the GrandSlam exchange."); return nil;
    }
    return nil;
}
static NSDictionary *aq_decrypt(NSData *encrypted, unsigned char key[32]) {
    if (![encrypted length] || [encrypted length] > 1024*1024 || [encrypted length]%16) return nil;
    unsigned char aes[32], iv[32]; unsigned int len;
    if (!HMAC(EVP_sha256(), key, 32, (unsigned char *)"extra data key:", strlen("extra data key:"), aes, &len) ||
        !HMAC(EVP_sha256(), key, 32, (unsigned char *)"extra data iv:", strlen("extra data iv:"), iv, &len)) {
        OPENSSL_cleanse(aes, sizeof aes); OPENSSL_cleanse(iv, sizeof iv); return nil;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    NSMutableData *plain = [NSMutableData dataWithLength:[encrypted length]+16];
    int a = 0, b = 0;
    int ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes, iv) &&
        EVP_DecryptUpdate(ctx, [plain mutableBytes], &a, [encrypted bytes], (int)[encrypted length]) &&
        EVP_DecryptFinal_ex(ctx, (unsigned char *)[plain mutableBytes]+a, &b);
    EVP_CIPHER_CTX_free(ctx); OPENSSL_cleanse(aes, sizeof aes); OPENSSL_cleanse(iv, sizeof iv);
    NSDictionary *result = nil;
    if (ok) {
        [plain setLength:a+b]; result = aq_plist(plain);
        if (!result) {
            NSMutableData *wrapped = [NSMutableData dataWithData:[@"<plist version=\"1.0\">" dataUsingEncoding:NSUTF8StringEncoding]];
            [wrapped appendData:plain]; [wrapped appendData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]];
            result = aq_detached_plist(aq_plist(wrapped));
            OPENSSL_cleanse([wrapped mutableBytes], [wrapped length]);
        }
        result = aq_detached_plist(result);
    }
    OPENSSL_cleanse([plain mutableBytes], [plain length]);
    return result;
}

static NSString *aq_verification_client_info(void) {
    NSString *client = aq_client_info();
    if (!client) return nil;
    NSRange application = [client rangeOfString:@" <" options:NSBackwardsSearch];
    if (application.location == NSNotFound) return nil;
    return [[client substringToIndex:application.location] stringByAppendingString:
        @" <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"];
}

static NSString *aq_pet_from_header(id value) {
    NSString *encoded = aq_device_field(value);
    if (!encoded) return nil;
    NSData *decoded = aq_unbase64(encoded);
    /* Reject malformed/noncanonical base64 and credentials for another service. */
    if (!decoded || ![aq_base64(decoded) isEqual:encoded]) return nil;
    NSString *envelope = [[[NSString alloc] initWithData:decoded encoding:NSUTF8StringEncoding] autorelease];
    NSString *prefix = @"com.apple.gs.idms.pet:";
    if (![envelope hasPrefix:prefix]) return nil;
    return aq_device_field([envelope substringFromIndex:[prefix length]]);
}

static BOOL aq_second_factor(AQGSAProtocol *owner, NSString *identity, NSString *device, NSString *code, NSString **pet, NSError **error) {
    if (pet) *pet = nil;
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return NO;
    if (!device || ![[headers objectForKey:@"X-Mme-Device-Id"] isEqual:device]) {
        *error = aq_error(49, @"Device identity changed during verification. Restart sign-in."); return NO;
    }
    NSMutableURLRequest *req = aq_apple_request(code ? @"https://gsa.apple.com/grandslam/GsService2/validate" :
                                                        @"https://gsa.apple.com/auth/verify/trusteddevice", headers);
    [req setValue:identity forHTTPHeaderField:@"X-Apple-Identity-Token"];
    [req setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
    [req setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
    NSString *clientInfo = aq_verification_client_info();
    if (!clientInfo) { *error = aq_error(13, @"Could not construct the verification client identity."); return NO; }
    [req setValue:clientInfo forHTTPHeaderField:@"X-MMe-Client-Info"];
    if (code) [req setValue:code forHTTPHeaderField:@"security-code"];
    NSHTTPURLResponse *r = nil;
    NSData *d = aq_send(owner, req, &r, error);
    if (!d) return NO;
    NSDictionary *body = aq_plist(d);
    /* /validate uses a top-level ec, unlike the SRP Response.Status envelope. */
    NSDictionary *status = [body objectForKey:@"ec"] ? body : aq_dict([body objectForKey:@"Status"]);
    id ec = [status objectForKey:@"ec"];
    BOOL numeric = [ec isKindOfClass:[NSNumber class]];
    syslog(LOG_NOTICE, "AquaTransport verification %s response (HTTP %ld, ec %ld, recognized=%d)",
        code ? "validation" : "notification", (long)[r statusCode], numeric ? (long)[ec integerValue] : LONG_MIN, numeric);
    if ([r statusCode] != 200 || (code && !numeric) || (ec && (!numeric || ![ec isEqualToNumber:@0]))) {
        *error = aq_error(21, @"Apple rejected the verification request."); return NO;
    }
    if (code) {
        id envelope = aq_response_header(r, @"X-Apple-PE-Token");
        NSString *token = aq_pet_from_header(envelope);
        syslog(LOG_NOTICE, "AquaTransport verification token (present=%d, valid=%d, adapter 18)", envelope != nil, token != nil);
        if (!token) {
            *error = aq_error(47, envelope ? @"Apple returned a malformed iCloud password-equivalent token." :
                @"Apple accepted verification without returning an iCloud password-equivalent token.");
            return NO;
        }
        if (pet) *pet = token;
    }
    return YES;
}

static NSData *aq_pending_key(NSString *account, NSURLRequest *request, BOOL ids) {
    NSArray *scope = ids ? [NSArray arrayWithObjects:@"imessage", [[request URL] absoluteString] ?: @"",
        [request valueForHTTPHeaderField:@"x-ds-client-id"] ?: @"",
        [request valueForHTTPHeaderField:@"x-protocol-version"] ?: @"", nil] :
        [NSArray arrayWithObject:@"icloud"];
    NSData *input = aq_encode([NSArray arrayWithObjects:scope, account, nil]);
    if (![input length]) return nil;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256([input bytes], [input length], digest);
    return [NSData dataWithBytes:digest length:sizeof digest];
}
/* identityservicesd signs in separately for each IDS service, so one sign-in in
 * Messages arrives here several times within seconds. */
#define AQ_PENDING_REPEAT_INTERVAL 30.0
static NSError *aq_code_required(void) {
    return aq_error(401, @"Enter the six-digit verification code, either by itself or immediately after your password.");
}
static BOOL aq_pending_valid(NSDictionary *pending) {
    NSString *identity = aq_string([pending objectForKey:@"identity"]);
    NSString *device = aq_device_field([pending objectForKey:@"device"]);
    NSString *adsid = aq_string([pending objectForKey:@"adsid"]);
    NSString *account = aq_account_identifier([pending objectForKey:@"DsPrsId"]);
    NSNumber *passwordLength = [pending objectForKey:@"passwordLength"];
    NSDate *expires = [pending objectForKey:@"expires"];
    return identity && [identity length] <= 65536 && device && adsid && account &&
        [passwordLength isKindOfClass:[NSNumber class]] && [passwordLength unsignedLongLongValue] <= 1024*1024 &&
        [expires isKindOfClass:[NSDate class]] && [expires timeIntervalSinceNow] > 0 &&
        [expires timeIntervalSinceNow] <= AQ_PENDING_LIFETIME + 5;
}
static NSDictionary *aq_pending_load(AQGSAProtocol *owner, NSData *key, NSError **error) {
    NSData *encoded = [AQNativeAnisette pendingForKey:key owner:owner error:error];
    if (!encoded) return nil;
    NSDictionary *pending = aq_plist(encoded);
    if (!aq_pending_valid(pending)) {
        NSError *ignored = nil;
        [AQNativeAnisette removePendingForKey:key owner:owner error:&ignored];
        *error = aq_error(48, @"The saved verification session was invalid or expired. Restart sign-in.");
        return nil;
    }
    syslog(LOG_NOTICE, "AquaTransport restored a pending verification session across an authentication process restart (adapter 19)");
    return pending;
}
static BOOL aq_pending_store(AQGSAProtocol *owner, NSData *key, NSDictionary *pending, NSError **error) {
    NSData *encoded = aq_encode(pending);
    if (![encoded length] || [encoded length] > AQ_PENDING_MAX_PAYLOAD ||
        ![AQNativeAnisette storePending:encoded key:key owner:owner error:error]) {
        if (!*error) *error = aq_error(48, @"Could not retain the verification session for the next sign-in attempt.");
        return NO;
    }
    syslog(LOG_NOTICE, "AquaTransport retained a pending verification session for a replacement authentication process (adapter 19)");
    return YES;
}
static BOOL aq_pending_forget(AQGSAProtocol *owner, NSData *key, NSError **error) {
    NSError *removalError = nil;
    if ([AQNativeAnisette removePendingForKey:key owner:owner error:&removalError]) return YES;
    syslog(LOG_NOTICE, "AquaTransport could not remove an expired verification handoff (adapter 19)");
    if (!*error) *error = removalError ?: aq_error(48,
        @"Could not retire the saved verification session. Restart sign-in.");
    return NO;
}


static NSDictionary *aq_login(AQGSAProtocol *owner, NSString *user, NSString *password,
                              NSURLRequest *request, BOOL ids, NSError **error) {
    /* Runs on the serial worker queue. No passwords are retained between attempts.
     * The verified session lives briefly in the peer-authenticated local broker so
     * Mavericks may replace its authentication helper between password and code. */
    NSString *account = [user lowercaseString];
    NSData *pendingKey = aq_pending_key(account, request, ids);
    if (!pendingKey) { *error = aq_error(48, @"Could not identify the verification request."); return nil; }
    NSDictionary *pending = aq_pending_load(owner, pendingKey, error);
    if (*error) return nil;
    if (pending) {
        NSUInteger length = [password length];
        NSNumber *originalLength = [pending objectForKey:@"passwordLength"];
        /* A six-digit password must remain a password on a retry. */
        BOOL appended = originalLength && length > 6 && length-6 == [originalLength unsignedIntegerValue];
        BOOL codeOnly = length == 6 && [originalLength unsignedIntegerValue] != 6;
        NSString *code = appended ? [password substringFromIndex:length-6] : codeOnly ? password : nil;
        if (code && [code rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound) {
            NSString *pet = nil;
            if (!aq_second_factor(owner, [pending objectForKey:@"identity"], [pending objectForKey:@"device"], code, &pet, error)) return nil;
            NSMutableDictionary *session = [NSMutableDictionary dictionaryWithObject:
                [pending objectForKey:@"adsid"] forKey:@"adsid"];
            [session setObject:[pending objectForKey:@"DsPrsId"] forKey:@"DsPrsId"];
            [session setObject:@{@"com.apple.gs.idms.pet":@{@"token":pet}} forKey:@"t"];
            if (!aq_pending_forget(owner, pendingKey, error)) return nil;
            return session;
        }
        /* A prompt repeat of an IDS password asks for the code of the session
         * already waiting. Apple limits how often an account can sign in, and a
         * newer session would strand the code the user is about to type. */
        if (ids && originalLength && length == [originalLength unsignedIntegerValue] &&
            AQ_PENDING_LIFETIME - [[pending objectForKey:@"expires"] timeIntervalSinceNow] < AQ_PENDING_REPEAT_INTERVAL) {
            syslog(LOG_NOTICE, "AquaTransport iMessage repeated its password while a verification session waits for a code (adapter 20)");
            *error = aq_code_required(); return nil;
        }
        /* Any other input starts a fresh exchange. */
    }
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return nil;
    NSString *requestUUID = aq_request_uuid();
    if (!requestUUID) { *error = aq_error(22, @"Could not create a GrandSlam request identifier."); return nil; }
    NSMutableDictionary *attemptHeaders = [[headers mutableCopy] autorelease];
    [attemptHeaders setObject:requestUUID forKey:@"X-Apple-I-Request-UUID"];
    headers = attemptHeaders;
    unsigned char A[256], M[32], key[32] = {0};
    aq_srp *srp = aq_srp_new(A);
    if (!srp) { *error = aq_error(22, @"Could not initialize SRP."); return nil; }
    NSDictionary *spd = nil;
    @try {
        NSMutableDictionary *init = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSData dataWithBytes:A length:sizeof A], @"A2k", [NSArray arrayWithObjects:@"s2k", @"s2k_fo", nil], @"ps", user, @"u", @"init", @"o", nil];
        NSDictionary *challenge = aq_exchange(owner, init, &headers, error);
        if (!challenge) return nil;
        NSData *salt = aq_data([challenge objectForKey:@"s"]), *B = aq_data([challenge objectForKey:@"B"]);
        NSString *protocol = aq_string([challenge objectForKey:@"sp"]), *continuation = aq_string([challenge objectForKey:@"c"]);
        id iterations = [challenge objectForKey:@"i"];
        NSData *pw = [password dataUsingEncoding:NSUTF8StringEncoding];
        if (![iterations isKindOfClass:[NSNumber class]] || [iterations longLongValue] < 1 || [iterations longLongValue] > 1000000 ||
            !continuation || !aq_srp_challenge(srp, [user UTF8String], [pw bytes], [pw length], [protocol UTF8String],
                [salt bytes], [salt length], [iterations unsignedIntValue], [B bytes], [B length], M)) {
            *error = aq_error(23, @"Invalid GrandSlam SRP challenge."); return nil;
        }
        NSMutableDictionary *complete = [NSMutableDictionary dictionaryWithObjectsAndKeys:continuation, @"c",
            [NSData dataWithBytes:M length:sizeof M], @"M1", user, @"u", @"complete", @"o", nil];
        syslog(LOG_NOTICE, "AquaTransport GrandSlam challenge accepted (%s); sending iCloud proof (adapter 5)",
            [protocol isEqual:@"s2k_fo"] ? "s2k_fo" : "s2k");
        NSDictionary *reply = aq_exchange(owner, complete, &headers, error);
        if (!reply) return nil;
        /* Apple's answer supersedes the waiting session. Until it arrives the
         * session stays, so a refused or unreachable sign-in leaves its code usable. */
        if (pending && !aq_pending_forget(owner, pendingKey, error)) return nil;
        NSData *M2 = aq_data([reply objectForKey:@"M2"]);
        if (!aq_srp_verify(srp, [M2 bytes], [M2 length], key)) {
            *error = aq_error(24, @"GrandSlam server proof did not verify."); return nil;
        }
        spd = aq_decrypt(aq_data([reply objectForKey:@"spd"]), key);
        if (!spd) { *error = aq_error(25, @"Invalid encrypted GrandSlam session data."); return nil; }
        NSDictionary *status = aq_dict([reply objectForKey:@"Status"]);
        /* Normalize the verification hint from either response location. */
        NSString *secondary = aq_string([spd objectForKey:@"au"]);
        if (!secondary) secondary = aq_string([status objectForKey:@"au"]);
        NSInteger hsc = [[status objectForKey:@"hsc"] integerValue];
        /* hsc 409 is itself the authenticated indication that verification is
         * required. Apple's current response can omit au or use a new method
         * name, so do not discard a valid session based on that hint alone. */
        if (hsc == 409 || [secondary isEqual:@"trustedDeviceSecondaryAuth"]) {
            const char *method = !secondary ? "absent" :
                [secondary isEqual:@"trustedDeviceSecondaryAuth"] ? "trusted-device" : "other";
            syslog(LOG_NOTICE, "AquaTransport GrandSlam verification required (method=%s, hsc=%ld, hint=%s, adapter 18)", method, (long)hsc,
                aq_string([spd objectForKey:@"au"]) ? "session" : secondary ? "status" : "absent");
            NSString *dsid = aq_string([spd objectForKey:@"adsid"]), *account = aq_account_identifier([spd objectForKey:@"DsPrsId"]);
            NSString *token = aq_string([spd objectForKey:@"GsIdmsToken"]);
            if (!dsid || !account || !token) { *error = aq_error(26, @"Missing verification session."); return nil; }
            NSString *identity = aq_base64([[NSString stringWithFormat:@"%@:%@", dsid, token] dataUsingEncoding:NSUTF8StringEncoding]);
            /* Request the normal approval prompt for every authenticated 409.
             * au is only a server hint and must not suppress notification. */
            NSError *notificationError = nil;
            if (!aq_second_factor(owner, identity, [headers objectForKey:@"X-Mme-Device-Id"], nil, NULL, &notificationError))
                syslog(LOG_NOTICE, "AquaTransport could not request an automatic trusted-device prompt; manual verification code remains available (adapter 14)");
            if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
            NSDictionary *pendingSession = [NSDictionary dictionaryWithObjectsAndKeys:identity, @"identity",
                [headers objectForKey:@"X-Mme-Device-Id"], @"device",
                dsid, @"adsid",
                account, @"DsPrsId",
                [NSNumber numberWithUnsignedInteger:[password length]], @"passwordLength",
                [NSDate dateWithTimeIntervalSinceNow:AQ_PENDING_LIFETIME], @"expires", nil];
            if (!aq_pending_store(owner, pendingKey, pendingSession, error)) return nil;
            *error = aq_code_required(); return nil;
        }
        if (secondary || hsc != 200) {
            *error = aq_error(27, @"This account requires an unsupported verification method (such as SMS)."); return nil;
        }
    } @finally { aq_srp_free(srp); OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(M, sizeof M); }
    return spd;
}

static NSDictionary *aq_result(NSHTTPURLResponse *response, NSData *data) {
    return [NSDictionary dictionaryWithObjectsAndKeys:response, @"response", data, @"data", nil];
}

/* Serial authentication queue only. Preserve one successful IDS reply briefly
 * for an identical retry after the one-time verification input was consumed.
 * A random per-record HMAC key avoids retaining the request/password itself. */
static NSDictionary *AQIDSRetryResult;
static unsigned char AQIDSRetryKey[32], AQIDSRetryTag[32];
static NSTimeInterval AQIDSRetryDeadline;

static void aq_ids_retry_clear(void) {
    [AQIDSRetryResult release]; AQIDSRetryResult = nil;
    AQIDSRetryDeadline = 0;
    OPENSSL_cleanse(AQIDSRetryKey, sizeof AQIDSRetryKey);
    OPENSSL_cleanse(AQIDSRetryTag, sizeof AQIDSRetryTag);
}

static BOOL aq_ids_retry_tag(NSURLRequest *request, NSDictionary *body, unsigned char tag[32]) {
    if (!body || !aq_ids_url([request URL])) return NO;
    NSData *encoded = aq_encode(@[body, [[request URL] absoluteString],
        [request valueForHTTPHeaderField:@"x-ds-client-id"] ?: @"",
        [request valueForHTTPHeaderField:@"x-protocol-version"] ?: @""]);
    unsigned int length = 0;
    return [encoded length] && HMAC(EVP_sha256(), AQIDSRetryKey, sizeof AQIDSRetryKey,
        [encoded bytes], [encoded length], tag, &length) && length == 32;
}

static NSDictionary *aq_ids_retry_lookup(NSURLRequest *request, NSDictionary *body, NSTimeInterval now) {
    if (!AQIDSRetryResult) return nil;
    if (now >= AQIDSRetryDeadline) { aq_ids_retry_clear(); return nil; }
    unsigned char tag[32];
    BOOL match = aq_ids_retry_tag(request, body, tag) && !CRYPTO_memcmp(tag, AQIDSRetryTag, sizeof tag);
    OPENSSL_cleanse(tag, sizeof tag);
    if (!match) { aq_ids_retry_clear(); return nil; }
    return [[AQIDSRetryResult retain] autorelease];
}

static void aq_ids_retry_remember(NSURLRequest *request, NSDictionary *body, NSDictionary *result, NSTimeInterval now) {
    aq_ids_retry_clear();
    if (RAND_bytes(AQIDSRetryKey, sizeof AQIDSRetryKey) != 1 || !aq_ids_retry_tag(request, body, AQIDSRetryTag)) {
        aq_ids_retry_clear(); return;
    }
    AQIDSRetryResult = [result retain];
    AQIDSRetryDeadline = now + 60;
}

static NSDictionary *aq_bridge(AQGSAProtocol *owner, NSURLRequest *original, NSError **error) {
    NSDictionary *idsBody = aq_ids_url([original URL]) ? aq_request_plist(original) : nil;
    NSString *idsUser = aq_string([idsBody objectForKey:@"username"]);
    NSString *idsPassword = aq_string([idsBody objectForKey:@"password"]);
    NSArray *credentials = aq_ids_url([original URL]) ?
        (idsUser && idsPassword ? [NSArray arrayWithObjects:idsUser, idsPassword, nil] : nil) : aq_credentials(original);
    if (!credentials) { *error = aq_error(30, @"Unsupported iCloud credential format."); return nil; }
    if (idsBody) {
        NSDictionary *repeated = aq_ids_retry_lookup(original, idsBody, [[NSProcessInfo processInfo] systemUptime]);
        if (repeated) {
            syslog(LOG_NOTICE, "AquaTransport iMessage repeated authentication reused its completed delegate response (adapter 15)");
            return repeated;
        }
    }
    if (aq_settings_request(original, credentials)) {
        NSDictionary *headers = aq_anisette(owner, error);
        if (!headers) return nil;
        NSMutableURLRequest *req = [[original mutableCopy] autorelease];
        for (NSString *k in headers) [req setValue:[headers objectForKey:k] forHTTPHeaderField:k];
        NSHTTPURLResponse *response = nil;
        NSData *data = aq_send(owner, req, &response, error);
        if (data) syslog(LOG_NOTICE, "AquaTransport iCloud account refresh completed (HTTP %ld, adapter 11)", (long)[response statusCode]);
        return data ? aq_result(response, data) : nil;
    }
    /* Account lookup ignores case, but M1 hashes the username bytes. Use the
     * same canonical spelling in init, the proof, complete and token exchange.
     * The password remains byte-for-byte as submitted. */
    NSString *submittedUser = [credentials objectAtIndex:0];
    NSString *user = [submittedUser lowercaseString];
    syslog(LOG_NOTICE, "AquaTransport iCloud credentials decoded (adapter 18, source %s, account case normalized %s)",
        [[[original valueForHTTPHeaderField:@"Authorization"] lowercaseString] hasPrefix:@"basic "] ? "Basic" : "plist",
        [submittedUser isEqual:user] ? "no" : "yes");
    NSDictionary *session = aq_login(owner, user, [credentials objectAtIndex:1], original, idsBody != nil, error);
    if (!session) return nil;
    NSString *pet = aq_string([aq_dict([aq_dict([session objectForKey:@"t"]) objectForKey:@"com.apple.gs.idms.pet"]) objectForKey:@"token"]);
    if (!pet) { *error = aq_error(31, @"Apple did not issue an iCloud password-equivalent token."); return nil; }
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return nil;
    NSHTTPURLResponse *response = nil;
    if (aq_ids_url([original URL])) {
        /* A PET is not an IDS profile token. Exchange it for the legacy Madrid
         * delegate, then translate only the authenticated service credentials.
         * This avoids the rate-limited profile password endpoint altogether. */
        NSMutableURLRequest *req = aq_apple_request(@"https://setup.icloud.com/setup/iosbuddy/loginDelegates", headers);
        [req setHTTPMethod:@"POST"];
        [req setValue:aq_basic(user, pet) forHTTPHeaderField:@"Authorization"];
        NSString *adsid = aq_string([session objectForKey:@"adsid"]);
        if (adsid) [req setValue:adsid forHTTPHeaderField:@"X-Apple-ADSID"];
        NSDictionary *body = [NSDictionary dictionaryWithObjectsAndKeys:
            user, @"apple-id", pet, @"password", [headers objectForKey:@"X-Mme-Device-Id"], @"client-id",
            [NSDictionary dictionaryWithObject:[NSDictionary dictionary] forKey:@"com.apple.madrid"], @"delegates", nil];
        [req setHTTPBody:aq_encode(body)];
        NSData *data = aq_send(owner, req, &response, error);
        if (!data) return nil;
        NSDictionary *reply = aq_plist(data);
        NSDictionary *delegate = aq_dict([aq_dict([reply objectForKey:@"delegates"]) objectForKey:@"com.apple.madrid"]);
        id status = [reply objectForKey:@"status"], delegateStatus = [delegate objectForKey:@"status"];
        syslog(LOG_NOTICE, "AquaTransport iMessage delegate authentication completed (HTTP %ld, status %ld, delegate status %ld, adapter 10)",
            (long)[response statusCode], [status isKindOfClass:[NSNumber class]] ? (long)[status integerValue] : -1L,
            [delegateStatus isKindOfClass:[NSNumber class]] ? (long)[delegateStatus integerValue] : -1L);
        NSDictionary *service = aq_dict([delegate objectForKey:@"service-data"]);
        NSString *profile = aq_string([service objectForKey:@"profile-id"]), *token = aq_string([service objectForKey:@"auth-token"]);
        if ([response statusCode] != 200 || ![status isKindOfClass:[NSNumber class]] || [status integerValue] != 0 ||
            ![delegateStatus isKindOfClass:[NSNumber class]] || [delegateStatus integerValue] != 0 || !profile || !token) {
            *error = aq_error(45, @"Apple did not issue iMessage service credentials."); return nil;
        }
        NSDictionary *result = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:0], @"status",
            profile, @"profile-id", token, @"auth-token", nil];
        NSDictionary *completed = aq_result(response, aq_encode(result));
        aq_ids_retry_remember(original, idsBody, completed, [[NSProcessInfo processInfo] systemUptime]);
        return completed;
    }
    if ([[[original URL] path] isEqual:@"/setup/iosbuddy/loginDelegates"]) {
        NSMutableDictionary *body = [[aq_plist([original HTTPBody]) mutableCopy] autorelease];
        if (!body) { *error = aq_error(32, @"Unsupported loginDelegates body."); return nil; }
        [body setObject:pet forKey:@"password"];
        NSString *dsid = aq_string([session objectForKey:@"adsid"]);
        if (dsid) [body setObject:dsid forKey:@"apple-id"];
        NSMutableURLRequest *req = [[original mutableCopy] autorelease];
        [req setHTTPBody:aq_encode(body)]; [req setValue:nil forHTTPHeaderField:@"Content-Length"];
        [req setValue:nil forHTTPHeaderField:@"Authorization"];
        for (NSString *k in headers) [req setValue:[headers objectForKey:k] forHTTPHeaderField:k];
        NSData *data = aq_send(owner, req, &response, error);
        return data ? aq_result(response, data) : nil;
    }
    CFStringRef escaped = CFURLCreateStringByAddingPercentEscapes(NULL, (CFStringRef)user, NULL,
        CFSTR("/?#%:@&=+"), kCFStringEncodingUTF8);
    NSString *url = [@"https://setup.icloud.com/setup/authenticate/" stringByAppendingString:(NSString *)escaped];
    CFRelease(escaped);
    NSMutableURLRequest *req = aq_apple_request(url, headers);
    [req setValue:aq_basic(user, pet) forHTTPHeaderField:@"Authorization"];
    NSData *auth = aq_send(owner, req, &response, error);
    if (!auth) return nil;
    if (![[[original URL] path] isEqual:@"/setup/login_or_create_account"] || [response statusCode] != 200)
        return aq_result(response, auth);
    NSDictionary *account = aq_plist(auth);
    NSString *dsid = aq_string([aq_dict([account objectForKey:@"appleAccountInfo"]) objectForKey:@"dsid"]);
    NSString *token = aq_string([aq_dict([account objectForKey:@"tokens"]) objectForKey:@"mmeAuthToken"]);
    if (!dsid || !token) { *error = aq_error(33, @"Apple did not return iCloud account credentials."); return nil; }
    req = aq_apple_request(@"https://setup.icloud.com/setup/get_account_settings", headers);
    [req setHTTPMethod:@"POST"]; [req setValue:aq_basic(dsid, token) forHTTPHeaderField:@"Authorization"];
    for (NSString *k in [NSArray arrayWithObjects:@"User-Agent", @"X-Mme-Client-Info", @"X-Mme-Country", @"X-Mme-Timezone", @"X-APNS-Token", @"Accept-Language", nil]) {
        NSString *v = [original valueForHTTPHeaderField:k]; if (v) [req setValue:v forHTTPHeaderField:k];
    }
    [req setValue:@"false" forHTTPHeaderField:@"X-Aos-Accept-Tos"];
    NSData *data = aq_send(owner, req, &response, error);
    return data ? aq_result(response, data) : nil;
}

@implementation AQGSAProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)req {
    if (tf_flag("disable-icloud-gsa") || [NSURLProtocol propertyForKey:AQHandled inRequest:req]) return NO;
    /* Claim malformed IDS bodies too, so a decoding error cannot fall back to
     * submitting the original password to Apple's legacy endpoint. */
    if (aq_ids_url([req URL])) return [[req HTTPMethod] isEqual:@"POST"];
    if ([req HTTPBodyStream] || !aq_setup_url([req URL])) return NO;
    NSArray *credentials = aq_credentials(req);
    return credentials && (aq_login_url([req URL]) || aq_settings_request(req, credentials));
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (void)startLoading {
    clientThread = [[NSThread currentThread] retain];
    NSInvocationOperation *op = [[NSInvocationOperation alloc] initWithTarget:self selector:@selector(work) object:nil];
    [AQQueue addOperation:op]; [op release];
}
- (BOOL)isStopped { @synchronized(self) { return stopped; } }
- (void)stopLoading { @synchronized(self) { stopped = YES; } }
- (void)dealloc { [clientThread release]; [super dealloc]; }
- (void)work {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    if (![self isStopped]) {
        NSError *error = nil; NSDictionary *result = nil;
        @try { result = aq_bridge(self, [self request], &error); }
        @catch (NSException *exception) { error = aq_error(40, @"Unexpected authentication response."); }
        if (!result) result = [NSDictionary dictionaryWithObject:error ?: aq_error(41, @"Authentication failed.") forKey:@"error"];
        if (![self isStopped]) [self performSelector:@selector(deliver:) onThread:clientThread withObject:result waitUntilDone:NO
                                              modes:[NSArray arrayWithObjects:NSDefaultRunLoopMode, NSRunLoopCommonModes, nil]];
    }
    [pool drain];
}
- (void)deliver:(NSDictionary *)result {
    @synchronized(self) {
        if (stopped) return;
        NSError *error = [result objectForKey:@"error"];
        if (error) {
            /* Diagnostics deliberately contain no URLs, account names, bodies or headers. */
            syslog(LOG_NOTICE, "AquaTransport iCloud %s failed (code %ld)",
                [[error domain] isEqual:AQErrorDomain] ? "authentication" : "transport", (long)[error code]);
            if (tf_debug()) tf_log("iCloud GSA failed (code %ld)", (long)[error code]);
            if ([[error domain] isEqual:AQErrorDomain] && [error code] == 401) {
                BOOL ids = aq_ids_url([[self request] URL]);
                NSHTTPURLResponse *r = [[[NSHTTPURLResponse alloc] initWithURL:[[self request] URL] statusCode:ids ? 200 : 401 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
                [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                /* Mavericks recognizes profile status 5000 as an authentication
                 * failure and allows the next password+code attempt. */
                if (ids && !stopped) [[self client] URLProtocol:self didLoadData:aq_encode(
                    [NSDictionary dictionaryWithObject:[NSNumber numberWithInt:5000] forKey:@"status"])];
                if (!stopped) [[self client] URLProtocolDidFinishLoading:self];
            } else [[self client] URLProtocol:self didFailWithError:error];
        } else {
            NSHTTPURLResponse *r = [result objectForKey:@"response"];
            /* Changed body/URL: never relay content-length, content-encoding, or cookies. */
            NSDictionary *h = [NSDictionary dictionaryWithObject:@"text/x-xml-plist" forKey:@"Content-Type"];
            NSHTTPURLResponse *mapped = [[[NSHTTPURLResponse alloc] initWithURL:[[self request] URL] statusCode:[r statusCode] HTTPVersion:@"HTTP/1.1" headerFields:h] autorelease];
            [[self client] URLProtocol:self didReceiveResponse:mapped cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            if (!stopped) [[self client] URLProtocol:self didLoadData:[result objectForKey:@"data"]];
            if (!stopped) [[self client] URLProtocolDidFinishLoading:self];
        }
        stopped = YES;
    }
}
@end

/* DAV keeps the native authentication challenge and streaming response paths.
 * Only device headers are supplied here; passwords and service tokens stay with
 * CFNetwork/AOSKit. Each redirected request must pass the host check anew. */
static BOOL aq_dav_url(NSURL *url) {
    if (![[[url scheme] lowercaseString] isEqual:@"https"] || [url password]) return NO;
    NSString *host = [[url host] lowercaseString];
    NSInteger port = [[url port] integerValue];
    NSInteger legacy = [host hasSuffix:@"caldav.icloud.com"] ? 8443 : 8843;
    if ([url port] && port != 443 && port != legacy) return NO;
    if (!host) return NO;
    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:
        @"^(p[0-9]+-)?(caldav|contacts)\\.icloud\\.com$" options:0 error:NULL];
    return [pattern numberOfMatchesInString:host options:0 range:NSMakeRange(0,[host length])] == 1;
}
static NSURL *aq_dav_transport_url(NSURL *url) {
    if (!aq_dav_url(url) || ![url port] || [[url port] integerValue] == 443) return url;
    /* Preserve the escaped username and resource path. The validated authority
     * contains only a DNS host, so its last colon introduces the legacy port. */
    NSString *absolute = [url absoluteString];
    NSUInteger start = [absolute rangeOfString:@"://"].location + 3;
    NSRange rest = NSMakeRange(start, [absolute length]-start);
    NSRange delimiter = [absolute rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/?#"] options:0 range:rest];
    NSUInteger end = delimiter.location == NSNotFound ? [absolute length] : delimiter.location;
    NSRange colon = [absolute rangeOfString:@":" options:NSBackwardsSearch range:NSMakeRange(start,end-start)];
    if (colon.location == NSNotFound) return url;
    return [NSURL URLWithString:[absolute stringByReplacingCharactersInRange:NSMakeRange(colon.location+1,end-colon.location-1) withString:@"443"]];
}
static NSArray *aq_device_header_names(void) {
    return [NSArray arrayWithObjects:@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU",
        @"X-Apple-I-MD-RINFO", @"X-Mme-Device-Id", @"X-Apple-I-SRL-NO", @"X-MMe-Client-Info",
        @"X-Apple-I-Client-Time", @"X-Apple-I-TimeZone", @"X-Apple-Locale", nil];
}
@interface AQDAVProtocol : NSURLProtocol <NSURLConnectionDelegate> {
    BOOL stopped;
    NSThread *clientThread;
    NSURLConnection *connection;
}
- (BOOL)isStopped;
- (void)prepare;
- (void)begin:(NSDictionary *)result;
@end
@implementation AQDAVProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)r {
    return !tf_flag("disable-icloud-gsa") && ![NSURLProtocol propertyForKey:AQHandled inRequest:r] && aq_dav_url([r URL]);
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (BOOL)isStopped { @synchronized(self) { return stopped; } }
- (void)stopLoading {
    @synchronized(self) { stopped = YES; [connection cancel]; [connection release]; connection = nil; }
}
- (void)dealloc { [connection cancel]; [connection release]; [clientThread release]; [super dealloc]; }
- (void)startLoading {
    clientThread = [[NSThread currentThread] retain];
    NSInvocationOperation *op = [[NSInvocationOperation alloc] initWithTarget:self selector:@selector(prepare) object:nil];
    [AQQueue addOperation:op]; [op release];
}
- (void)prepare {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    /* This runs on the authentication queue, never CFNetwork's callback thread.
     * A short cache avoids native OTP generation for every DAV resource. */
    static NSDictionary *cached;
    static NSDate *expires;
    if (![self isStopped]) {
        NSError *error = nil;
        if (!cached || [expires timeIntervalSinceNow] <= 0) {
            NSDictionary *headers = aq_anisette((AQGSAProtocol *)self, &error);
            [cached release]; cached = [headers copy];
            [expires release]; expires = [[NSDate dateWithTimeIntervalSinceNow:60] retain];
        }
        NSDictionary *result = cached ? [NSDictionary dictionaryWithObject:cached forKey:@"headers"] :
            [NSDictionary dictionaryWithObject:error ?: aq_error(42, @"Could not obtain iCloud device authentication.") forKey:@"error"];
        if (![self isStopped]) [self performSelector:@selector(begin:) onThread:clientThread withObject:result waitUntilDone:NO
            modes:[NSArray arrayWithObjects:NSDefaultRunLoopMode, NSRunLoopCommonModes, nil]];
    }
    [pool drain];
}
- (void)begin:(NSDictionary *)result {
    @synchronized(self) {
        if (stopped) return;
        NSError *error = [result objectForKey:@"error"];
        if (error) { [[self client] URLProtocol:self didFailWithError:error]; [self stopLoading]; return; }
        NSMutableURLRequest *r = [[[self request] mutableCopy] autorelease];
        [NSURLProtocol setProperty:[NSNumber numberWithBool:YES] forKey:AQHandled inRequest:r];
        [r setHTTPShouldHandleCookies:NO];
        [r setURL:aq_dav_transport_url([r URL])];
        for (NSString *k in [result objectForKey:@"headers"])
            [r setValue:[[result objectForKey:@"headers"] objectForKey:k] forHTTPHeaderField:k];
        connection = [[NSURLConnection alloc] initWithRequest:r delegate:self startImmediately:NO];
        if (!connection) {
            [[self client] URLProtocol:self didFailWithError:aq_error(43, @"Could not start iCloud service request.")];
            [self stopLoading]; return;
        }
        [connection scheduleInRunLoop:[NSRunLoop currentRunLoop] forMode:NSRunLoopCommonModes];
        [connection start];
    }
}
- (NSURLRequest *)connection:(NSURLConnection *)c willSendRequest:(NSURLRequest *)r redirectResponse:(NSURLResponse *)response {
    if (!response) return r;
    @synchronized(self) {
        if (stopped) return nil;
        NSMutableURLRequest *next = [[r mutableCopy] autorelease];
        [NSURLProtocol removePropertyForKey:AQHandled inRequest:next];
        for (NSString *k in aq_device_header_names()) [next setValue:nil forHTTPHeaderField:k];
        NSURL *from = aq_dav_transport_url([[self request] URL]), *to = [next URL];
        if (![[from host] isEqual:[to host]] || ![[from scheme] isEqual:[to scheme]] ||
            ([to port] && [[to port] integerValue] != 443))
            [next setValue:nil forHTTPHeaderField:@"Authorization"];
        [[self client] URLProtocol:self wasRedirectedToRequest:next redirectResponse:response];
        [self stopLoading];
    }
    return nil;
}
- (void)connection:(NSURLConnection *)c didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    @synchronized(self) {
        if (stopped) return;
        /* Native CoreDAV chooses the credential, including X-MobileMe-AuthToken.
         * Its sender remains the real connection so credential replies reach it. */
        [[self client] URLProtocol:self didReceiveAuthenticationChallenge:challenge];
    }
}
- (void)connection:(NSURLConnection *)c didCancelAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    @synchronized(self) { if (!stopped) [[self client] URLProtocol:self didCancelAuthenticationChallenge:challenge]; }
}
- (void)connection:(NSURLConnection *)c didReceiveResponse:(NSURLResponse *)response {
    @synchronized(self) {
        if (stopped) return;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            static unsigned logged;
            @synchronized([AQDAVProtocol class]) {
                if (logged++ < 8) syslog(LOG_NOTICE, "AquaTransport iCloud DAV response (HTTP %ld, adapter 7)",
                    (long)[(NSHTTPURLResponse *)response statusCode]);
            }
        }
        [[self client] URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    }
}
- (void)connection:(NSURLConnection *)c didReceiveData:(NSData *)data {
    @synchronized(self) { if (!stopped) [[self client] URLProtocol:self didLoadData:data]; }
}
- (NSCachedURLResponse *)connection:(NSURLConnection *)c willCacheResponse:(NSCachedURLResponse *)response { return nil; }
- (void)connection:(NSURLConnection *)c didFailWithError:(NSError *)error {
    @synchronized(self) {
        if (!stopped) { syslog(LOG_NOTICE, "AquaTransport iCloud DAV transport failed (code %ld)", (long)[error code]);
            [[self client] URLProtocol:self didFailWithError:error]; [self stopLoading]; }
    }
}
- (void)connectionDidFinishLoading:(NSURLConnection *)c {
    @synchronized(self) { if (!stopped) { [[self client] URLProtocolDidFinishLoading:self]; [self stopLoading]; } }
}
@end

@interface AQMailTokenAdapter : NSObject
+ (void)install;
@end

static NSData *(*AQMailInitialResponse)(id, SEL);

static NSData *aq_mail_initial_response(id self, SEL selector) {
    NSData *native = AQMailInitialResponse(self, selector);
    if (tf_flag("disable-icloud-gsa") || ![native isKindOfClass:[NSData class]] ||
        [native length] < 5 || [native length] > 1024*1024) return native;
    /* Keep native credential retrieval and the two person-ID fields. MME tokens
     * are opaque, so their first byte cannot decide whether device data is needed. */
    const unsigned char *bytes = [native bytes];
    NSUInteger length = [native length], separators = 0, tokenOffset = 0;
    for (NSUInteger i = 0; i < length; i++) if (!bytes[i]) { separators++; tokenOffset = i+1; }
    if (separators != 2 || tokenOffset >= length) return native;
    SEL accountSelector = NSSelectorFromString(@"account"), hostSelector = NSSelectorFromString(@"hostname");
    if (![self respondsToSelector:accountSelector]) return native;
    id account = ((id(*)(id,SEL))objc_msgSend)(self, accountSelector);
    if (![account respondsToSelector:hostSelector]) return native;
    NSString *hostname = aq_string(((id(*)(id,SEL))objc_msgSend)(account, hostSelector));
    const char *host = [hostname UTF8String];
    if (!host || !aq_mail_host(host, strlen(host))) return native;

    /* Mail asks synchronously on its authentication worker. Serialize and reuse
     * device data briefly for IMAP's connections and SMTP, never account tokens.
     * A local generation failure stops this attempt without sending a known-incomplete
     * token response to the mail server. */
    NSDictionary *headers = nil;
    NSError *error = nil;
    @synchronized([AQMailTokenAdapter class]) {
        static NSDictionary *cached;
        static NSDate *expires;
        if (!cached || [expires timeIntervalSinceNow] <= 0) {
            NSDictionary *fresh = aq_anisette(nil, &error);
            [cached release]; cached = [fresh copy];
            [expires release]; expires = [[NSDate dateWithTimeIntervalSinceNow:60] retain];
        }
        headers = [[cached retain] autorelease];
    }
    if (!headers) {
        SEL failed = NSSelectorFromString(@"setAuthenticationState:");
        if ([self respondsToSelector:failed]) ((void(*)(id,SEL,NSInteger))objc_msgSend)(self, failed, 3);
        syslog(LOG_NOTICE, "AquaTransport iCloud Mail device authentication unavailable (%ld)", (long)[error code]);
        return nil;
    }
    NSMutableData *response = [[native mutableCopy] autorelease];
    const unsigned char zero = 0;
    NSArray *fields = [NSArray arrayWithObjects:[headers objectForKey:@"X-Apple-I-MD-M"],
        [headers objectForKey:@"X-Apple-I-MD"], [headers objectForKey:@"X-MMe-Client-Info"] ?: aq_client_info(), nil];
    for (NSString *field in fields) {
        [response appendBytes:&zero length:1];
        [response appendData:[field dataUsingEncoding:NSUTF8StringEncoding]];
    }
    @synchronized([AQMailTokenAdapter class]) {
        static BOOL logged;
        if (!logged) {
            syslog(LOG_NOTICE, "AquaTransport iCloud Mail device fields added (adapter 12)");
            logged = YES;
        }
    }
    return response;
}

@implementation AQMailTokenAdapter
+ (void)install {
    @synchronized(self) {
        if (AQMailInitialResponse || tf_flag("disable-icloud-gsa")) return;
        Class client = NSClassFromString(@"_MCAppleTokenSaslClient");
        SEL selector = NSSelectorFromString(@"initialResponse");
        Method method = class_getInstanceMethod(client, selector);
        char result[8] = {0};
        if (!method || method_getNumberOfArguments(method) != 2) return;
        method_getReturnType(method, result, sizeof result);
        if (strcmp(result, "@")) return;
        AQMailInitialResponse = (void *)method_getImplementation(method);
        if (!class_addMethod(client, selector, (IMP)aq_mail_initial_response, method_getTypeEncoding(method)))
            method_setImplementation(method, (IMP)aq_mail_initial_response);
        syslog(LOG_NOTICE, "AquaTransport iCloud Mail six-field ATOKEN adapter installed");
    }
}
@end

__attribute__((constructor)) static void aq_gsa_register(void) {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    AQQueue = [[NSOperationQueue alloc] init]; [AQQueue setMaxConcurrentOperationCount:1];
    [NSURLProtocol registerClass:[AQGSAProtocol class]];
    [NSURLProtocol registerClass:[AQDAVProtocol class]];
    [AQMailTokenAdapter install];
    [pool drain];
}
