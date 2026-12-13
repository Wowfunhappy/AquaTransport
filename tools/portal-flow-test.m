// Captive portal transport regression: per-connection test anchors, no changes
// to system trust or cookie storage. The server accepts TLS 1.3 only.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);} } while(0)
@interface AQPortalProbe : NSObject <NSURLConnectionDelegate,NSURLConnectionDataDelegate> {
@public BOOL done; NSError *failure; NSMutableData *body; NSHTTPURLResponse *response; SecCertificateRef anchor; unsigned redirects;
}
- (void)run:(NSURLRequest*)request;
@end
@implementation AQPortalProbe
- (id)init { self=[super init];if(self)body=[[NSMutableData alloc]init];return self; }
- (void)dealloc { [failure release];[body release];[response release];if(anchor)CFRelease(anchor);[super dealloc]; }
- (void)run:(NSURLRequest*)request {
    done=NO;[failure release];failure=nil;[body setLength:0];[response release];response=nil;
    NSURLConnection *connection=[[NSURLConnection alloc]initWithRequest:request delegate:self startImmediately:YES];CHECK(connection);
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:20];
    while(!done && [deadline timeIntervalSinceNow]>0)[[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    [connection cancel];[connection release];CHECK(done);
}
- (NSURLRequest*)connection:(NSURLConnection*)c willSendRequest:(NSURLRequest*)r redirectResponse:(NSURLResponse*)redirect {
    (void)c;if(redirect)redirects++;return r;
}
- (BOOL)connection:(NSURLConnection*)c canAuthenticateAgainstProtectionSpace:(NSURLProtectionSpace*)p {
    (void)c;return [[p authenticationMethod]isEqualToString:NSURLAuthenticationMethodServerTrust];
}
- (void)connection:(NSURLConnection*)c didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge*)challenge {
    (void)c;SecTrustRef trust=[[challenge protectionSpace]serverTrust];
    if(!trust || !anchor){[[challenge sender]cancelAuthenticationChallenge:challenge];return;}
    const void *cert=anchor;CFArrayRef roots=CFArrayCreate(NULL,&cert,1,&kCFTypeArrayCallBacks);
    OSStatus status=SecTrustSetAnchorCertificates(trust,roots);CFRelease(roots);
    if(!status)status=SecTrustSetAnchorCertificatesOnly(trust,true);
    SecTrustResultType result=kSecTrustResultInvalid;if(!status)status=SecTrustEvaluate(trust,&result);
    if(!status && (result==kSecTrustResultProceed || result==kSecTrustResultUnspecified))[[challenge sender]useCredential:[NSURLCredential credentialForTrust:trust] forAuthenticationChallenge:challenge];
    else [[challenge sender]cancelAuthenticationChallenge:challenge];
}
- (void)connection:(NSURLConnection*)c didReceiveResponse:(NSURLResponse*)r { (void)c;[response release];response=[(NSHTTPURLResponse*)r retain];[body setLength:0]; }
- (void)connection:(NSURLConnection*)c didReceiveData:(NSData*)data { (void)c;[body appendData:data]; }
- (void)connectionDidFinishLoading:(NSURLConnection*)c { (void)c;done=YES; }
- (void)connection:(NSURLConnection*)c didFailWithError:(NSError*)error { (void)c;failure=[error retain];done=YES; }
@end
static NSMutableURLRequest *request(NSString *url){NSMutableURLRequest*r=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];[r setHTTPShouldHandleCookies:NO];[r setTimeoutInterval:15];return r;}
int main(int argc,char**argv){
    CHECK(argc==6);NSAutoreleasePool*pool=[[NSAutoreleasePool alloc]init];
    setprogname("Captive Network Assistant");CHECK(!setenv("AQUATRANSPORT_DIR",argv[2],1));CHECK(dlopen(argv[1],RTLD_NOW|RTLD_LOCAL));
    NSData*der=[NSData dataWithContentsOfFile:[NSString stringWithUTF8String:argv[3]]];CHECK(der);
    AQPortalProbe*p=[[AQPortalProbe alloc]init];p->anchor=SecCertificateCreateWithData(NULL,(CFDataRef)der);CHECK(p->anchor);
    NSString*http=[NSString stringWithUTF8String:argv[4]],*https=[NSString stringWithUTF8String:argv[5]];
    [p run:request([http stringByAppendingString:@"/hotspot-detect.html"])];
    CHECK(!p->failure && [p->response statusCode]==200 && p->redirects==1);
    CHECK([[[NSString alloc]initWithData:p->body encoding:NSUTF8StringEncoding]autorelease] && [p->body isEqualToData:[@"LOGIN" dataUsingEncoding:NSUTF8StringEncoding]]);
    NSString*cookie=[[p->response allHeaderFields]objectForKey:@"Set-Cookie"];CHECK([cookie hasPrefix:@"aq_portal=ready"]);
    NSMutableURLRequest*login=request([https stringByAppendingString:@"/login"]);[login setHTTPMethod:@"POST"];
    [login setHTTPBody:[@"username=test&password=synthetic" dataUsingEncoding:NSUTF8StringEncoding]];
    [login setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
    [login setValue:@"aq_portal=ready" forHTTPHeaderField:@"Cookie"];
    [p run:login];CHECK(!p->failure && [p->response statusCode]==200 && p->redirects==2);
    CHECK([p->body isEqualToData:[@"PORTAL-OK" dataUsingEncoding:NSUTF8StringEncoding]]);
    [p run:request([http stringByAppendingString:@"/hotspot-detect.html"])];CHECK(!p->failure && [p->response statusCode]==200 && p->redirects==2);
    CHECK([p->body isEqualToData:[@"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>" dataUsingEncoding:NSUTF8StringEncoding]]);
    CFRelease(p->anchor);p->anchor=NULL;[p run:request([https stringByAppendingString:@"/login"])];CHECK(p->failure);
    puts("PASS captive portal: HTTP probe, HTTPS/TLS1.3 redirect, cookie/header and POST body, 303 conversion, final probe, trust rejection");
    [p release];[pool drain];return 0;
}
