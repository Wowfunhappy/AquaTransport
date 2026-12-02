#define main AQCloudTabsAuthMain
#include "../src/mac/cloudtabs/authorize.m"
#undef main
#include <assert.h>
#import <objc/runtime.h>
static NSData *AQSessionPending;
static id AQSessionHeaders(id self,SEL selector,id owner,NSError **error) {
    return @{ @"X-Apple-MD-M":@"fixture-machine", @"X-Apple-MD":@"fixture-otp",
        @"X-Apple-I-MD-RINFO":@"12345", @"device":@"00000000-0000-4000-8000-000000000001" };
}
static id AQSessionLoad(id self,SEL selector,NSData *key,id owner,NSError **error) {
    assert([key length]==AQ_PENDING_KEY_LENGTH);return AQSessionPending;
}
static BOOL AQSessionRemove(id self,SEL selector,NSData *key,id owner,NSError **error) {
    assert([key length]==AQ_PENDING_KEY_LENGTH);AQSessionPending=nil;return YES;
}
static void AQInstallClassMethod(Class cls,SEL selector,IMP implementation) {
    Method method=class_getClassMethod(cls,selector);assert(method);method_setImplementation(method,implementation);
}
static void AQTestRestartSession(void) {
    Class anisette=NSClassFromString(@"AQCloudTabsNativeAnisette");assert(anisette);
    AQInstallClassMethod(anisette,@selector(headersForOwner:error:),(IMP)AQSessionHeaders);
    AQInstallClassMethod(anisette,@selector(pendingForKey:owner:error:),(IMP)AQSessionLoad);
    AQInstallClassMethod(anisette,@selector(removePendingForKey:owner:error:),(IMP)AQSessionRemove);
    NSDictionary *pending=@{ @"identity":@"fixture-identity",
        @"device":@"00000000-0000-4000-8000-000000000001", @"adsid":@"12345",
        @"DsPrsId":@"67890", @"passwordLength":@17,
        @"expires":[NSDate dateWithTimeIntervalSinceNow:60] };
    AQSessionPending=[aq_encode(pending) retain];
    NSError *error=nil;
    NSDictionary *session=aq_login(nil,@"test@example.invalid",@"123456",nil,NO,&error);
    if(error) fprintf(stderr,"restart session error %ld: %s\n",(long)error.code,error.localizedDescription.UTF8String);
    assert(!error);
    assert([[session objectForKey:@"adsid"] isEqual:@"12345"]);
    assert([[session objectForKey:@"DsPrsId"] isEqual:@"67890"]);
    assert([[[[session objectForKey:@"t"] objectForKey:@"com.apple.gs.idms.pet"] objectForKey:@"token"] isEqual:@"fake-pet"]);
    NSDictionary *credentials=AQCloudTabsCredentials(session,@"39949667");
    assert([[credentials objectForKey:@"pet"] isEqual:@"fake-pet"]);
    assert([[credentials objectForKey:@"adsid"] isEqual:@"12345"]);
    assert([[credentials objectForKey:@"dsid"] isEqual:@"67890"]);
    assert([[credentials objectForKey:@"localAccountDSID"] isEqual:@"39949667"]);
    assert(!AQCloudTabsCredentials(@{@"adsid":@"12345",@"DsPrsId":@"not-a-dsid",@"t":[session objectForKey:@"t"]},@"39949667"));
    [AQSessionPending release];AQSessionPending=nil;
}
@interface AQTransportFixture : NSURLProtocol @end
@implementation AQTransportFixture
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {(void)request;return YES;}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {return request;}
- (void)stopLoading {}
- (void)startLoading {
    BOOL validation=[self.request.URL.path isEqual:@"/grandslam/GsService2/validate"];
    assert(validation || [self.request.HTTPMethod isEqual:@"POST"]);
    NSDictionary *headers=nil;NSData *data=self.request.HTTPBody?:[NSData data];
    if(validation) {
        assert([[self.request valueForHTTPHeaderField:@"security-code"] isEqual:@"123456"]);
        data=aq_encode(@{@"ec":@0});
        headers=@{@"X-Apple-PE-Token":@"Y29tLmFwcGxlLmdzLmlkbXMucGV0OmZha2UtcGV0"};
    }
    NSHTTPURLResponse *response=[[[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:headers] autorelease];
    [[self client] URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [[self client] URLProtocol:self didLoadData:data];
    [[self client] URLProtocolDidFinishLoading:self];
}
@end
int main(int argc,char **argv) { @autoreleasepool {
    NSURL *url=[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"];
    NSHTTPURLResponse *ok=[[[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
    NSHTTPURLResponse *unavailable=[[[NSHTTPURLResponse alloc] initWithURL:url statusCode:503 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
    for(NSNumber *code in @[@(-20101),@(-22406),@(-49999)]) {AQObserveLoginFailure(ok,@{@"ec":code});assert(AQIncorrectCredentials);}
    AQObserveLoginFailure(ok,@{@"ec":@(-22421),@"hsc":@434});assert(!AQIncorrectCredentials);
    AQObserveLoginFailure(ok,@{@"ec":@(-22421),@"hsc":@401});assert(AQIncorrectCredentials);
    AQObserveLoginFailure(unavailable,@{});assert(!AQIncorrectCredentials);
    [NSURLProtocol registerClass:[AQTransportFixture class]];
    AQTestRestartSession();
    return AQCloudTabsAuthMain(argc,argv);
} }
