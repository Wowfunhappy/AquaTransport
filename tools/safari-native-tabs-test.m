#import <AppKit/AppKit.h>
#import <dlfcn.h>
#include <assert.h>

#include "../src/mac/cloudtabs/AQSafariTabs.m"

int main(void) {@autoreleasepool {
    void *safari=dlopen("/System/Library/PrivateFrameworks/Safari.framework/Versions/A/Safari",RTLD_NOW|RTLD_LOCAL);
    assert(safari && NSClassFromString(@"CloudTabDevice"));
    NSString *path=@"https://example.invalid/caf\u00e9";
    NSString *host=@"https://b\u00fccher.invalid/";
    assert(![NSURL URLWithString:path]);
    assert(![NSURL URLWithString:host]);
    NSArray *tabs=@[
        @{ @"Title":@"Unicode path", @"URL":path },
        @{ @"Title":@"Unicode host", @"URL":host }
    ];
    NSDictionary *device=@{ @"DeviceName":@"Fixture Phone", @"LastModified":[NSDate date], @"Tabs":tabs };
    NSDictionary *cache=@{ @"Version":@1, @"Account":@"fixture-account", @"Devices":@{ @"fixture-device":device } };
    NSArray *devices=AQDecodeDevices(cache,@"fixture-account");
    assert([devices count]==1);
    NSArray *nativeTabs=[[devices objectAtIndex:0] valueForKey:@"tabs"];
    assert([nativeTabs count]==2);
    for(id tab in nativeTabs) assert([[tab valueForKey:@"url"] isKindOfClass:[NSURL class]]);
    puts("PASS: Safari 7 native CloudTab construction accepts modern Unicode path and host URLs");
}}
