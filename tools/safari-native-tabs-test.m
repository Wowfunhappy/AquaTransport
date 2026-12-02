#import <AppKit/AppKit.h>
#import <dlfcn.h>
#include <assert.h>

#include "../src/mac/cloudtabs/AQSafariTabs.m"

int main(void) {@autoreleasepool {
    void *safari=dlopen("/System/Library/PrivateFrameworks/Safari.framework/Versions/A/Safari",RTLD_NOW|RTLD_LOCAL);
    assert(safari && NSClassFromString(@"CloudTabDevice"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"_dictionaryForCurrentDeviceWithBrowserTabs:"),3,"@","^"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"_browserTabShouldBeSynced:"),3,"c","^"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserTabPersistentState"),NSSelectorFromString(@"initWithBrowserTab:"),3,"@","^"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserTabPersistentState"),NSSelectorFromString(@"tabIdentifier"),2,"I",NULL));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserTabViewItem"),NSSelectorFromString(@"browserTab"),2,"^",NULL));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserTabViewItem"),NSSelectorFromString(@"URLString"),2,"@",NULL));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserWindowControllerMac"),NSSelectorFromString(@"orderedTabViewItems"),2,"@",NULL));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserWindowControllerMac"),NSSelectorFromString(@"tryToCloseTab:"),3,"v","@"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"CloudTabsPopoverViewController"),NSSelectorFromString(@"popoverWillShow:"),3,"v","@"));
    assert(AQMethodMatchesSafari(NSClassFromString(@"BrowserWindowControllerMac"),NSSelectorFromString(@"toggleCloudTabsPopover:"),3,"v","@"));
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
    puts("PASS: Safari 7 native ABI/provenance and CloudTab construction accept qualified pointers and modern Unicode URLs");
}}
