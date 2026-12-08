#import <AppKit/AppKit.h>
#include <assert.h>
#include "../src/mac/cloudtabs/AQSafariTabs.m"

// Supply only the app's display-name lookup; history items and menu truncation
// use the installed Safari framework. Global History runs in a temporary home.
@interface AQHistoryTitleFixture : NSObject
- (NSString *)displayNameForURL:(NSURL *)url withTitle:(NSString *)title;
- (NSString *)settingsDirectoryPath;
- (void)historyWasDeleted;
@end
@implementation AQHistoryTitleFixture
- (NSString *)displayNameForURL:(NSURL *)url withTitle:(NSString *)title {return title.length?title:url.absoluteString;}
- (NSString *)settingsDirectoryPath {return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Safari"];}
- (void)historyWasDeleted {}
@end
static id AQFixtureApp;
static id AQFixtureSharedApp(id self,SEL cmd) {(void)self;(void)cmd;return AQFixtureApp;}

int main(void) {@autoreleasepool {
    const char *fixtureHome=getenv("AQ_HISTORY_TEST_HOME");assert(fixtureHome);
    NSString *home=[NSString stringWithUTF8String:fixtureHome];assert([home hasPrefix:@"/private/tmp/aq-history-test."] && [[NSHomeDirectory() stringByResolvingSymlinksInPath] isEqual:[home stringByResolvingSymlinksInPath]]);
    assert([[NSFileManager defaultManager] createDirectoryAtPath:[home stringByAppendingPathComponent:@"Library/Safari"] withIntermediateDirectories:YES attributes:nil error:NULL]);
    assert(dlopen("/System/Library/PrivateFrameworks/Safari.framework/Versions/A/Safari",RTLD_NOW|RTLD_LOCAL));
    NSDictionary *defaults=[NSDictionary dictionaryWithContentsOfFile:@"/System/Library/PrivateFrameworks/Safari.framework/Versions/A/Resources/Defaults.plist"];assert(defaults);
    [[NSUserDefaults standardUserDefaults] registerDefaults:defaults];
    Method shared=class_getClassMethod(NSClassFromString(@"AppController"),sel_registerName("sharedAppController"));assert(shared);
    AQFixtureApp=[AQHistoryTitleFixture new];method_setImplementation(shared,(IMP)AQFixtureSharedApp);
    void (*create)(void **,void *)=AQSafariLocalSymbol("__ZN6Safari17GlobalHistoryItem6createERKNS_2CF10DictionaryE");
    void (*displayTitle)(CFStringRef *,void *)=AQSafariLocalSymbol("__ZNK6Safari17GlobalHistoryItem12displayTitleEv");
    BOOL (*hasDisplayTitle)(void *)=AQSafariLocalSymbol("__ZNK6Safari17GlobalHistoryItem15hasDisplayTitleEv");
    void (*deref)(void *)=AQSafariLocalSymbol("__ZN3WTF20ThreadSafeRefCountedIN6Safari17GlobalHistoryItemEE5derefEv");
    assert(create&&displayTitle&&hasDisplayTitle&&deref);
    NSString *longTitle=[@"A long history title with Unicode caf\u00e9 \U0001f600 and trailing context " stringByPaddingToLength:512 withString:@"more title text " startingAtIndex:0];
    for(NSString *title in @[@"Short title",longTitle,@""]) {
        NSDictionary *entry=@{@"URL":@"https://example.invalid/history",@"Title":title,@"Time":@123456.75,@"HTTPNonGet":@YES,@"LoadSuccessful":@NO};
        NSDictionary *dictionary=AQHistoryItemDictionary(entry);assert(dictionary);
        CFDictionaryRef wrapper=(CFDictionaryRef)dictionary;void *raw=NULL;create(&raw,&wrapper);assert(raw);
        // A supplied cache bypasses Safari's actual truncation path, even if
        // a test duplicates the same formatting algorithm elsewhere.
        assert(!hasDisplayTitle(raw));
        CFStringRef menuTitle=NULL;displayTitle(&menuTitle,raw);assert(menuTitle);
        NSString *expected=title.length?title:[entry objectForKey:@"URL"];
        expected=AQBookGet(expected,"safari_stringByCenterTruncatingForMenu");assert(expected.length);
        assert([(NSString *)menuTitle isEqual:expected]);
        if(title==longTitle){assert(CFStringGetLength(menuTitle)>20);assert((NSUInteger)CFStringGetLength(menuTitle)<title.length);assert([(NSString *)menuTitle rangeOfString:@"\u2026"].location!=NSNotFound);}
        NSDictionary *visit=AQHistoryVisit(raw);assert([[visit objectForKey:@"Title"] isEqual:title]);
        assert(fabs([[visit objectForKey:@"Time"] doubleValue]-123456.75)<0.11);
        assert([[dictionary objectForKey:@"lastVisitWasHTTPNonGet"] boolValue]&&[[dictionary objectForKey:@"lastVisitWasFailure"] boolValue]);
        CFRelease(menuTitle);deref(raw);
    }
    puts("PASS: imported history uses Safari's native menu truncation and empty-title fallback while preserving full titles and visit data");
    NSTimeInterval now=[[NSDate date] timeIntervalSinceReferenceDate]-60;
    NSString *url=@"https://example.invalid/title-update";
    NSDictionary *original=@{@"URL":url,@"Title":@"Original",@"Time":@(now),@"HTTPNonGet":@YES,@"LoadSuccessful":@NO};
    assert(AQHistoryApplyOperations(@[original],@[]));
    NSArray *items=AQHistoryRawItemsForURLs([NSSet setWithObject:url]);assert(items.count==1);void *raw=[[items objectAtIndex:0] pointerValue];
    int (*visitCount)(void *)=AQSafariLocalSymbol("__ZNK6Safari17GlobalHistoryItem10visitCountEv");
    BOOL (*nonGet)(void *)=AQSafariLocalSymbol("__ZNK6Safari17GlobalHistoryItem22lastVisitWasHTTPNonGetEv");
    BOOL (*failure)(void *)=AQSafariLocalSymbol("__ZNK6Safari17GlobalHistoryItem19lastVisitWasFailureEv");
    assert(visitCount&&nonGet&&failure);int count=visitCount(raw);
    NSTimeInterval nativeTime=[[AQHistoryVisit(raw) objectForKey:@"Time"] doubleValue];
    for(NSString *title in @[longTitle,@""]) {
        CFStringRef cached=NULL;displayTitle(&cached,raw);assert(cached);CFRelease(cached);
        NSMutableDictionary *updated=[[original mutableCopy] autorelease];[updated setObject:title forKey:@"Title"];
        assert(AQHistoryApplyOperations(@[updated],@[]));
        items=AQHistoryRawItemsForURLs([NSSet setWithObject:url]);assert(items.count==1 && [[items objectAtIndex:0] pointerValue]==raw);
        NSDictionary *visit=AQHistoryVisit(raw);assert([[visit objectForKey:@"Title"] isEqual:title]);
        assert([[visit objectForKey:@"Time"] doubleValue]==nativeTime && visitCount(raw)==count && nonGet(raw) && failure(raw));
        CFStringRef refreshed=NULL;displayTitle(&refreshed,raw);assert(refreshed && CFStringGetLength(refreshed));
        assert([(NSString *)refreshed isEqual:AQBookGet(title.length?title:url,"safari_stringByCenterTruncatingForMenu")]);CFRelease(refreshed);
    }
    puts("PASS: native title-only imports preserve item identity, visit date/count and flags, and refresh menu titles including URL fallback");
    NSDictionary *newVisit=@{@"URL":@"https://example.invalid/new",@"Title":@"New",@"Time":@(now),@"HTTPNonGet":@NO,@"LoadSuccessful":@YES};
    assert(AQHistoryApplyOperations(@[newVisit],@[]));
    assert((AQHistoryRollback(@{@"Entries":@[original]},@[original,newVisit],@[])));
    items=AQHistoryRawItemsForURLs([NSSet setWithObjects:url,[newVisit objectForKey:@"URL"],nil]);
    assert(items.count==1 && [[items objectAtIndex:0] pointerValue]==raw && visitCount(raw)==count);
    assert([[AQHistoryVisit(raw) objectForKey:@"Title"] isEqual:@"Original"]);
    puts("PASS: failed import rollback restores an existing title without deleting its history item and removes only newly added URLs");
}return 0;}
