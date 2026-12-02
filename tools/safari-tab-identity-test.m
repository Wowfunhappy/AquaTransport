#import <Foundation/Foundation.h>
#include <assert.h>

typedef struct {
    unsigned identifier;
    BOOL synced;
} FixtureBrowserTab;

@interface FixtureTabItem : NSObject {
    FixtureBrowserTab *_tab;
    NSString *_url;
}
- (id)initWithTab:(FixtureBrowserTab *)tab URL:(NSString *)url;
- (void *)browserTab;
- (NSString *)URLString;
@end
@implementation FixtureTabItem
- (id)initWithTab:(FixtureBrowserTab *)tab URL:(NSString *)url {if((self=[super init])){_tab=tab;_url=[url copy];}return self;}
- (void)dealloc {[_url release];[super dealloc];}
- (void *)browserTab {return _tab;}
- (NSString *)URLString {return _url;}
@end

static unsigned FixtureLifetimeDeallocs;
@interface FixtureLifetimeTabItem : FixtureTabItem @end
@implementation FixtureLifetimeTabItem
- (void)dealloc {FixtureLifetimeDeallocs++;[super dealloc];}
@end

@interface FixtureStore : NSObject
- (BOOL)_browserTabShouldBeSynced:(void *)tab;
@end
@implementation FixtureStore
- (BOOL)_browserTabShouldBeSynced:(void *)tab {return ((FixtureBrowserTab *)tab)->synced;}
@end

@interface FixturePersistentState : NSObject {
    unsigned _identifier;
}
- (id)initWithBrowserTab:(void *)tab;
- (unsigned)tabIdentifier;
@end
@implementation FixturePersistentState
- (id)initWithBrowserTab:(void *)tab {if((self=[super init]))_identifier=((FixtureBrowserTab *)tab)->identifier;return self;}
- (unsigned)tabIdentifier {return _identifier;}
@end

#include "../src/mac/cloudtabs/AQSafariTabs.m"

static unsigned FixtureToggleCalls,FixtureRefreshCalls;
static void FixtureToggle(id self,SEL command,id sender){(void)self;(void)command;(void)sender;FixtureToggleCalls++;}
static void FixtureRefresh(id self,SEL command){(void)self;(void)command;FixtureRefreshCalls++;}

static NSDictionary *snapshot(NSArray *urls) {
    NSMutableArray *tabs=[NSMutableArray array];
    for(NSString *url in urls)[tabs addObject:@{@"Title":@"Fixture",@"URL":url}];
    return @{@"Tabs":tabs};
}

int main(void) { @autoreleasepool {
    FixtureBrowserTab one={11,YES},hidden={22,NO},three={33,YES};
    void *storage[]={&one,&hidden,&three};
    AQTabVector vector={storage,3,3};
    FixtureTabItem *oneItem=[[[FixtureTabItem alloc] initWithTab:&one URL:@"https://same.invalid/"] autorelease];
    FixtureTabItem *hiddenItem=[[[FixtureTabItem alloc] initWithTab:&hidden URL:@"https://hidden.invalid/"] autorelease];
    FixtureTabItem *threeItem=[[[FixtureTabItem alloc] initWithTab:&three URL:@"https://same.invalid/"] autorelease];
    FixtureStore *store=[[[FixtureStore alloc] init] autorelease];

    NSArray *captured=AQCaptureTabIdentities(store,&vector,@[threeItem,hiddenItem,oneItem],[FixturePersistentState class]);
    assert(captured.count==2);
    assert([[[captured objectAtIndex:0] objectForKey:@"Identifier"] unsignedIntValue]==11);
    assert([[captured objectAtIndex:0] objectForKey:@"Item"]==oneItem);
    assert([[[captured objectAtIndex:1] objectForKey:@"Identifier"] unsignedIntValue]==33);
    assert([[captured objectAtIndex:1] objectForKey:@"Item"]==threeItem);

    NSArray *paired=AQPairTabIdentitySnapshot(snapshot(@[@"https://same.invalid/",@"https://same.invalid/"]),captured);
    assert(paired.count==2);
    assert([[[paired objectAtIndex:0] objectForKey:@"Identifier"] unsignedIntValue]==11);
    assert([[[paired objectAtIndex:1] objectForKey:@"Identifier"] unsignedIntValue]==33);
    assert(!AQPairTabIdentitySnapshot(snapshot(@[@"https://wrong.invalid/",@"https://same.invalid/"]),captured));

    FixtureBrowserTab lifetimeTab={44,YES};
    FixtureLifetimeTabItem *lifetimeItem=[[FixtureLifetimeTabItem alloc] initWithTab:&lifetimeTab URL:@"https://lifetime.invalid/"];
    NSDictionary *lifetimeEntry=[[NSDictionary alloc] initWithObjectsAndKeys:@44,@"Identifier",lifetimeItem,@"Item",nil];
    NSArray *lifetimeCaptured=[[NSArray alloc] initWithObjects:lifetimeEntry,nil];[lifetimeEntry release];
    NSAutoreleasePool *lifetimePool=[[NSAutoreleasePool alloc] init];
    NSArray *lifetimePaired=[AQPairTabIdentitySnapshot(snapshot(@[@"https://lifetime.invalid/"]),lifetimeCaptured) retain];
    [lifetimePool drain];[lifetimeCaptured release];[lifetimeItem release];
    assert(FixtureLifetimeDeallocs==0);
    assert([[lifetimePaired objectAtIndex:0] objectForKey:@"Item"]!=nil);
    [lifetimePaired release];assert(FixtureLifetimeDeallocs==1);

    FixtureBrowserTab duplicate={11,YES};void *duplicateStorage[]={&one,&duplicate};
    AQTabVector duplicateVector={duplicateStorage,2,2};
    FixtureTabItem *duplicateItem=[[[FixtureTabItem alloc] initWithTab:&duplicate URL:@"https://other.invalid/"] autorelease];
    assert(!AQCaptureTabIdentities(store,&duplicateVector,@[oneItem,duplicateItem],[FixturePersistentState class]));
    assert(!AQCaptureTabIdentities(store,&vector,@[oneItem,hiddenItem],[FixturePersistentState class]));
    AQTabVector corrupt={storage,2,3};
    assert(!AQCaptureTabIdentities(store,&corrupt,@[oneItem,hiddenItem,threeItem],[FixturePersistentState class]));
    AQTabVector excessive={storage,10001,10001};
    assert(!AQCaptureTabIdentities(store,&excessive,@[oneItem,hiddenItem,threeItem],[FixturePersistentState class]));

    assert(!AQMethodMatchesSafari([FixtureStore class],NSSelectorFromString(@"_browserTabShouldBeSynced:"),3,"c","^"));

    Method refresh=class_getClassMethod([AQSafariTabsAdapter class],@selector(requestTabsRefresh));
    IMP nativeRefresh=method_setImplementation(refresh,(IMP)FixtureRefresh);
    AQNativeToggle=(IMP)FixtureToggle;
    AQToggleCloudTabs(nil,NSSelectorFromString(@"toggleCloudTabsPopover:"),nil);
    assert(FixtureToggleCalls==1 && FixtureRefreshCalls==1);
    method_setImplementation(refresh,nativeRefresh);AQNativeToggle=NULL;
    puts("PASS: Safari native tab identity and toolbar refresh remain exact across both architectures");
  } return 0; }
