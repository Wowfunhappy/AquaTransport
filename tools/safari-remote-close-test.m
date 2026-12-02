#import <Foundation/Foundation.h>
#include <assert.h>
#include <sys/stat.h>

@interface CloseFixtureItem : NSObject {
    NSString *_url;
}
- (id)initWithURL:(NSString *)url;
- (NSString *)URLString;
@end
@implementation CloseFixtureItem
- (id)initWithURL:(NSString *)url {if((self=[super init]))_url=[url copy];return self;}
- (void)dealloc {[_url release];[super dealloc];}
- (NSString *)URLString {return _url;}
@end

@interface CloseFixtureController : NSObject {
    NSMutableArray *_items;
    NSInteger _mode;
}
- (id)initWithItems:(NSArray *)items;
- (void)setMode:(NSInteger)mode;
- (NSArray *)orderedTabViewItems;
- (void)tryToCloseTab:(id)item;
@end
@implementation CloseFixtureController
- (id)initWithItems:(NSArray *)items {if((self=[super init]))_items=[items mutableCopy];return self;}
- (void)dealloc {[_items release];[super dealloc];}
- (void)setMode:(NSInteger)mode {_mode=mode;}
- (NSArray *)orderedTabViewItems {return _items;}
- (void)tryToCloseTab:(id)item {if(_mode==2)[NSException raise:@"Fixture" format:@"throw"];if(_mode==1)return;[_items removeObjectIdenticalTo:item];}
@end

static unsigned CloseFixtureOverrideCalls;
@interface CloseFixtureControllerOverride : CloseFixtureController @end
@implementation CloseFixtureControllerOverride
- (void)tryToCloseTab:(id)item {(void)item;CloseFixtureOverrideCalls++;}
@end

static Class AQCloseControllerClass;
static IMP AQNativeClose;
static BOOL AQPendingCloseWasRefused(NSDictionary *,NSString *,NSArray *,NSArray *);
static NSDictionary *AQNextCloseRequest(NSArray *,NSSet *);

#include "../src/mac/cloudtabs/AQSafariTabs.m"

static NSDictionary *tab(NSString *title,unsigned identifier) {
    return @{ @"Title":title,@"URL":@"https://same.invalid/",@"Identifier":[NSNumber numberWithUnsignedInt:identifier] };
}
static NSDictionary *snapshot(NSArray *tabs) {
    return @{ @"Version":@2,@"Account":@"fixture",@"DeviceID":@"11111111-2222-4333-8444-555555555555",@"DeviceName":@"Fixture Mac",@"LastModified":[NSDate dateWithTimeIntervalSinceReferenceDate:817257600],@"Tabs":tabs };
}
static NSDictionary *identity(unsigned identifier,NSString *uuid,id item) {
    return @{ @"Identifier":[NSNumber numberWithUnsignedInt:identifier],@"URL":@"https://same.invalid/",@"TabUUID":uuid,@"Item":item };
}

int main(void) { @autoreleasepool {
    NSString *first=@"26161C20-F4F8-5A74-BE0D-60DDEADE0590",*second=@"0FBFEF10-0E8C-5254-B696-508C57C94478";
    assert([AQDerivedDeviceID(@"11111111-2222-4333-8444-555555555555") isEqual:@"259604F9-F0BC-5692-9140-39F9AE038C71"]);
    assert([AQDerivedTabID(@"11111111-2222-4333-8444-555555555555",101) isEqual:first]);
    assert([AQDerivedTabID(@"11111111-2222-4333-8444-555555555555",202) isEqual:second]);
    NSDictionary *current=snapshot(@[tab(@"One",101),tab(@"Two",202)]);
    assert([AQSnapshotDigest(current) isEqual:@"88453214EDE96C0FA7ABE52A5CD8CC7C7C79248EB70D3153495E73D71F96AC38"]);

    CloseFixtureItem *one=[[[CloseFixtureItem alloc] initWithURL:@"https://same.invalid/"] autorelease];
    CloseFixtureItem *two=[[[CloseFixtureItem alloc] initWithURL:@"https://same.invalid/"] autorelease];
    NSArray *identities=@[identity(101,first,one),identity(202,second,two)];
    NSDictionary *request=@{ @"RecordID":@"close-2",@"TabUUID":second,@"TabURL":@"https://same.invalid/",@"Index":@1,@"Identifier":@202 };
    NSDictionary *queue=@{ @"Version":@1,@"Account":@"fixture",@"DeviceID":@"259604F9-F0BC-5692-9140-39F9AE038C71",@"SnapshotDigest":AQSnapshotDigest(current),@"Requests":@[request] };
    NSArray *valid=AQValidateCloseQueue(queue,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",AQSnapshotDigest(current),identities,@[one,two]);
    assert(valid.count==1 && [[valid objectAtIndex:0] objectForKey:@"Item"]==two);
    assert(!AQValidateCloseQueue(queue,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",AQSnapshotDigest(current),identities,@[one]));
    for(NSString *field in @[@"Account",@"DeviceID",@"SnapshotDigest"]){
        NSMutableDictionary *bad=[queue mutableCopy];[bad setObject:@"wrong" forKey:field];
        assert(!AQValidateCloseQueue(bad,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",AQSnapshotDigest(current),identities,@[one,two]));[bad release];
    }
    for(NSString *field in @[@"TabUUID",@"TabURL",@"Index",@"Identifier"]){
        NSMutableDictionary *changed=[request mutableCopy];[changed setObject:[field isEqual:@"Index"]?@0:@"wrong" forKey:field];
        NSMutableDictionary *bad=[queue mutableCopy];[bad setObject:@[changed] forKey:@"Requests"];
        assert(!AQValidateCloseQueue(bad,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",AQSnapshotDigest(current),identities,@[one,two]));[changed release];[bad release];
    }

    assert(!AQPendingCloseWasRefused([valid objectAtIndex:0],AQSnapshotDigest(current),identities,@[one,two]));
    assert(AQPendingCloseWasRefused([valid objectAtIndex:0],@"later-native-generation",identities,@[one,two]));
    assert(!AQPendingCloseWasRefused([valid objectAtIndex:0],@"later-native-generation",identities,@[one]));
    NSDictionary *requestOne=@{ @"RecordID":@"close-1",@"TabUUID":first,@"TabURL":@"https://same.invalid/",@"Index":@0,@"Identifier":@101 };
    NSMutableDictionary *multiQueue=[queue mutableCopy];[multiQueue setObject:@[request,requestOne] forKey:@"Requests"];
    NSArray *multiple=AQValidateCloseQueue(multiQueue,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",AQSnapshotDigest(current),identities,@[one,two]);[multiQueue release];
    assert([[AQNextCloseRequest(multiple,[NSSet setWithObject:@"close-2"]) objectForKey:@"RecordID"] isEqual:@"close-1"]);
    assert(!AQNextCloseRequest(multiple,[NSSet setWithObjects:@"close-2",@"close-1",nil]));
    AQRefusedCloseRecords=[[NSMutableSet alloc] initWithObjects:@"close-2",nil];
    AQReconcileRefusedCloseRecords(nil);assert([AQRefusedCloseRecords containsObject:@"close-2"]);
    AQReconcileRefusedCloseRecords(@[[multiple objectAtIndex:1]]);assert(!AQRefusedCloseRecords);

    AQCloseControllerClass=[CloseFixtureController class];
    AQNativeClose=class_getMethodImplementation(AQCloseControllerClass,@selector(tryToCloseTab:));
    CloseFixtureController *controller=[[[CloseFixtureController alloc] initWithItems:@[one,two]] autorelease];
    CloseFixtureControllerOverride *override=[[[CloseFixtureControllerOverride alloc] initWithItems:@[one,two]] autorelease];
    assert(!AQInvokeNativeClose(override,two));assert(CloseFixtureOverrideCalls==0);
    [controller setMode:1];assert(AQInvokeNativeClose(controller,two));
    assert(!AQAcknowledgementIfClosed([valid objectAtIndex:0],snapshot(@[tab(@"One",101),tab(@"Two",202)]),identities,[controller orderedTabViewItems]));
    [controller setMode:2];assert(!AQInvokeNativeClose(controller,two));
    [controller setMode:0];assert(AQInvokeNativeClose(controller,two));
    NSDictionary *ack=AQAcknowledgementIfClosed([valid objectAtIndex:0],snapshot(@[tab(@"One",101)]),@[identity(101,first,one)],[controller orderedTabViewItems]);
    assert(([ack isEqual:@{ @"RecordID":@"close-2",@"TabUUID":second,@"TabURL":@"https://same.invalid/",@"Identifier":@202 }]));
    assert([controller orderedTabViewItems].count==1 && [[controller orderedTabViewItems] objectAtIndex:0]==one);
    NSDictionary *ackFile=AQMergeAcknowledgement(nil,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",ack);
    assert([[ackFile objectForKey:@"Version"] isEqual:@1] && [[ackFile objectForKey:@"Acknowledgements"] isEqual:@[ack]]);
    assert([AQMergeAcknowledgement(ackFile,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",ack) isEqual:ackFile]);
    NSMutableDictionary *wrong=[ackFile mutableCopy];[wrong setObject:@"other" forKey:@"Account"];
    assert(!AQMergeAcknowledgement(wrong,@"fixture",@"259604F9-F0BC-5692-9140-39F9AE038C71",ack));[wrong release];

    NSString *directory=[NSTemporaryDirectory() stringByAppendingPathComponent:[[NSProcessInfo processInfo] globallyUniqueString]];
    assert(!mkdir(directory.fileSystemRepresentation,0700));NSString *path=[directory stringByAppendingPathComponent:@"queue.plist"];
    NSData *encoded=[NSPropertyListSerialization dataWithPropertyList:queue format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];assert([encoded writeToFile:path atomically:NO]);assert(!chmod(path.fileSystemRepresentation,0600));
    assert([AQReadPrivatePlistAtPath(path) isEqual:queue]);assert(!chmod(path.fileSystemRepresentation,0644));assert(!AQReadPrivatePlistAtPath(path));
    unlink(path.fileSystemRepresentation);rmdir(directory.fileSystemRepresentation);

    assert(!AQMethodMatchesSafari([CloseFixtureController class],@selector(tryToCloseTab:),3,"v","@"));
    puts("PASS: Safari remote close validates exact native identity and acknowledges only confirmed disappearance");
  } return 0; }
