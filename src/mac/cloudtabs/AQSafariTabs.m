/* Safari's native tab UI consumes these objects. The adapter never writes to
 * NSUbiquitousKeyValueStore; CloudKit transport runs in the per-user worker. */
#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <notify.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <spawn.h>
#include <sys/wait.h>
#include <crt_externs.h>
#include <math.h>
#include <unistd.h>
#include <sys/stat.h>
#include "../aquatransport_config.h"
#include "state.h"

static NSArray *AQDevices;
static NSString *AQAccount;
static struct stat AQStamp;
static BOOL AQHaveStamp, AQEventsStarted;
static IMP AQNativeGetter, AQNativeShow, AQNativeToggle, AQNativeChange, AQNativeSave, AQNativeAccount,AQNativeOtherDevice;
static IMP AQNativeHistoryChanged,AQNativeHistoryTitle,AQNativeDictionaryForTabs;
static NSArray *AQTabIdentitySnapshot;
static NSDictionary *AQTabIdentityDictionary;
static NSDictionary *AQCurrentCloseSnapshot,*AQPendingClose;
static NSArray *AQCurrentCloseIdentities;
static NSString *AQCurrentSnapshotDigest;
static NSMutableSet *AQRefusedCloseRecords;
static BOOL AQCloseBridgeAvailable;
static Class AQCloseControllerClass;
static IMP AQNativeClose;
static int AQBootstrapPending;

typedef struct {
    void **data;
    unsigned capacity;
    unsigned size;
} AQTabVector;

static BOOL AQEnabled(id value) {return [value isKindOfClass:[NSNumber class]] && [value boolValue];}

static NSString *AQCurrentAccount(void) {
    NSDictionary *prefs=[NSDictionary dictionaryWithContentsOfFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences/MobileMeAccounts.plist"]];
    NSArray *accounts=[prefs objectForKey:@"Accounts"];
    if(![accounts isKindOfClass:[NSArray class]]) return nil;
    NSString *found=nil;
    for(id account in accounts) {
        if(![account isKindOfClass:[NSDictionary class]] || !AQEnabled([account objectForKey:@"LoggedIn"])) continue;
        id services=[account objectForKey:@"Services"];BOOL enabled=NO;
        if(![services isKindOfClass:[NSArray class]]) continue;
        for(id service in services) if([service isKindOfClass:[NSDictionary class]] && [[service objectForKey:@"Name"] isEqual:@"BOOKMARKS"] && AQEnabled([service objectForKey:@"Enabled"])) enabled=YES;
        id dsid=[account objectForKey:@"AccountDSID"];
        if(!enabled || (![dsid isKindOfClass:[NSString class]] && ![dsid isKindOfClass:[NSNumber class]])) continue;
        if(found) return nil;
        found=[dsid description];
    }
    return found;
}

static NSArray *AQDecodeDevices(id cache, NSString *account) {
    if(![cache isKindOfClass:[NSDictionary class]] || !account.length ||
       ![[cache objectForKey:@"Account"] isEqual:account] || ![[cache objectForKey:@"Version"] isEqual:@1]) return nil;
    id devices=[cache objectForKey:@"Devices"];
    if(![devices isKindOfClass:[NSDictionary class]] || [devices count]>100) return nil;
    Class native=NSClassFromString(@"CloudTabDevice");
    if(!native || ![native instancesRespondToSelector:NSSelectorFromString(@"initWithDictionary:uuid:")]) return nil;
    NSMutableArray *result=[NSMutableArray array];NSUInteger count=0;
    for(id identifier in devices) {
        id device=[devices objectForKey:identifier];
        if(![identifier isKindOfClass:[NSString class]] || ![identifier length] || [identifier length]>256 || ![device isKindOfClass:[NSDictionary class]]) return nil;
        id name=[device objectForKey:@"DeviceName"],modified=[device objectForKey:@"LastModified"],tabs=[device objectForKey:@"Tabs"];
        if(![name isKindOfClass:[NSString class]] || ![name length] || [name length]>1024 || ![modified isKindOfClass:[NSDate class]] || ![tabs isKindOfClass:[NSArray class]]) return nil;
        if(!isfinite([modified timeIntervalSinceReferenceDate])) return nil;
        count+=[tabs count];if(count>10000) return nil;
        NSMutableArray *clean=[NSMutableArray array];
        for(id tab in tabs) {
            if(![tab isKindOfClass:[NSDictionary class]]) return nil;
            id title=[tab objectForKey:@"Title"],address=[tab objectForKey:@"URL"];
            if(![title isKindOfClass:[NSString class]] || [title length]>65536 || ![address isKindOfClass:[NSString class]] || [address length]>131072) return nil;
            [clean addObject:@{@"Title":title,@"URL":address}];
        }
        if(!clean.count) continue;
        NSDictionary *dictionary=@{@"DeviceName":name,@"LastModified":modified,@"Tabs":clean};
        id object=((id(*)(id,SEL,id,id))objc_msgSend)([native alloc],NSSelectorFromString(@"initWithDictionary:uuid:"),dictionary,identifier);
        if(!object) return nil;
        id nativeTabs=[object respondsToSelector:NSSelectorFromString(@"tabs")]?((id(*)(id,SEL))objc_msgSend)(object,NSSelectorFromString(@"tabs")):nil;
        if(![nativeTabs isKindOfClass:[NSArray class]] || ![nativeTabs count]) {[object release];continue;}
        [result addObject:object];[object release];
    }
    return result;
}

static BOOL AQRefresh(void) {
    NSString *account=AQCurrentAccount();
    if(tf_flag("disable-safari-cloudtabs")) account=nil;
    NSString *path=[AQCloudTabsStateDirectory() stringByAppendingPathComponent:@"devices.plist"];
    int fd=account?open(path.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW):-1;
    struct stat stamp;memset(&stamp,0,sizeof stamp);
    BOOL valid=fd>=0 && !fstat(fd,&stamp) && S_ISREG(stamp.st_mode) && stamp.st_uid==getuid() && !(stamp.st_mode&077) && stamp.st_size>0 && stamp.st_size<=4*1024*1024;
    BOOL sameAccount=(account==AQAccount || [account isEqual:AQAccount]);
    if(valid && AQHaveStamp && sameAccount && stamp.st_ino==AQStamp.st_ino && stamp.st_size==AQStamp.st_size &&
       stamp.st_mtimespec.tv_sec==AQStamp.st_mtimespec.tv_sec && stamp.st_mtimespec.tv_nsec==AQStamp.st_mtimespec.tv_nsec) {close(fd);return NO;}
    NSArray *fresh=nil;
    if(valid) {
        NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)stamp.st_size];
        char *p=data.mutableBytes;size_t left=data.length;
        while(left) {ssize_t n=read(fd,p,left);if(n<0 && errno==EINTR) continue;if(n<=0) {valid=NO;break;}p+=n;left-=n;}
        if(valid) {
            id cache=[NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL];
            @try {fresh=AQDecodeDevices(cache,account);}
            @catch(NSException *exception) {fresh=nil;}
        }
    }
    if(fd>=0) close(fd);
    BOOL changed=(!sameAccount || AQDevices.count || fresh.count);
    [AQDevices release];AQDevices=[fresh copy];[AQAccount release];AQAccount=[account copy];
    AQHaveStamp=valid;AQStamp=stamp;
    return changed;
}

static const char *AQUnqualifiedObjCType(const char *type) {
    while(type && *type && strchr("rnNoORV",*type))type++;
    return type;
}

static BOOL AQMethodMatchesSafari(Class cls,SEL selector,unsigned arguments,const char *expectedReturn,const char *expectedArgument) {
    Method method=cls?class_getInstanceMethod(cls,selector):NULL;if(!method || method_getNumberOfArguments(method)!=arguments)return NO;
    char type[32]={0};method_getReturnType(method,type,sizeof type);
    const char *actual=AQUnqualifiedObjCType(type);
    BOOL result=expectedReturn[0]=='^' ? actual[0]=='^' : (!strcmp(actual,expectedReturn) || (!strcmp(expectedReturn,"c") && !strcmp(actual,"B")));
    if(!result)return NO;
    if(expectedArgument){memset(type,0,sizeof type);method_getArgumentType(method,2,type,sizeof type);actual=AQUnqualifiedObjCType(type);if(actual[0]!=expectedArgument[0])return NO;}
    Dl_info owner;IMP implementation=method_getImplementation(method);
    return dladdr((void *)implementation,&owner) && owner.dli_fname && strstr(owner.dli_fname,"/Safari.framework/");
}

static BOOL AQUnsignedNumber(id value,uint32_t *result,BOOL allowZero) {
    if(![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID())return NO;
    const char *type=[value objCType];if(!type || !strchr("cCsSiIlLqQ",type[0]))return NO;
    unsigned long long number=[value unsignedLongLongValue];
    if((!allowZero && !number) || number>UINT32_MAX || [value longLongValue]<0)return NO;
    if(result)*result=(uint32_t)number;return YES;
}

static BOOL AQUUIDBytes(NSString *value,unsigned char bytes[16]) {
    if(![value isKindOfClass:[NSString class]] || [value length]!=36)return NO;
    const char *text=[value UTF8String];if(!text || strlen(text)!=36)return NO;
    unsigned output=0,high=0;BOOL haveHigh=NO;
    for(unsigned index=0;index<36;index++){
        if(index==8 || index==13 || index==18 || index==23){if(text[index]!='-')return NO;continue;}
        int digit=text[index]>='0'&&text[index]<='9'?text[index]-'0':text[index]>='A'&&text[index]<='F'?text[index]-'A'+10:text[index]>='a'&&text[index]<='f'?text[index]-'a'+10:-1;
        if(digit<0)return NO;if(!haveHigh){high=(unsigned)digit;haveHigh=YES;}else{if(output>=16)return NO;bytes[output++]=(unsigned char)((high<<4)|digit);haveHigh=NO;}
    }
    return output==16 && !haveHigh;
}

static NSString *AQUUID5(const unsigned char namespaceBytes[16],NSData *name) {
    if(!name)return nil;CC_SHA1_CTX context;unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1_Init(&context);CC_SHA1_Update(&context,namespaceBytes,16);CC_SHA1_Update(&context,[name bytes],(CC_LONG)[name length]);CC_SHA1_Final(digest,&context);
    digest[6]=(digest[6]&0x0f)|0x50;digest[8]=(digest[8]&0x3f)|0x80;
    return [NSString stringWithFormat:@"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
            digest[0],digest[1],digest[2],digest[3],digest[4],digest[5],digest[6],digest[7],digest[8],digest[9],digest[10],digest[11],digest[12],digest[13],digest[14],digest[15]];
}

static NSString *AQDerivedDeviceID(NSString *nativeID) {
    unsigned char namespaceBytes[16];if(!AQUUIDBytes(@"97FD4D6E-A5C7-4C72-A990-0E80B1D796F1",namespaceBytes))return nil;
    return AQUUID5(namespaceBytes,[[nativeID uppercaseString] dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO]);
}

static NSString *AQDerivedTabID(NSString *nativeID,uint32_t identifier) {
    NSString *device=AQDerivedDeviceID(nativeID);unsigned char namespaceBytes[16];if(!AQUUIDBytes(device,namespaceBytes))return nil;
    NSMutableData *name=[NSMutableData dataWithBytes:"native-tab\0" length:11];
    NSData *number=[[NSString stringWithFormat:@"%u",identifier] dataUsingEncoding:NSUTF8StringEncoding];[name appendData:number];
    return AQUUID5(namespaceBytes,name);
}

static BOOL AQDigestText(CC_SHA256_CTX *context,id value) {
    if(![value isKindOfClass:[NSString class]])return NO;NSData *data=[value dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if(!data || [data length]>UINT32_MAX)return NO;uint32_t length=CFSwapInt32HostToBig((uint32_t)[data length]);
    CC_SHA256_Update(context,&length,sizeof length);CC_SHA256_Update(context,[data bytes],(CC_LONG)[data length]);return YES;
}

static NSString *AQSnapshotDigest(NSDictionary *snapshot) {
    if(![snapshot isKindOfClass:[NSDictionary class]] || ![[snapshot objectForKey:@"Version"] isEqual:@2])return nil;
    id tabs=[snapshot objectForKey:@"Tabs"],date=[snapshot objectForKey:@"LastModified"];
    if(![tabs isKindOfClass:[NSArray class]] || [tabs count]>10000 || ![date isKindOfClass:[NSDate class]])return nil;
    CC_SHA256_CTX context;CC_SHA256_Init(&context);const char prefix[]="AQSafariCloseSnapshot";
    CC_SHA256_Update(&context,prefix,sizeof prefix);uint32_t version=CFSwapInt32HostToBig(2);CC_SHA256_Update(&context,&version,sizeof version);
    if(!AQDigestText(&context,[snapshot objectForKey:@"Account"]) || !AQDigestText(&context,[snapshot objectForKey:@"DeviceID"]) || !AQDigestText(&context,[snapshot objectForKey:@"DeviceName"]))return nil;
    NSTimeInterval seconds=[date timeIntervalSinceReferenceDate];if(!isfinite(seconds) || seconds>LLONG_MAX/1000000.0 || seconds<LLONG_MIN/1000000.0)return nil;
    uint64_t micros=CFSwapInt64HostToBig((uint64_t)((int64_t)llround(seconds*1000000.0)));CC_SHA256_Update(&context,&micros,sizeof micros);
    uint32_t count=CFSwapInt32HostToBig((uint32_t)[tabs count]);CC_SHA256_Update(&context,&count,sizeof count);
    NSMutableSet *seen=[NSMutableSet set];
    for(id tab in tabs){
        uint32_t identifier;if(![tab isKindOfClass:[NSDictionary class]] || !AQUnsignedNumber([tab objectForKey:@"Identifier"],&identifier,NO))return nil;
        NSNumber *number=[NSNumber numberWithUnsignedInt:identifier];if([seen containsObject:number])return nil;[seen addObject:number];
        uint32_t big=CFSwapInt32HostToBig(identifier);CC_SHA256_Update(&context,&big,sizeof big);
        if(!AQDigestText(&context,[tab objectForKey:@"Title"]) || !AQDigestText(&context,[tab objectForKey:@"URL"]))return nil;
    }
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];CC_SHA256_Final(bytes,&context);NSMutableString *result=[NSMutableString stringWithCapacity:64];
    for(unsigned index=0;index<sizeof bytes;index++)[result appendFormat:@"%02X",bytes[index]];return result;
}

static id AQReadPrivatePlistAtPath(NSString *path) {
    int fd=[path isKindOfClass:[NSString class]]?open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW):-1;struct stat info;
    BOOL valid=fd>=0 && !fstat(fd,&info) && S_ISREG(info.st_mode) && info.st_uid==getuid() && !(info.st_mode&077) && info.st_size>0 && info.st_size<=4*1024*1024;
    NSMutableData *data=valid?[NSMutableData dataWithLength:(NSUInteger)info.st_size]:nil;char *output=[data mutableBytes];size_t left=[data length];
    while(valid && left){ssize_t count=read(fd,output,left);if(count<0 && errno==EINTR)continue;if(count<=0){valid=NO;break;}output+=count;left-=count;}
    if(fd>=0)close(fd);if(!valid)return nil;return [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
}

static NSArray *AQValidateCloseQueue(id queue,NSString *account,NSString *device,NSString *digest,NSArray *identities,NSArray *liveItems) {
    if(![queue isKindOfClass:[NSDictionary class]] || ![[queue objectForKey:@"Version"] isEqual:@1] || ![[queue objectForKey:@"Account"] isEqual:account] || ![[queue objectForKey:@"DeviceID"] isEqual:device] || ![[queue objectForKey:@"SnapshotDigest"] isEqual:digest] || ![identities isKindOfClass:[NSArray class]] || ![liveItems isKindOfClass:[NSArray class]])return nil;
    id requests=[queue objectForKey:@"Requests"];if(![requests isKindOfClass:[NSArray class]] || [requests count]>1000)return nil;
    NSMutableArray *result=[NSMutableArray array];NSMutableSet *records=[NSMutableSet set];
    for(id request in requests){
        if(![request isKindOfClass:[NSDictionary class]] || [request count]!=5)return nil;
        id record=[request objectForKey:@"RecordID"],uuid=[request objectForKey:@"TabUUID"],url=[request objectForKey:@"TabURL"];uint32_t index,identifier;
        if(![record isKindOfClass:[NSString class]] || ![record length] || [record length]>1024 || [records containsObject:record] ||
           ![uuid isKindOfClass:[NSString class]] || [uuid length]!=36 || ![url isKindOfClass:[NSString class]] || ![url length] || [url length]>131072 ||
           !AQUnsignedNumber([request objectForKey:@"Index"],&index,YES) || index>=[identities count] || !AQUnsignedNumber([request objectForKey:@"Identifier"],&identifier,NO))return nil;
        id identity=[identities objectAtIndex:index],item=[identity objectForKey:@"Item"];BOOL live=NO;for(id candidate in liveItems)if(candidate==item){live=YES;break;}
        if(![[identity objectForKey:@"TabUUID"] isEqual:uuid] || ![[identity objectForKey:@"URL"] isEqual:url] || [[identity objectForKey:@"Identifier"] unsignedIntValue]!=identifier || !item || !live || ![item respondsToSelector:NSSelectorFromString(@"URLString")] || ![((id(*)(id,SEL))objc_msgSend)(item,NSSelectorFromString(@"URLString")) isEqual:url])return nil;
        [records addObject:record];NSMutableDictionary *validated=[request mutableCopy];[validated setObject:item forKey:@"Item"];
        [validated setObject:account forKey:@"Account"];[validated setObject:device forKey:@"DeviceID"];[validated setObject:digest forKey:@"SnapshotDigest"];[result addObject:validated];[validated release];
    }
    return result;
}

static BOOL AQInvokeNativeClose(id controller,id item) {
    SEL close=NSSelectorFromString(@"tryToCloseTab:");
    if(!controller || !item || !AQCloseControllerClass || !AQNativeClose || ![controller isKindOfClass:AQCloseControllerClass] || class_getMethodImplementation([controller class],close)!=AQNativeClose)return NO;
    @try {((void(*)(id,SEL,id))AQNativeClose)(controller,close,item);return YES;}
    @catch(NSException *exception) {(void)exception;return NO;}
}

static NSDictionary *AQAcknowledgementIfClosed(NSDictionary *pending,NSDictionary *snapshot,NSArray *identities,NSArray *liveItems) {
    id item=[pending objectForKey:@"Item"];
    if(!item || ![liveItems isKindOfClass:[NSArray class]])return nil;for(id live in liveItems)if(live==item)return nil;
    if(![[snapshot objectForKey:@"Version"] isEqual:@2] || ![[snapshot objectForKey:@"Account"] isEqual:[pending objectForKey:@"Account"]] || ![AQDerivedDeviceID([snapshot objectForKey:@"DeviceID"]) isEqual:[pending objectForKey:@"DeviceID"]] || !AQSnapshotDigest(snapshot))return nil;
    for(id identity in identities)if([[identity objectForKey:@"TabUUID"] isEqual:[pending objectForKey:@"TabUUID"]])return nil;
    return @{ @"RecordID":[pending objectForKey:@"RecordID"],@"TabUUID":[pending objectForKey:@"TabUUID"],@"TabURL":[pending objectForKey:@"TabURL"],@"Identifier":[pending objectForKey:@"Identifier"] };
}

static BOOL AQPendingCloseWasRefused(NSDictionary *pending,NSString *digest,NSArray *identities,NSArray *liveItems) {
    if(![digest isKindOfClass:[NSString class]] || [digest isEqual:[pending objectForKey:@"SnapshotDigest"]] || ![identities isKindOfClass:[NSArray class]] || ![liveItems isKindOfClass:[NSArray class]])return NO;
    id uuid=[pending objectForKey:@"TabUUID"];
    for(id identity in identities){
        if(![[identity objectForKey:@"TabUUID"] isEqual:uuid])continue;id item=[identity objectForKey:@"Item"];
        for(id live in liveItems)if(live==item)return YES;
    }
    return NO;
}

static NSDictionary *AQNextCloseRequest(NSArray *requests,NSSet *refused) {
    for(id request in requests)if(![refused containsObject:[request objectForKey:@"RecordID"]])return request;
    return nil;
}

static void AQReconcileRefusedCloseRecords(NSArray *requests) {
    if(!AQRefusedCloseRecords || !requests)return;NSMutableSet *present=[NSMutableSet set];
    for(id request in requests){id record=[request objectForKey:@"RecordID"];if(record)[present addObject:record];}
    [AQRefusedCloseRecords intersectSet:present];
    if(![AQRefusedCloseRecords count]){[AQRefusedCloseRecords release];AQRefusedCloseRecords=nil;}
}

static BOOL AQValidAcknowledgement(id value) {
    if(![value isKindOfClass:[NSDictionary class]] || [value count]!=4)return NO;
    uint32_t identifier;id record=[value objectForKey:@"RecordID"],uuid=[value objectForKey:@"TabUUID"],url=[value objectForKey:@"TabURL"];
    return [record isKindOfClass:[NSString class]] && [record length] && [record length]<=1024 &&
           [uuid isKindOfClass:[NSString class]] && [uuid length]==36 && [url isKindOfClass:[NSString class]] && [url length] && [url length]<=131072 && AQUnsignedNumber([value objectForKey:@"Identifier"],&identifier,NO);
}

static NSDictionary *AQMergeAcknowledgement(id existing,NSString *account,NSString *device,NSDictionary *acknowledgement) {
    if(![account isKindOfClass:[NSString class]] || ![account length] || ![device isKindOfClass:[NSString class]] || ![device length] || !AQValidAcknowledgement(acknowledgement))return nil;
    NSArray *old=@[];
    if(existing){
        if(![existing isKindOfClass:[NSDictionary class]] || ![[existing objectForKey:@"Version"] isEqual:@1] || ![[existing objectForKey:@"Account"] isEqual:account] || ![[existing objectForKey:@"DeviceID"] isEqual:device])return nil;
        old=[existing objectForKey:@"Acknowledgements"];if(![old isKindOfClass:[NSArray class]] || [old count]>1000)return nil;
    }
    NSMutableArray *result=[NSMutableArray array];NSMutableSet *records=[NSMutableSet set];BOOL present=NO;
    for(id item in old){
        if(!AQValidAcknowledgement(item))return nil;id record=[item objectForKey:@"RecordID"];
        if([records containsObject:record])return nil;[records addObject:record];[result addObject:item];
        if([record isEqual:[acknowledgement objectForKey:@"RecordID"]]){if(![item isEqual:acknowledgement])return nil;present=YES;}
    }
    if(!present){if([result count]>=1000)return nil;[result addObject:acknowledgement];}
    return @{ @"Version":@1,@"Account":account,@"DeviceID":device,@"Acknowledgements":result };
}

static BOOL AQWritePrivatePlistAtPath(NSString *path,id value) {
    NSString *directory=[path stringByDeletingLastPathComponent];struct stat info;
    if(lstat([directory fileSystemRepresentation],&info) || !S_ISDIR(info.st_mode) || info.st_uid!=getuid() || (info.st_mode&077))return NO;
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:value format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];if(![data length] || [data length]>4*1024*1024)return NO;
    NSString *temporary=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"close-ack-%@.new",[[NSProcessInfo processInfo] globallyUniqueString]]];
    int fd=open([temporary fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);if(fd<0)return NO;
    const char *bytes=[data bytes];size_t left=[data length];BOOL ok=YES;
    while(left){ssize_t count=write(fd,bytes,left);if(count<0 && errno==EINTR)continue;if(count<=0){ok=NO;break;}bytes+=count;left-=count;}
    if(fsync(fd))ok=NO;if(close(fd))ok=NO;
    if(ok)ok=!rename([temporary fileSystemRepresentation],[path fileSystemRepresentation]);if(!ok)unlink([temporary fileSystemRepresentation]);return ok;
}

static NSArray *AQCloseIdentitiesForSnapshot(NSDictionary *snapshot,NSArray *identities) {
    NSArray *tabs=[snapshot objectForKey:@"Tabs"];
    if(!AQSnapshotDigest(snapshot) || ![identities isKindOfClass:[NSArray class]] || [tabs count]!=[identities count])return nil;
    NSMutableArray *result=[NSMutableArray arrayWithCapacity:[tabs count]];
    for(NSUInteger index=0;index<[tabs count];index++){
        id tab=[tabs objectAtIndex:index],identity=[identities objectAtIndex:index];uint32_t identifier;
        if(!AQUnsignedNumber([tab objectForKey:@"Identifier"],&identifier,NO) || ![[identity objectForKey:@"Identifier"] isEqual:[tab objectForKey:@"Identifier"]] || ![[identity objectForKey:@"URL"] isEqual:[tab objectForKey:@"URL"]] || ![identity objectForKey:@"Item"])return nil;
        NSString *uuid=AQDerivedTabID([snapshot objectForKey:@"DeviceID"],identifier);if(!uuid)return nil;
        [result addObject:@{ @"Identifier":[tab objectForKey:@"Identifier"],@"URL":[tab objectForKey:@"URL"],@"TabUUID":uuid,@"Item":[identity objectForKey:@"Item"] }];
    }
    return result;
}

static id AQControllerForItem(id item) {
    SEL ordered=NSSelectorFromString(@"orderedTabViewItems");
    for(id window in [NSApp windows]){
        id controller=[window windowController];if(!AQCloseControllerClass || ![controller isKindOfClass:AQCloseControllerClass] || ![controller respondsToSelector:ordered])continue;id items=((id(*)(id,SEL))objc_msgSend)(controller,ordered);
        if(![items isKindOfClass:[NSArray class]])continue;for(id candidate in items)if(candidate==item)return controller;
    }
    return nil;
}

static BOOL AQStoreAcknowledgement(NSDictionary *acknowledgement,NSString *account,NSString *device) {
    NSString *path=[AQCloudTabsStateDirectory() stringByAppendingPathComponent:@"close-ack.plist"];struct stat info;id existing=nil;
    if(!lstat([path fileSystemRepresentation],&info)){existing=AQReadPrivatePlistAtPath(path);if(!existing)return NO;}
    else if(errno!=ENOENT)return NO;
    NSDictionary *merged=AQMergeAcknowledgement(existing,account,device,acknowledgement);return merged && AQWritePrivatePlistAtPath(path,merged);
}

static NSArray *AQCaptureTabIdentities(id store,const AQTabVector *vector,NSArray *items,Class stateClass) {
    if(!store || !vector || ![items isKindOfClass:[NSArray class]] || !stateClass || vector->size>vector->capacity || vector->size>10000 || (vector->size && !vector->data))return nil;
    SEL browserTab=NSSelectorFromString(@"browserTab"),eligible=NSSelectorFromString(@"_browserTabShouldBeSynced:");
    SEL initialize=NSSelectorFromString(@"initWithBrowserTab:"),identifier=NSSelectorFromString(@"tabIdentifier");
    NSMutableDictionary *byPointer=[NSMutableDictionary dictionary];
    for(id item in items){
        if(![item respondsToSelector:browserTab])return nil;
        void *pointer=((void *(*)(id,SEL))objc_msgSend)(item,browserTab);if(!pointer)return nil;
        NSValue *key=[NSValue valueWithPointer:pointer];if([byPointer objectForKey:key])return nil;[byPointer setObject:item forKey:key];
    }
    NSMutableSet *seen=[NSMutableSet set];NSMutableArray *result=[NSMutableArray array];
    for(unsigned index=0;index<vector->size;index++){
        void *pointer=vector->data[index];if(!pointer)return nil;
        if(!((BOOL(*)(id,SEL,void *))objc_msgSend)(store,eligible,pointer))continue;
        id item=[byPointer objectForKey:[NSValue valueWithPointer:pointer]];if(!item)return nil;
        id state=((id(*)(id,SEL,void *))objc_msgSend)([stateClass alloc],initialize,pointer);if(!state)return nil;
        unsigned value=((unsigned(*)(id,SEL))objc_msgSend)(state,identifier);[state release];
        NSNumber *number=[NSNumber numberWithUnsignedInt:value];if(!value || [seen containsObject:number])return nil;
        [seen addObject:number];[result addObject:@{@"Identifier":number,@"Item":item}];
    }
    return result;
}

static NSArray *AQPairTabIdentitySnapshot(NSDictionary *dictionary,NSArray *captured) {
    id tabs=[dictionary objectForKey:@"Tabs"];if(![tabs isKindOfClass:[NSArray class]] || ![captured isKindOfClass:[NSArray class]] || [tabs count]!=[captured count])return nil;
    NSMutableArray *result=[NSMutableArray arrayWithCapacity:[tabs count]];
    for(NSUInteger index=0;index<[tabs count];index++){
        id tab=[tabs objectAtIndex:index],entry=[captured objectAtIndex:index];
        id url=[tab isKindOfClass:[NSDictionary class]]?[tab objectForKey:@"URL"]:nil,item=[entry objectForKey:@"Item"],number=[entry objectForKey:@"Identifier"];
        if(![url isKindOfClass:[NSString class]] || ![number isKindOfClass:[NSNumber class]] || ![item respondsToSelector:NSSelectorFromString(@"URLString")])return nil;
        id live=((id(*)(id,SEL))objc_msgSend)(item,NSSelectorFromString(@"URLString"));if(![url isEqual:live])return nil;
        [result addObject:@{@"Identifier":number,@"URL":url,@"Item":item}];
    }
    return result;
}

static NSArray *AQLiveTabItems(void) {
    NSMutableArray *result=[NSMutableArray array];SEL ordered=NSSelectorFromString(@"orderedTabViewItems");
    for(id window in [NSApp windows]){
        id controller=[window windowController];if(![controller respondsToSelector:ordered])continue;
        id items=((id(*)(id,SEL))objc_msgSend)(controller,ordered);if(![items isKindOfClass:[NSArray class]])return nil;
        [result addObjectsFromArray:items];
    }
    return result;
}

static id AQDictionaryForTabs(id self,SEL command,AQTabVector *vector) {
    id dictionary=((id(*)(id,SEL,AQTabVector *))AQNativeDictionaryForTabs)(self,command,vector);
    NSArray *captured=AQCaptureTabIdentities(self,vector,AQLiveTabItems(),NSClassFromString(@"BrowserTabPersistentState"));
    NSArray *paired=[dictionary isKindOfClass:[NSDictionary class]]?AQPairTabIdentitySnapshot(dictionary,captured):nil;
    @synchronized(NSClassFromString(@"AQSafariTabsAdapter")){
        [AQTabIdentitySnapshot release];AQTabIdentitySnapshot=[paired copy];
        [AQTabIdentityDictionary release];AQTabIdentityDictionary=paired?[dictionary retain]:nil;
    }
    return dictionary;
}

@interface AQSafariTabsAdapter : NSObject
+ (id)devicesForStore:(id)store native:(id)native;
+ (BOOL)installForCurrentProcess;
+ (void)startEvents;
+ (void)cacheChanged;
+ (void)requestRefresh;
+ (void)requestTabsRefresh;
+ (void)requestBookmarksRefresh;
+ (void)requestHistoryRefresh;
+ (BOOL)requestRefreshForAccount:(NSString *)expectedAccount;
+ (void)startForCurrentProcess;
+ (void)applicationDidLaunch:(NSNotification *)notification;
+ (void)savedDictionary:(id)dictionary forKey:(id)key;
+ (void)removedDictionaryForKey:(id)key;
+ (void)processCloseRequests;
+ (void)finishPendingClose;
@end


static id AQGetter(id self,SEL command) {
    id native=((id(*)(id,SEL))AQNativeGetter)(self,command);
    return [AQSafariTabsAdapter devicesForStore:self native:native];
}

static void AQShown(id self,SEL cmd,id notification) {
    ((void(*)(id,SEL,id))AQNativeShow)(self,cmd,notification);[AQSafariTabsAdapter requestTabsRefresh];
}
static void AQToggleCloudTabs(id self,SEL cmd,id sender) {
    [AQSafariTabsAdapter requestTabsRefresh];((void(*)(id,SEL,id))AQNativeToggle)(self,cmd,sender);
}
static void AQChanged(id self,SEL cmd,id notification) {
    ((void(*)(id,SEL,id))AQNativeChange)(self,cmd,notification);[AQSafariTabsAdapter requestTabsRefresh];
}
static void AQSaved(id self,SEL cmd) {
    ((void(*)(id,SEL))AQNativeSave)(self,cmd);[AQSafariTabsAdapter requestTabsRefresh];
}
static void AQAccountChanged(id self,SEL cmd,id notification) {
    ((void(*)(id,SEL,id))AQNativeAccount)(self,cmd,notification);
    @synchronized([AQSafariTabsAdapter class]){[AQCurrentCloseSnapshot release];AQCurrentCloseSnapshot=nil;[AQCurrentCloseIdentities release];AQCurrentCloseIdentities=nil;[AQCurrentSnapshotDigest release];AQCurrentSnapshotDigest=nil;[AQPendingClose release];AQPendingClose=nil;}
    [AQSafariTabsAdapter cacheChanged];[AQSafariTabsAdapter requestRefresh];
    Class bookmarks=NSClassFromString(@"AQSafariBookmarksAdapter");if(bookmarks)((void(*)(id,SEL))objc_msgSend)(bookmarks,NSSelectorFromString(@"startEvents"));
}
static void AQHistoryChanged(id self,SEL cmd,BOOL removals) {
    ((void(*)(id,SEL,BOOL))AQNativeHistoryChanged)(self,cmd,removals);
    Class adapter=NSClassFromString(@"AQSafariHistoryAdapter");if(adapter)((void(*)(id,SEL))objc_msgSend)(adapter,NSSelectorFromString(@"nativeChanged"));
}
static void AQHistoryTitleChanged(id self,SEL cmd,void *item) {
    ((void(*)(id,SEL,void *))AQNativeHistoryTitle)(self,cmd,item);
    Class adapter=NSClassFromString(@"AQSafariHistoryAdapter");if(adapter)((void(*)(id,SEL))objc_msgSend)(adapter,NSSelectorFromString(@"nativeChanged"));
}
static BOOL AQOtherDevice(id self,SEL selector) {
    BOOL native=((BOOL(*)(id,SEL))AQNativeOtherDevice)(self,selector);
    if(native || tf_flag("disable-safari-cloudtabs"))return native;
    @synchronized([AQSafariTabsAdapter class]) {AQRefresh();return AQDevices.count>0;}
}
static void AQBridgeDeviceRegistration(void) {
    Class cls=NSClassFromString(@"CloudTabStore");SEL selector=NSSelectorFromString(@"_atLeastOneOtherActiveDeviceIsRegistered");
    Method method=class_getInstanceMethod(cls,selector);char type[8]={0};Dl_info owner;
    if(!method || method_getNumberOfArguments(method)!=2)return;
    method_getReturnType(method,type,sizeof type);if(strcmp(type,"c") && strcmp(type,"B"))return;
    IMP implementation=method_getImplementation(method);
    if(!dladdr((void *)implementation,&owner) || !owner.dli_fname || !strstr(owner.dli_fname,"/Safari.framework/"))return;
    AQNativeOtherDevice=method_setImplementation(method,(IMP)AQOtherDevice);
}
static void AQScheduleForModernDevices(void) {
    if(!AQNativeOtherDevice || !AQDevices.count)return;
    id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));
    SEL active=NSSelectorFromString(@"_atLeastOneOtherActiveDeviceIsRegistered");
    // Bring the existing native scheduler up to date when only modern devices
    // are registered. Its ordinary timer and coalescing behavior remain intact.
    if(!((BOOL(*)(id,SEL))AQNativeOtherDevice)(store,active) && [store respondsToSelector:NSSelectorFromString(@"saveTabsForCurrentDeviceSoon")])
        ((void(*)(id,SEL))objc_msgSend)(store,NSSelectorFromString(@"saveTabsForCurrentDeviceSoon"));
}
static void AQHook(const char *className,const char *selector,unsigned arguments,IMP replacement,IMP *original) {
    Class cls=objc_getClass(className);Method m=cls?class_getInstanceMethod(cls,sel_registerName(selector)):NULL;
    if(!m || method_getNumberOfArguments(m)!=arguments) return;
    char type[8]={0};method_getReturnType(m,type,sizeof type);if(strcmp(type,"v")) return;
    Dl_info owner;IMP implementation=method_getImplementation(m);
    if(!dladdr((void *)implementation,&owner) || !owner.dli_fname || !strstr(owner.dli_fname,"/Safari.framework/")) return;
    *original=method_setImplementation(m,replacement);
}
static BOOL AQBridgeTabIdentity(void) {
    if(AQNativeDictionaryForTabs)return YES;
    Class store=NSClassFromString(@"CloudTabStore"),state=NSClassFromString(@"BrowserTabPersistentState");
    Class item=NSClassFromString(@"BrowserTabViewItem"),controller=NSClassFromString(@"BrowserWindowControllerMac");
    SEL dictionary=NSSelectorFromString(@"_dictionaryForCurrentDeviceWithBrowserTabs:");
    if(!AQMethodMatchesSafari(store,dictionary,3,"@","^") ||
       !AQMethodMatchesSafari(store,NSSelectorFromString(@"_browserTabShouldBeSynced:"),3,"c","^") ||
       !AQMethodMatchesSafari(state,NSSelectorFromString(@"initWithBrowserTab:"),3,"@","^") ||
       !AQMethodMatchesSafari(state,NSSelectorFromString(@"tabIdentifier"),2,"I",NULL) ||
       !AQMethodMatchesSafari(item,NSSelectorFromString(@"browserTab"),2,"^",NULL) ||
       !AQMethodMatchesSafari(item,NSSelectorFromString(@"URLString"),2,"@",NULL) ||
       !AQMethodMatchesSafari(controller,NSSelectorFromString(@"orderedTabViewItems"),2,"@",NULL))return NO;
    AQNativeDictionaryForTabs=method_setImplementation(class_getInstanceMethod(store,dictionary),(IMP)AQDictionaryForTabs);
    SEL close=NSSelectorFromString(@"tryToCloseTab:");AQCloseBridgeAvailable=AQMethodMatchesSafari(controller,close,3,"v","@");
    if(AQCloseBridgeAvailable){AQCloseControllerClass=controller;AQNativeClose=method_getImplementation(class_getInstanceMethod(controller,close));}
    else {AQCloseControllerClass=Nil;AQNativeClose=NULL;}
    return AQNativeDictionaryForTabs!=NULL;
}
static void AQEnsureWorker(void *unused) {
    (void)unused;
    char *arguments[]={"aquatransport-bootstrap","--user-features",NULL};
    pid_t child=0;
    int error=posix_spawn(&child,"/usr/share/aquatransport/aquatransport-bootstrap",NULL,NULL,arguments,*_NSGetEnviron());
    if(!error) {int status;while(waitpid(child,&status,0)<0 && errno==EINTR) {}}
    __sync_lock_test_and_set(&AQBootstrapPending,0);
}
static void AQDeliver(void *unused) {(void)unused;[AQSafariTabsAdapter cacheChanged];}
static void AQUpdated(CFNotificationCenterRef center,void *observer,CFStringRef name,const void *object,CFDictionaryRef info) {
    (void)center;(void)observer;(void)name;(void)object;(void)info;
    dispatch_async_f(dispatch_get_main_queue(),NULL,AQDeliver);
}

@implementation AQSafariTabsAdapter
+ (void)startForCurrentProcess {
    if(![[[NSBundle mainBundle] bundleIdentifier] isEqual:@"com.apple.Safari"] || ![NSThread isMainThread])return;
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(applicationDidLaunch:) name:NSApplicationDidFinishLaunchingNotification object:nil];
    if([[NSRunningApplication currentApplication] isFinishedLaunching])[self applicationDidLaunch:nil];
}
+ (void)applicationDidLaunch:(NSNotification *)notification {
    (void)notification;
    [[NSNotificationCenter defaultCenter] removeObserver:self name:NSApplicationDidFinishLaunchingNotification object:nil];
    [self startEvents];
}
+ (void)savedDictionary:(id)dictionary forKey:(id)key {
    if(![NSThread isMainThread] || tf_flag("disable-safari-cloudtabs") || ![dictionary isKindOfClass:[NSDictionary class]] || ![key isKindOfClass:[NSString class]])return;
    CFPropertyListRef identifier=CFPreferencesCopyValue(CFSTR("SyncedTabsDeviceUUID"),CFSTR("com.apple.Safari"),kCFPreferencesCurrentUser,kCFPreferencesCurrentHost);
    BOOL own=identifier && CFGetTypeID(identifier)==CFStringGetTypeID() && [key isEqual:(NSString *)identifier];
    if(identifier)CFRelease(identifier);if(!own)return;
    NSString *account=AQCurrentAccount();if(!account.length)return;
    id name=[dictionary objectForKey:@"DeviceName"];
    id tabs=[dictionary objectForKey:@"Tabs"],modified=[dictionary objectForKey:@"LastModified"];
    if(![name isKindOfClass:[NSString class]] || ![name length] || [name length]>1024 || ![tabs isKindOfClass:[NSArray class]] || [tabs count]>10000 || ![modified isKindOfClass:[NSDate class]])return;
    NSArray *identities=nil;@synchronized(self){if(dictionary==AQTabIdentityDictionary)identities=[AQTabIdentitySnapshot copy];}
    BOOL exact=identities && [identities count]==[tabs count];
    NSMutableArray *clean=[NSMutableArray array];
    for(NSUInteger index=0;index<[tabs count];index++) {
        id tab=[tabs objectAtIndex:index];
        if(![tab isKindOfClass:[NSDictionary class]]){[identities release];return;}
        id title=[tab objectForKey:@"Title"],url=[tab objectForKey:@"URL"];
        if(![title isKindOfClass:[NSString class]] || [title length]>65536 || ![url isKindOfClass:[NSString class]] || [url length]>131072){[identities release];return;}
        if(exact){id entry=[identities objectAtIndex:index];if(![[entry objectForKey:@"URL"] isEqual:url] || ![[entry objectForKey:@"Identifier"] isKindOfClass:[NSNumber class]])exact=NO;}
        [clean addObject:@{@"Title":title,@"URL":url}];
    }
    if(exact){
        NSMutableArray *identified=[NSMutableArray arrayWithCapacity:[clean count]];
        for(NSUInteger index=0;index<[clean count];index++){
            NSDictionary *tab=[clean objectAtIndex:index],*entry=[identities objectAtIndex:index];
            [identified addObject:@{@"Title":[tab objectForKey:@"Title"],@"URL":[tab objectForKey:@"URL"],@"Identifier":[entry objectForKey:@"Identifier"]}];
        }
        clean=identified;
    }
    NSString *directory=AQCloudTabsStateDirectory();struct stat info;
    NSDictionary *snapshot=@{@"Version":exact?@2:@1,@"Account":account,@"DeviceID":key,@"DeviceName":name,@"Tabs":clean,@"LastModified":modified};
    NSArray *closeIdentities=exact?AQCloseIdentitiesForSnapshot(snapshot,identities):nil;NSString *closeDigest=closeIdentities?AQSnapshotDigest(snapshot):nil;
    [identities release];
    if(lstat(directory.fileSystemRepresentation,&info) || !S_ISDIR(info.st_mode) || info.st_uid!=getuid() || (info.st_mode&077))return;
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:snapshot format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
    if(!data.length || data.length>4*1024*1024)return;
    NSString *temporary=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"local-tabs-%@.new",[[NSUUID UUID] UUIDString]]];
    int fd=open(temporary.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);if(fd<0)return;
    const char *bytes=data.bytes;size_t left=data.length;BOOL ok=YES;
    while(left) {ssize_t count=write(fd,bytes,left);if(count<0 && errno==EINTR)continue;if(count<=0){ok=NO;break;}bytes+=count;left-=count;}
    if(fsync(fd))ok=NO;close(fd);
    if(ok)ok=!rename(temporary.fileSystemRepresentation,[[directory stringByAppendingPathComponent:@"local-tabs.plist"] fileSystemRepresentation]);
    if(!ok)unlink(temporary.fileSystemRepresentation);
    if(ok){
        @synchronized(self){
            BOOL sameScope=[[AQCurrentCloseSnapshot objectForKey:@"Account"] isEqual:[snapshot objectForKey:@"Account"]] && [[AQCurrentCloseSnapshot objectForKey:@"DeviceID"] isEqual:[snapshot objectForKey:@"DeviceID"]];
            [AQCurrentCloseSnapshot release];AQCurrentCloseSnapshot=closeIdentities?[snapshot copy]:nil;
            [AQCurrentCloseIdentities release];AQCurrentCloseIdentities=[closeIdentities copy];
            [AQCurrentSnapshotDigest release];AQCurrentSnapshotDigest=[closeDigest copy];
            if(!closeIdentities || !sameScope){[AQPendingClose release];AQPendingClose=nil;[AQRefusedCloseRecords release];AQRefusedCloseRecords=nil;}
        }
        [self startEvents];[self finishPendingClose];[self processCloseRequests];[self requestTabsRefresh];
    }
}
+ (void)removedDictionaryForKey:(id)key {
    id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));
    if(![store respondsToSelector:NSSelectorFromString(@"_currentDeviceName")])return;
    id name=((id(*)(id,SEL))objc_msgSend)(store,NSSelectorFromString(@"_currentDeviceName"));
    if(name)[self savedDictionary:@{@"DeviceName":name,@"LastModified":[NSDate date],@"Tabs":@[]} forKey:key];
}
+ (void)finishPendingClose {
    if(![NSThread isMainThread])return;NSDictionary *pending=nil,*snapshot=nil;NSArray *identities=nil;NSString *digest=nil;
    @synchronized(self){pending=[AQPendingClose copy];snapshot=[AQCurrentCloseSnapshot copy];identities=[AQCurrentCloseIdentities copy];digest=[AQCurrentSnapshotDigest copy];}
    if(!pending || !snapshot || !identities){[pending release];[snapshot release];[identities release];[digest release];return;}
    NSArray *liveItems=AQLiveTabItems();NSDictionary *acknowledgement=AQAcknowledgementIfClosed(pending,snapshot,identities,liveItems);
    BOOL stored=acknowledgement && AQStoreAcknowledgement(acknowledgement,[pending objectForKey:@"Account"],[pending objectForKey:@"DeviceID"]);
    if(stored){@synchronized(self){if(AQPendingClose==pending || [AQPendingClose isEqual:pending]){[AQPendingClose release];AQPendingClose=nil;}}[self requestTabsRefresh];}
    else if(!acknowledgement && AQPendingCloseWasRefused(pending,digest,identities,liveItems)){
        @synchronized(self){if(AQPendingClose==pending || [AQPendingClose isEqual:pending]){if(!AQRefusedCloseRecords)AQRefusedCloseRecords=[[NSMutableSet alloc] init];if([AQRefusedCloseRecords count]<1000)[AQRefusedCloseRecords addObject:[pending objectForKey:@"RecordID"]];[AQPendingClose release];AQPendingClose=nil;}}
    }
    [pending release];[snapshot release];[identities release];[digest release];
}
+ (void)processCloseRequests {
    if(![NSThread isMainThread] || !AQCloseBridgeAvailable || tf_flag("disable-safari-cloudtabs"))return;
    NSDictionary *snapshot=nil,*pending=nil;NSArray *identities=nil;NSString *digest=nil;
    @synchronized(self){snapshot=[AQCurrentCloseSnapshot copy];identities=[AQCurrentCloseIdentities copy];digest=[AQCurrentSnapshotDigest copy];pending=[AQPendingClose copy];}
    if(pending){[pending release];[snapshot release];[identities release];[digest release];[self finishPendingClose];return;}
    NSString *account=AQCurrentAccount(),*device=AQDerivedDeviceID([snapshot objectForKey:@"DeviceID"]);
    NSString *path=[AQCloudTabsStateDirectory() stringByAppendingPathComponent:@"close-requests.plist"];id queue=AQReadPrivatePlistAtPath(path);
    NSArray *liveItems=AQLiveTabItems();NSArray *requests=AQValidateCloseQueue(queue,account,device,digest,identities,liveItems);AQReconcileRefusedCloseRecords(requests);NSDictionary *request=AQNextCloseRequest(requests,AQRefusedCloseRecords);
    if(queue && !requests){
        id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));SEL save=NSSelectorFromString(@"saveTabsForCurrentDeviceSoon");if([store respondsToSelector:save])((void(*)(id,SEL))objc_msgSend)(store,save);
        [self requestTabsRefresh];
    }
    id item=[[request objectForKey:@"Item"] retain],controller=AQControllerForItem(item);
    if(request && item && controller){
        @synchronized(self){[AQPendingClose release];AQPendingClose=[request copy];}
        if(!AQInvokeNativeClose(controller,item)){@synchronized(self){[AQPendingClose release];AQPendingClose=nil;}}
        else {
            [self finishPendingClose];BOOL live=NO;for(id candidate in AQLiveTabItems())if(candidate==item){live=YES;break;}
            if(!live){id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));SEL save=NSSelectorFromString(@"saveTabsForCurrentDeviceSoon");if([store respondsToSelector:save])((void(*)(id,SEL))objc_msgSend)(store,save);}
        }
    }
    [item release];[snapshot release];[identities release];[digest release];
}
+ (id)devicesForStore:(id)store native:(id)native {
    if(tf_flag("disable-safari-cloudtabs") || ![store respondsToSelector:NSSelectorFromString(@"cloudTabsSupported")] || !((BOOL(*)(id,SEL))objc_msgSend)(store,NSSelectorFromString(@"cloudTabsSupported"))) return native;
    if([NSThread isMainThread]) [self startEvents];
    else [self performSelectorOnMainThread:@selector(startEvents) withObject:nil waitUntilDone:NO];
    @synchronized(self) {
        AQRefresh();
        if(!AQDevices.count) return native;
        NSMutableArray *result=[NSMutableArray array];NSMutableSet *identifiers=[NSMutableSet set];
        if([native isKindOfClass:[NSArray class]]) for(id device in native) {
            [result addObject:device];id identifier=[device valueForKey:@"uuid"];if(identifier) [identifiers addObject:identifier];
        }
        for(id device in AQDevices) if(![identifiers containsObject:[device valueForKey:@"uuid"]]) [result addObject:device];
        return result;
    }
}
+ (void)startEvents {
    if(AQEventsStarted || ![NSThread isMainThread]) return;
    AQEventsStarted=YES;
    NSString *name=[NSString stringWithFormat:@"org.aquatransport.cloudtabs.updated.%u",getuid()];
    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),NULL,AQUpdated,(CFStringRef)name,NULL,CFNotificationSuspensionBehaviorDeliverImmediately);
    AQHook("CloudTabsPopoverViewController","popoverWillShow:",3,(IMP)AQShown,&AQNativeShow);
    AQHook("BrowserWindowControllerMac","toggleCloudTabsPopover:",3,(IMP)AQToggleCloudTabs,&AQNativeToggle);
    AQHook("CloudTabStore","_keyValueStoreDidChangeExternally:",3,(IMP)AQChanged,&AQNativeChange);
    AQHook("CloudTabStore","saveTabsForCurrentDevice",2,(IMP)AQSaved,&AQNativeSave);
    AQHook("CloudTabStore","_iCloudLoggedInStateDidChange:",3,(IMP)AQAccountChanged,&AQNativeAccount);
    AQHook("GlobalHistoryObjC","entriesChangedIncludingRemovals:",3,(IMP)AQHistoryChanged,&AQNativeHistoryChanged);
    AQHook("GlobalHistoryObjC","titleDidChangeForItem:",3,(IMP)AQHistoryTitleChanged,&AQNativeHistoryTitle);
    BOOL identity=AQBridgeTabIdentity();
    AQBridgeDeviceRegistration();
    @synchronized(self) {AQRefresh();AQScheduleForModernDevices();}
    if(identity){
        id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));
        if([store respondsToSelector:NSSelectorFromString(@"saveTabsForCurrentDeviceSoon")])((void(*)(id,SEL))objc_msgSend)(store,NSSelectorFromString(@"saveTabsForCurrentDeviceSoon"));
    }
    Class bookmarks=NSClassFromString(@"AQSafariBookmarksAdapter");
    if(bookmarks)((void(*)(id,SEL))objc_msgSend)(bookmarks,NSSelectorFromString(@"startEvents"));
    Class history=NSClassFromString(@"AQSafariHistoryAdapter");
    if(history)((void(*)(id,SEL))objc_msgSend)(history,NSSelectorFromString(@"startEvents"));
    // The first getter may already be inside popoverWillShow when the lazy
    // module loads. Bridge that first access once; later reads use the cache.
    [self requestRefresh];
}
+ (BOOL)requestRefreshForFeature:(NSString *)feature account:(NSString *)expectedAccount {
    if(tf_flag("disable-safari-cloudtabs")) return NO;
    NSString *account=AQCurrentAccount();
    if(!account.length || (expectedAccount.length && ![expectedAccount isEqual:account])) return NO;
    NSString *name=feature.length?[NSString stringWithFormat:@"org.aquatransport.cloudtabs.%@.refresh.%u",feature,getuid()]:[NSString stringWithFormat:@"org.aquatransport.cloudtabs.refresh.%u",getuid()];
    notify_post(name.UTF8String);
    // Register through the existing coordinator in this GUI session. Calls
    // are coalesced while it runs; there is no login watcher or refresh timer.
    if(__sync_bool_compare_and_swap(&AQBootstrapPending,0,1))
        dispatch_async_f(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0),NULL,AQEnsureWorker);
    return YES;
}
+ (BOOL)requestRefreshForAccount:(NSString *)expectedAccount {return [self requestRefreshForFeature:nil account:expectedAccount];}
+ (void)requestRefresh {[self requestRefreshForFeature:nil account:nil];}
+ (void)requestTabsRefresh {[self requestRefreshForFeature:@"tabs" account:nil];}
+ (void)requestBookmarksRefresh {[self requestRefreshForFeature:@"bookmarks" account:nil];}
+ (void)requestHistoryRefresh {[self requestRefreshForFeature:@"history" account:nil];}
+ (void)cacheChanged {
    @synchronized(self) {AQRefresh();AQScheduleForModernDevices();}
    [self processCloseRequests];
    // A getter may already have read the new file before this completion
    // notification reaches the main queue. Still forward the change to views.
    id store=((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"CloudTabStore"),NSSelectorFromString(@"sharedCloudTabStore"));
    [[NSNotificationCenter defaultCenter] postNotificationName:@"SyncedCloudTabDevicesDidChangeNotification" object:store];
    Class bookmarks=NSClassFromString(@"AQSafariBookmarksAdapter");if(bookmarks)((void(*)(id,SEL))objc_msgSend)(bookmarks,NSSelectorFromString(@"startEvents"));
}
+ (BOOL)installForCurrentProcess {
    if(![[[NSBundle mainBundle] bundleIdentifier] isEqual:@"com.apple.Safari"]) return NO;
    @synchronized(self) {
        if(AQNativeGetter) return YES;
        Class store=NSClassFromString(@"CloudTabStore");
        Method method=class_getInstanceMethod(store,NSSelectorFromString(@"syncedCloudTabDevices"));
        if(!method || method_getNumberOfArguments(method)!=2) return NO;
        char type[8]={0};method_getReturnType(method,type,sizeof type);if(strcmp(type,"@")) return NO;
        AQNativeGetter=method_setImplementation(method,(IMP)AQGetter);
    }
    [self startEvents];[self cacheChanged];return YES;
}
@end

#include "preferences.inc"
#include "bookmarks.inc"
#include "history.inc"
