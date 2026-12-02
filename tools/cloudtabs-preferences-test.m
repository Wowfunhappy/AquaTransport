#import <Foundation/Foundation.h>
#include <spawn.h>
#include <dispatch/dispatch.h>
#include <objc/objc-auto.h>
#include <sys/wait.h>
#include <signal.h>
#include <stdint.h>
#include <assert.h>
static NSString *TestHome;
static NSString *fixtureHome(void) {return TestHome;}
static dispatch_semaphore_t started,finish;
static unsigned prepareCount,disableCount,killCount,userFeatureCount;
static int helperStatus;
static BOOL featureDisabled,deferPreferenceWrite;
static BOOL persistAccountOnFlagRead;
static unsigned persistAfterFlagReads;
static NSTimeInterval retryDelay;
static uintptr_t retryContextBits;
static dispatch_function_t retryFunction;
static unsigned retryScheduleCount;
#define RETRY_CONTEXT_MASK ((uintptr_t)0x5a17c3e9U)
static void preferences(BOOL enabled,NSString *account);
int tf_flag(const char *name) {
    (void)name;
    if(persistAccountOnFlagRead && persistAfterFlagReads && !--persistAfterFlagReads) {
        persistAccountOnFlagRead=NO;preferences(YES,@"fixture-account");
    }
    return featureDisabled;
}
static void fixtureRetrySchedule(NSTimeInterval delay,void *context,dispatch_function_t function) {
    assert(!retryFunction && !retryContextBits && delay==10);
#if __OBJC_GC__
    assert(malloc_zone_from_ptr(context)!=objc_collectableZone());
#endif
    retryDelay=delay;retryContextBits=((uintptr_t)context)^RETRY_CONTEXT_MASK;retryFunction=function;retryScheduleCount++;
}
static int fixtureSpawn(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attr,char *const args[],char *const env[]) {
    (void)actions;(void)attr;(void)env;
    assert(!strcmp(path,"/usr/share/aquatransport/aquatransport-bootstrap"));
    if(!strcmp(args[1],"--safari-prepare")) {
        assert(!strcmp(args[2],"fixture-account"));prepareCount++;*pid=41;
        dispatch_semaphore_signal(started);
    } else if(!strcmp(args[1],"--safari-disable")) {disableCount++;*pid=42;}
    else {assert(!strcmp(args[1],"--user-features"));userFeatureCount++;*pid=43;}
    return 0;
}
static pid_t fixtureWait(pid_t pid,int *status,int options) {
    (void)options;
    if(pid==41) {assert(!dispatch_semaphore_wait(finish,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)));*status=helperStatus<<8;}
    else *status=0;
    return pid;
}
static int fixtureKill(pid_t pid,int signal) {
    assert(pid==-41 && signal==SIGTERM);killCount++;helperStatus=3;dispatch_semaphore_signal(finish);return 0;
}
#define NSHomeDirectory fixtureHome
#define posix_spawn fixtureSpawn
#define waitpid fixtureWait
#define kill fixtureKill
#define AQ_CLOUDTABS_RETRY_SCHEDULE fixtureRetrySchedule
#include "../src/mac/cloudtabs/AQSafariTabs.m"
#undef NSHomeDirectory
#undef posix_spawn
#undef waitpid
#undef kill
#undef AQ_CLOUDTABS_RETRY_SCHEDULE

static void preferences(BOOL enabled,NSString *account) {
    NSDictionary *record=@{@"LoggedIn":@YES,@"AccountDSID":account,@"Services":@[@{@"Name":@"BOOKMARKS",@"Enabled":@(enabled)}]};
    assert([@{@"Accounts":@[record]} writeToFile:[TestHome stringByAppendingPathComponent:@"Library/Preferences/MobileMeAccounts.plist"] atomically:YES]);
}
@interface FixtureService : NSObject {
@public BOOL enabled;unsigned updates,commits;
}
- (BOOL)isEnabled;
- (void)reconcileEnableStatus;
- (void)_updateUI;
@end
@implementation FixtureService
- (BOOL)isEnabled {return enabled;}
- (void)reconcileEnableStatus {updates++;}
- (void)_updateUI {updates++;}
@end
static void nativeSet(id value,SEL selector,BOOL enabled) {
    assert(selector==sel_registerName("_setEnabled:"));
    FixtureService *service=value;service->enabled=enabled;service->commits++;
    if(!deferPreferenceWrite)preferences(enabled,@"fixture-account");
}
static void drain(void) {
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:5];
    while(AQServiceOperations.count || AQBootstrapPending) {
        assert(deadline.timeIntervalSinceNow>0);
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
}
static void begin(FixtureService *service) {
    [AQSafariPreferencesAdapter setService:service enabled:YES native:nativeSet];
    assert(!dispatch_semaphore_wait(started,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)));
    assert(!service->enabled); // Never commit before authorization completes.
}
static FixtureService *beginDeferred(void) {
    FixtureService *service=[[[FixtureService alloc] init] autorelease];
    preferences(NO,@"fixture-account");deferPreferenceWrite=YES;
    begin(service);helperStatus=0;dispatch_semaphore_signal(finish);drain();
    deferPreferenceWrite=NO;return service;
}
static void runRetry(void) {
    assert(retryFunction && retryContextBits && retryDelay==10);dispatch_function_t function=retryFunction;
#if __OBJC_GC__
    [[NSGarbageCollector defaultCollector] collectExhaustively];
#endif
    void *context=(void *)(retryContextBits^RETRY_CONTEXT_MASK);
    retryFunction=NULL;retryContextBits=0;retryDelay=0;function(context);drain();
}
int main(void) { @autoreleasepool {
    char temporary[]="/private/tmp/aquatransport-preferences.XXXXXX";assert(mkdtemp(temporary));TestHome=[NSString stringWithUTF8String:temporary];
    assert([[NSFileManager defaultManager] createDirectoryAtPath:[TestHome stringByAppendingPathComponent:@"Library/Preferences"] withIntermediateDirectories:YES attributes:nil error:NULL]);
    started=dispatch_semaphore_create(0);finish=dispatch_semaphore_create(0);
    FixtureService *service=[[[FixtureService alloc] init] autorelease];
    preferences(NO,@"fixture-account");
    assert(!prepareCount); // Observation alone does not initialize existing sessions.
    begin(service);helperStatus=3;dispatch_semaphore_signal(finish);drain();
    assert(!service->enabled && disableCount==1 && service->updates==2);
    begin(service);helperStatus=1;dispatch_semaphore_signal(finish);drain();
    assert(!service->enabled && disableCount==2);
    begin(service);helperStatus=0;dispatch_semaphore_signal(finish);drain();
    assert(service->enabled && prepareCount==3);
    [AQSafariPreferencesAdapter setService:service enabled:YES native:nativeSet];drain();
    assert(prepareCount==3); // No setup because an already-enabled state was seen.
    [AQSafariPreferencesAdapter setService:service enabled:NO native:nativeSet];drain();
    assert(!service->enabled && disableCount==3);
    begin(service);assert(prepareCount==4);
    [AQSafariPreferencesAdapter setService:service enabled:NO native:nativeSet];drain();
    assert(!service->enabled && killCount==1 && disableCount==4);
    begin(service);preferences(NO,@"changed-account");helperStatus=0;dispatch_semaphore_signal(finish);drain();
    assert(!service->enabled && disableCount==5); // Late completion cannot enable a different account.

    unsigned schedules=retryScheduleCount,workers=userFeatureCount;
    FixtureService *immediate=[[[FixtureService alloc] init] autorelease];preferences(NO,@"fixture-account");
    begin(immediate);helperStatus=0;dispatch_semaphore_signal(finish);drain();
    assert(immediate->enabled && retryScheduleCount==schedules && userFeatureCount==workers+1);
    workers++;

    FixtureService *racing=[[[FixtureService alloc] init] autorelease];preferences(NO,@"fixture-account");deferPreferenceWrite=YES;
    begin(racing);persistAccountOnFlagRead=YES;persistAfterFlagReads=3;
    helperStatus=0;dispatch_semaphore_signal(finish);drain();deferPreferenceWrite=NO;
    assert(racing->enabled && retryScheduleCount==schedules && userFeatureCount==++workers);

    FixtureService *settled=beginDeferred();assert(settled->enabled && retryScheduleCount==++schedules && userFeatureCount==workers);
    preferences(YES,@"fixture-account");runRetry();assert(retryScheduleCount==schedules && userFeatureCount==++workers);

    FixtureService *missing=beginDeferred();assert(missing->enabled && retryScheduleCount==++schedules);
    runRetry();assert(retryScheduleCount==schedules && userFeatureCount==workers);

    FixtureService *disabled=beginDeferred();assert(disabled->enabled && retryScheduleCount==++schedules);
    preferences(YES,@"fixture-account");featureDisabled=YES;runRetry();featureDisabled=NO;
    assert(retryScheduleCount==schedules && userFeatureCount==workers);

    FixtureService *changed=beginDeferred();assert(changed->enabled && retryScheduleCount==++schedules);
    preferences(YES,@"changed-account");runRetry();
    assert(retryScheduleCount==schedules && userFeatureCount==workers);

    unsigned preparations=prepareCount;
    featureDisabled=YES;
    [AQSafariPreferencesAdapter setService:service enabled:YES native:nativeSet];drain();
    assert(service->enabled && prepareCount==preparations);
    assert([[NSFileManager defaultManager] removeItemAtPath:TestHome error:NULL]);
    puts("PASS: Safari enable commits only after success; one-shot persistence retry, cancellation, failure, account changes and disable/re-enable stay isolated");
}return 0;}
