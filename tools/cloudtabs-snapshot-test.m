#import <Foundation/Foundation.h>
#include <spawn.h>
#include <assert.h>
static NSString *TestHome;
static NSString *fixtureHome(void){return TestHome;}
static CFPropertyListRef fixturePreference(CFStringRef key,CFStringRef app,CFStringRef user,CFStringRef host) {
    (void)user;(void)host;assert(CFEqual(key,CFSTR("SyncedTabsDeviceUUID")) && CFEqual(app,CFSTR("com.apple.Safari")));
    return CFRetain(CFSTR("11111111-2222-4333-8444-555555555555"));
}
static int fixtureSpawn(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attrs,char *const args[],char *const env[]){(void)pid;(void)path;(void)actions;(void)attrs;(void)args;(void)env;return EACCES;}
static uint32_t fixtureNotify(const char *name){(void)name;return 0;}
int tf_flag(const char *name){(void)name;return 0;}
#define NSHomeDirectory fixtureHome
#define CFPreferencesCopyValue fixturePreference
#define posix_spawn fixtureSpawn
#define notify_post fixtureNotify
#include "../src/mac/cloudtabs/AQSafariTabs.m"
#undef NSHomeDirectory
int main(void){@autoreleasepool {
    char temporary[]="/private/tmp/aquatransport-snapshot.XXXXXX";assert(mkdtemp(temporary));TestHome=[NSString stringWithUTF8String:temporary];
    NSFileManager *files=[NSFileManager defaultManager];
    assert([files createDirectoryAtPath:[TestHome stringByAppendingPathComponent:@"Library/Preferences"] withIntermediateDirectories:YES attributes:nil error:NULL]);
    NSString *directory=AQCloudTabsStateDirectory();assert([files createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    assert(([@{@"Accounts":@[@{@"LoggedIn":@YES,@"AccountDSID":@"fixture",@"Services":@[@{@"Name":@"BOOKMARKS",@"Enabled":@YES}]}]} writeToFile:[TestHome stringByAppendingPathComponent:@"Library/Preferences/MobileMeAccounts.plist"] atomically:YES]));
    NSData *service=[@"synthetic" dataUsingEncoding:NSUTF8StringEncoding];
    assert([service writeToFile:[directory stringByAppendingPathComponent:@"bookmarks-service-keys.plist"] atomically:YES]);
    assert([service writeToFile:[directory stringByAppendingPathComponent:@"history-service-keys.plist"] atomically:YES]);
    assert(!chmod([[directory stringByAppendingPathComponent:@"bookmarks-service-keys.plist"] fileSystemRepresentation],0600));
    assert(!chmod([[directory stringByAppendingPathComponent:@"history-service-keys.plist"] fileSystemRepresentation],0600));
    NSString *session=[directory stringByAppendingPathComponent:@"session.plist"];
    assert(([@{@"dsid":@"server-fixture",@"localAccountDSID":@"fixture"} writeToFile:session atomically:YES]));assert(!chmod(session.fileSystemRepresentation,0600));
    assert([AQBookAccount() isEqual:@"fixture"]);assert([AQHistoryAccount() isEqual:@"fixture"]);
    assert([@{@"dsid":@"fixture"} writeToFile:session atomically:YES]);assert(!chmod(session.fileSystemRepresentation,0600));
    assert([AQBookAccount() isEqual:@"fixture"]);assert([AQHistoryAccount() isEqual:@"fixture"]);
    AQEventsStarted=YES;
    NSString *path=[directory stringByAppendingPathComponent:@"local-tabs.plist"],*own=@"11111111-2222-4333-8444-555555555555";
    NSDictionary *dictionary=@{@"DeviceName":@"Fixture Mac",@"LastModified":[NSDate date],@"Tabs":@[@{@"Title":@"Fixture",@"URL":@"https://example.invalid/"},@{@"Title":@"Native policy",@"URL":@"data:text/plain,caf\u00e9"}]};
    [AQSafariTabsAdapter savedDictionary:dictionary forKey:@"foreign-device"];assert(![files fileExistsAtPath:path]);
    [AQSafariTabsAdapter savedDictionary:dictionary forKey:own];
    NSDictionary *saved=[NSDictionary dictionaryWithContentsOfFile:path];assert([[saved objectForKey:@"Tabs"] count]==2);assert([[saved objectForKey:@"Account"] isEqual:@"fixture"]);
    struct stat info;assert(!lstat(path.fileSystemRepresentation,&info) && (info.st_mode&0777)==0600);
    NSData *before=[NSData dataWithContentsOfFile:path];assert(!chmod(directory.fileSystemRepresentation,0755));
    [AQSafariTabsAdapter savedDictionary:@{@"DeviceName":@"Changed",@"LastModified":[NSDate date],@"Tabs":@[]} forKey:own];
    assert([before isEqual:[NSData dataWithContentsOfFile:path]]);assert(!chmod(directory.fileSystemRepresentation,0700));
    while(AQBootstrapPending)[[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    assert([files removeItemAtPath:TestHome error:NULL]);
    puts("PASS: native snapshot identity/account scope, dual/legacy credentials, native URL policy, private permissions and no foreign-device export");
}return 0;}
