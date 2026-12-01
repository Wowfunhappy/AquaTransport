/* Exercise the actual helper's HTTPS transport and provisioning code offline. */
#include <assert.h>
#define main aq_service_main
#include "../src/mac/aquatransport_anisette_service.m"
#undef main
#include "anisette-provision-fixture.h"

static BOOL pendingStableExecutableIdentity(const char *before, const char *after,
                                            uid_t trustedOwner, struct stat *identity) {
    return before && after && !strcmp(before, after) &&
        pendingExecutableIdentity(before, trustedOwner, identity);
}

static void testPendingExecutableIdentity(void) {
    const char *executable = "/usr/bin/true";
    char self[PROC_PIDPATHINFO_MAXSIZE], linkPath[PROC_PIDPATHINFO_MAXSIZE];
    struct stat expected, actual;
    assert(!lstat(executable, &expected));
    assert(pendingExecutableIdentity(executable, 0, &actual));
    assert(actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino);
    assert(pendingStableExecutableIdentity(executable, executable, 0, &actual));
    assert(!pendingStableExecutableIdentity(executable, "/different/executable", 0, &actual));

    assert(proc_pidpath(getpid(), self, sizeof self) > 0);
    assert(snprintf(linkPath, sizeof linkPath, "%s.pending-link", self) < sizeof linkPath);
    unlink(linkPath);
    assert(!symlink(executable, linkPath));
    assert(!pendingExecutableIdentity(linkPath, 0, &actual));
    unlink(linkPath);

    char insecure[128];
    assert(snprintf(insecure, sizeof insecure, "/tmp/aquatransport-insecure-executable-%u", (unsigned)getpid()) < sizeof insecure);
    int fd = open(insecure, O_WRONLY|O_CREAT|O_EXCL, 0700); assert(fd >= 0); close(fd);
    assert(!pendingExecutableIdentity(insecure, geteuid(), &actual));
    unlink(insecure);

    int pair[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    assert(pendingSetTimeouts(pair[0]));
    close(pair[0]); close(pair[1]);
    assert(!pendingSetTimeouts(-1));
    puts("PASS: pending peer executable identity rejects unstable, symlinked and insecure paths");
}

static void testPendingSocketClaim(void) {
    int pair[2], unrelated[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, unrelated));
    assert(pendingSocketClaim(pair[0], getpid(), pair[1], geteuid()));
    assert(!pendingSocketClaim(pair[0], getpid(), unrelated[1], geteuid()));
    assert(!pendingSocketClaim(pair[0], getpid(), pair[1], geteuid()+1));
    assert(!pendingSocketClaim(pair[0], -1, pair[1], geteuid()));
    close(pair[0]); close(pair[1]); close(unrelated[0]); close(unrelated[1]);
    puts("PASS: pending peer PID and descriptor are bound to the accepted Unix socket");
}

int main(void) {
    NSAutoreleasePool *pool = [NSAutoreleasePool new];
    testPendingExecutableIdentity();
    testPendingSocketClaim();
    testProvisioning();
    testRoutingRecovery();
    testSynchronization();
    [pool drain]; return 0;
}
