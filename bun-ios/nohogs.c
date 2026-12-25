/* libnohogs.dylib (nh2) - raise this process's jetsam band on iOS.
 *
 * Exact call sequence verified on iPhone 17.3.1 RootHide by the
 * workbuddy-ios-daemon project (patch 0009-jetsam-self-raise.patch):
 *   syscall(440, 6, pid, 256<<20, NULL, 0)      SET_JETSAM_TASK_LIMIT
 *   syscall(440, 2, pid, 0, &props{180,0,0}, 16) SET_PRIORITY_PROPERTIES
 *   syscall(440, 14, pid, 0, NULL, 0)            ELEVATED_INACTIVE_ENABLE
 *
 * The nh1 version wrongly called libSystem's _memorystatus_control with
 * flags=0 and the size in a buffer, so the limit was never raised.
 * This version uses raw syscall 440 with flags = byte limit.
 *
 * Requires entitlements: com.apple.private.memorystatus + platform-application.
 */
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#define SYS_MEMORystatus_CONTROL 440
#define CMD_SET_PRIORITY_PROPERTIES 2
#define CMD_SET_JETSAM_TASK_LIMIT 6
#define CMD_ELEVATED_INACTIVE_ENABLE 14

typedef struct {
    int32_t priority;
    int32_t pad;
    uint64_t user_data;
} ms_prio_t;

static void nhlog(const char *tag, long rc, int err)
{
    const char *paths[4] = {
        "/var/mobile/agent2api/nohogs.log",
        "/tmp/iosmem.log",
        "/var/tmp/iosmem.log",
        "/private/var/tmp/iosmem.log"
    };
    int i;
    for (i = 0; i < 4; i++) {
        FILE *f = fopen(paths[i], "a");
        if (!f) continue;
        fprintf(f, "%s pid=%d rc=%ld errno=%d(%s)\n", tag, (int)getpid(), rc,
                err, err ? strerror(err) : "ok");
        fclose(f);
    }
}

__attribute__((constructor)) static void nohogs_init(void)
{
    pid_t me = getpid();
    long rc;
    ms_prio_t props;

    errno = 0;
    rc = syscall(SYS_MEMORystatus_CONTROL, CMD_SET_JETSAM_TASK_LIMIT, (int)me,
                 (uint32_t)(256u << 20), (void *)0, (size_t)0);
    nhlog("SET_JETSAM_TASK_LIMIT(256MB)", rc, errno);

    props.priority = 180;
    props.pad = 0;
    props.user_data = 0;
    errno = 0;
    rc = syscall(SYS_MEMORystatus_CONTROL, CMD_SET_PRIORITY_PROPERTIES, (int)me,
                 (uint32_t)0, &props, sizeof(props));
    nhlog("SET_PRIORITY_PROPERTIES(180)", rc, errno);

    errno = 0;
    rc = syscall(SYS_MEMORystatus_CONTROL, CMD_ELEVATED_INACTIVE_ENABLE, (int)me,
                 (uint32_t)0, (void *)0, (size_t)0);
    nhlog("ELEVATED_INACTIVE_ENABLE", rc, errno);

    nhlog("DONE", 0, 0);
}
