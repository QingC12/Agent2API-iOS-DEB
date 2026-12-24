/* libnohogs.dylib - raise this process's jetsam band so iOS does not kill
 * a launchd daemon at the default 18 MB InactiveHard (per-process-limit 40).
 * Injected via LC_LOAD_DYLIB into agent2api-server.nohogs.
 * Requires entitlements: com.apple.private.memorystatus (+ platform-application).
 */
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags,
                                void *buffer, size_t buffersize);
extern int proc_track_dirty(int pid, uint64_t dirty);

typedef struct {
    int32_t priority;
    uint64_t user_data;
} ms_prio_t;

static void nhlog(const char *tag, int rc, int err)
{
    const char *paths[3] = {
        "/var/mobile/agent2api/nohogs.log",
        "/tmp/nohogs.log",
        "/var/tmp/nohogs.log"
    };
    int i;
    for (i = 0; i < 3; i++) {
        FILE *f = fopen(paths[i], "a");
        if (!f) continue;
        fprintf(f, "%s pid=%d rc=%d errno=%d(%s)\n", tag, (int)getpid(), rc, err,
                err ? strerror(err) : "ok");
        fclose(f);
        return;
    }
}

__attribute__((constructor)) static void nohogs_init(void)
{
    pid_t me = getpid();
    int rc, e;
    ms_prio_t props;

    props.priority = 190; /* JETSAM_PRIORITY_CRITICAL */
    props.user_data = 0;
    errno = 0;
    rc = memorystatus_control(2 /* SET_PRIORITY_PROPERTIES */, (int32_t)me, 0,
                              &props, sizeof(props));
    e = errno;
    nhlog("SET_PRIORITY_PROPERTIES(190)", rc, e);

    errno = 0;
    rc = memorystatus_control(5 /* SET_JETSAM_HIGH_WATER_MARK */, (int32_t)me,
                              (uint32_t)-1, NULL, 0);
    e = errno;
    nhlog("SET_JETSAM_HIGH_WATER_MARK(-1)", rc, e);

    errno = 0;
    rc = memorystatus_control(16 /* SET_PROCESS_IS_MANAGED */, (int32_t)me, 0, NULL, 0);
    e = errno;
    nhlog("SET_PROCESS_IS_MANAGED(0)", rc, e);

    errno = 0;
    rc = memorystatus_control(18 /* SET_PROCESS_IS_FREEZABLE */, (int32_t)me, 0, NULL, 0);
    e = errno;
    nhlog("SET_PROCESS_IS_FREEZABLE(0)", rc, e);

    {
        int32_t mb = 1024;
        errno = 0;
        rc = memorystatus_control(6 /* SET_JETSAM_TASK_LIMIT */, (int32_t)me, 0,
                                  &mb, sizeof(mb));
        e = errno;
        nhlog("SET_JETSAM_TASK_LIMIT(1024MB)", rc, e);
    }

    errno = 0;
    rc = memorystatus_control(14 /* ELEVATED_INACTIVE_ENABLE */, (int32_t)me, 0, NULL, 0);
    e = errno;
    nhlog("ELEVATED_INACTIVE_ENABLE", rc, e);

    errno = 0;
    rc = proc_track_dirty((int)me, 0);
    e = errno;
    nhlog("proc_track_dirty(0)", rc, e);

    nhlog("DONE", 0, 0);
}
