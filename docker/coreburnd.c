/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, expert
 * tier. NX + canary + PIE + partial RELRO this time. All four are
 * still beside the point: this is a use-after-free, and none of
 * them touch the heap or a dangling pointer.
 *
 * NEW allocates a `struct profile { void (*greet)(int); char
 * name[32]; }` and stores it in a per-connection pointer. FREE frees
 * it -- but never clears the pointer. GREET still calls through it
 * unconditionally. NOTE <len>\n<data> allocates a same-size (40
 * byte) buffer and copies attacker bytes straight into it; glibc's
 * tcache hands that allocation the very chunk FREE just released, so
 * NOTE's payload becomes the dangling profile's actual bytes. Craft
 * the first 8 bytes as a function pointer and the next few as a
 * checkpoint marker, then GREET calls whatever you put there.
 *
 * STAT leaks the live profile's own `greet` pointer (its default
 * value, before any reclaim) so the PIE base is always computable
 * without touching this tier's actual bug at all -- the leak is
 * just "ask the service what handler it's using right now."
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7606

struct profile {
    void (*greet)(int fd);
    char name[32];
};

#define CHECKPOINT_MARK "UAFCKPT1"

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-expert-useafterfree";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static void default_greet(int fd) {
    send_line(fd, "Hello from the default profile handler.\n");
}

static void win_shell(int fd) {
    char f4[64];
    hlc_flag(4, f4, sizeof(f4));
    char msg[256];
    int ml = snprintf(msg, sizeof(msg),
        "WIN: profile handler hijacked via a reclaimed UAF chunk. Flag 4: %s\n"
        "Spawning a shell on this connection...\n", f4);
    write(fd, msg, ml);
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "/bin/sh -i <&%d >&%d 2>&%d", fd, fd, fd);
    system(cmd);
    close(fd);
    _exit(0);
}

/* Never called directly -- this is the forged function pointer's
 * target. Referenced here (unreachable) only so the linker keeps it
 * in the final binary at a discoverable symbol/address. */
static void (*keep_win_shell_symbol)(int) __attribute__((used)) = win_shell;

static void handle_client(int fd) {
    struct profile *prof = NULL;
    int checkpoint_awarded = 0;

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (expert/useafterfree build) ===\n"
        "Recon flag: %s\n"
        "NX + canary + PIE + partial RELRO on this build. Challenge binary:\n"
        "GET /coreburnd on the file port.\n"
        "Commands: HELP, NEW, STAT, FREE, GREET, NOTE <len>\\n<data>\n",
        f1);
    send_line(fd, banner);

    char line[128];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "NEW -- allocate a profile. STAT -- show its handler pointer.\n"
                          "FREE -- release it. GREET -- invoke its handler.\n"
                          "NOTE <len>\\n<data> -- allocate a same-size scratch buffer.\n");
        } else if (strncmp(line, "NEW", 3) == 0) {
            if (prof != NULL) {
                send_line(fd, "ERR profile already exists\n");
                continue;
            }
            prof = malloc(sizeof(struct profile));
            prof->greet = default_greet;
            snprintf(prof->name, sizeof(prof->name), "guest");
            send_line(fd, "ok\n");
        } else if (strncmp(line, "STAT", 4) == 0) {
            if (prof == NULL) {
                send_line(fd, "ERR no profile\n");
                continue;
            }
            char msg[128];
            snprintf(msg, sizeof(msg), "handler=%p name=%.32s\n",
                     (void *)prof->greet, prof->name);
            send_line(fd, msg);
        } else if (strncmp(line, "FREE", 4) == 0) {
            if (prof == NULL) {
                send_line(fd, "ERR no profile\n");
                continue;
            }
            free(prof); /* VULN: prof is never cleared -- a dangling pointer survives */
            send_line(fd, "ok (profile freed)\n");
        } else if (strncmp(line, "GREET", 5) == 0) {
            if (prof == NULL) {
                send_line(fd, "ERR no profile\n");
                continue;
            }
            prof->greet(fd); /* VULN: called through unconditionally, even if prof
                                 is dangling and its bytes are now attacker-controlled */
        } else if (strncmp(line, "NOTE ", 5) == 0) {
            unsigned int len = 0;
            if (sscanf(line + 5, "%u", &len) != 1 || len == 0 || len > sizeof(struct profile)) {
                send_line(fd, "ERR usage: NOTE <len 1..40>\\n<data>\n");
                continue;
            }
            char scratch[sizeof(struct profile)];
            memset(scratch, 0, sizeof(scratch));
            if (readn(fd, scratch, len) < 0) break;
            /* Same-size allocation as the profile struct -- glibc's tcache
             * hands back the chunk FREE just released, so this write lands
             * directly on the dangling `prof` pointer's own memory. */
            void *note = malloc(sizeof(struct profile));
            memcpy(note, scratch, len);
            send_line(fd, "ok\n");

            if (!checkpoint_awarded && prof != NULL &&
                memcmp((void *)prof + offsetof(struct profile, name), CHECKPOINT_MARK, 8) == 0) {
                checkpoint_awarded = 1;
                char f3[64];
                hlc_flag(3, f3, sizeof(f3));
                char msg[128];
                snprintf(msg, sizeof(msg), "CHECKPOINT: reclaimed chunk under your control. Flag 3: %s\n", f3);
                send_line(fd, msg);
            }
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
