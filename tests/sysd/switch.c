/* SPDX-License-Identifier: BSD-2-Clause */
/* A server that starts as root and becomes another user, as varnishd does (tests/sysd):
   switch full|euid|stay UID ACTION..., ACTION: dlopen'd paths, or `exec` PROGRAM ARGS... */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    uid_t uid = (uid_t)atoi(argv[2]);
    pid_t pid = fork();
    if (pid) {
        int st;
        waitpid(pid, &st, 0);
        return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    }
    close_range(3, ~0U, 0);
    if (!strcmp(argv[1], "full") && setuid(uid)) return 3;
    if (!strcmp(argv[1], "euid") && setresuid(-1, uid, -1)) return 3;
    if (!strcmp(argv[3], "exec")) {
        execv(argv[4], argv + 4);
        return 4;
    }
    for (int i = 3; i < argc; i++) {
        void *h = dlopen(argv[i], RTLD_NOW);
        int (*id)(void) = h ? (int (*)(void))dlsym(h, "test_id") : 0;
        printf("%s: %s %d\n", argv[i], h ? "loaded" : dlerror(), id ? id() : 0);
        fflush(stdout);
    }
    return 0;
}
