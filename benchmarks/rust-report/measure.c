// Linux-only benchmark launcher. A small parent avoids inheriting Python's RSS peak.
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    double start = now();
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        if (!freopen("/dev/null", "w", stdout)) _exit(1);
        execvp(argv[1], argv + 1);
        _exit(127);
    }
    struct rusage r;
    int status;
    if (wait4(pid, &status, 0, &r) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    double cpu = r.ru_utime.tv_sec + r.ru_stime.tv_sec +
                 (r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1e6;
    printf("%.6f %.6f %ld\n", now() - start, cpu, r.ru_maxrss);
    return 0;
}
