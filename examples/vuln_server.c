/*
 * vuln_server.c - test program with INTENTIONAL vulnerabilities.
 * Only for testing BEL: do not use this code in production.
 *
 * Build (optional, to reproduce the witnesses with AddressSanitizer):
 *   cc -g -fsanitize=address,undefined -o vuln_server vuln_server.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN 64
#define SLOTS 10

int is_admin(const char *user);
void delete_record(int id);

/* CWE-369: division by zero if count == 0 */
int average(int total, int count) {
    return total / count;
}

/* CWE-787: overflow if strlen(name) >= 64 */
void greet(const char *name) {
    char buf[NAME_LEN];
    strcpy(buf, name);
    printf("Hello %s\n", buf);
}

/* CWE-787: wrong check (> instead of >=) and no check for slot < 0 */
void set_score(int slot, int value) {
    int scores[SLOTS];
    if (slot > SLOTS) {
        return;
    }
    scores[slot] = value;
}

/* CWE-787: off-by-one in the loop (<= instead of <) */
void reset(int n) {
    int arr[4];
    for (int i = 0; i <= n; i++) {
        arr[i] = 0;
    }
}

/* CWE-78: attacker input concatenated into a shell command */
void ping(const char *host) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    system(cmd);
}

/* CWE-862: sensitive operation without an authorization check */
void remove_user(const char *user, int id) {
    if (strlen(user) == 0) {
        return;
    }
    delete_record(id);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: %s <command> <argument>\n", argv[0]);
        return 1;
    }
    char *op = argv[1];
    char *arg = argv[2];

    if (strcmp(op, "greet") == 0) {
        greet(arg);
    } else if (strcmp(op, "score") == 0) {
        set_score(atoi(arg), 100);
    } else if (strcmp(op, "avg") == 0) {
        printf("%d\n", average(100, atoi(arg)));
    } else if (strcmp(op, "reset") == 0) {
        reset(atoi(arg));
    } else if (strcmp(op, "ping") == 0) {
        ping(arg);
    } else if (strcmp(op, "remove") == 0) {
        remove_user(arg, 7);
    }
    return 0;
}
