/*
 * safe_server.c - the same functions as vuln_server.c, fixed.
 * BEL should PROVE that the forbidden zones are unreachable.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN 64
#define SLOTS 10

int is_admin(const char *user);
void delete_record(int id);

int average(int total, int count) {
    if (count == 0) {
        return 0;
    }
    return total / count;
}

void greet(const char *name) {
    char buf[NAME_LEN];
    if (strlen(name) >= sizeof(buf)) {
        return;
    }
    strcpy(buf, name);
    printf("Hello %s\n", buf);
}

void set_score(int slot, int value) {
    int scores[SLOTS];
    if (slot < 0 || slot >= SLOTS) {
        return;
    }
    scores[slot] = value;
}

void reset(int n) {
    int arr[4];
    for (int i = 0; i < n && i < 4; i++) {
        arr[i] = 0;
    }
}

void ping(const char *host) {
    char cmd[128];
    if (strchr(host, ';') || strchr(host, '|') || strchr(host, '&') || strchr(host, '`') ||
        strchr(host, '$') || strchr(host, '(') || strchr(host, ')') || strchr(host, '<') ||
        strchr(host, '>') || strchr(host, '\n') || strchr(host, '\r')) {
        return;
    }
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    system(cmd);
}

void remove_user(const char *user, int id) {
    if (!is_admin(user)) {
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
