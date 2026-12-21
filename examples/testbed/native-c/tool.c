/*
 * INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
 * Build:  cc -g -fsanitize=address,undefined -o tool tool.c
 * Usage:  ./tool <command> <argument>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN 32
#define SLOTS 16

/* V24 stack buffer overflow: strcpy without a length check */
void set_name(const char *name) {
    char buf[NAME_LEN];
    strcpy(buf, name);
    printf("name=%s\n", buf);
}

/* S13 safe: length checked first */
void set_name_safe(const char *name) {
    char buf[NAME_LEN];
    if (strlen(name) >= NAME_LEN) {
        return;
    }
    strcpy(buf, name);
    printf("name=%s\n", buf);
}

/* V25 out-of-bounds write: wrong check (> instead of >=), negatives allowed */
void store(int slot, int value) {
    int table[SLOTS];
    if (slot > SLOTS) {
        return;
    }
    table[slot] = value;
    printf("%d\n", table[0]);
}

/* V26 externally controlled format string */
void log_message(const char *msg) {
    printf(msg);
    printf("\n");
}

/* S14 safe: constant format */
void log_message_safe(const char *msg) {
    printf("%s\n", msg);
}

/* V27 division by zero */
int ratio(int a, int b) {
    return a / b;
}

/* V28 OS command injection */
void lookup(const char *host) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "nslookup %s", host);
    system(cmd);
}

/* V29 off-by-one in a loop (<= instead of <) */
void clear(int n) {
    int arr[8];
    if (n > 8) {
        return;
    }
    for (int i = 0; i <= n; i++) {
        arr[i] = 0;
    }
}

/* S24 safe for ANY n: needs up to 100 iterations, far beyond the unrolling (inductive invariant) */
void fill(int n) {
    int big[100];
    if (n > 100) {
        return;
    }
    for (int i = 0; i < n; i++) {
        big[i] = i;
    }
}

/* V46 out-of-bounds write at the 100th iteration (i + 1 == 100) */
void fill_shifted(int n) {
    int big[100];
    if (n > 100) {
        return;
    }
    for (int i = 0; i < n; i++) {
        big[i + 1] = i;
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: %s <command> <argument>\n", argv[0]);
        return 1;
    }
    const char *cmd = argv[1];
    const char *arg = argv[2];
    if (strcmp(cmd, "name") == 0) {
        set_name(arg);
    } else if (strcmp(cmd, "name-safe") == 0) {
        set_name_safe(arg);
    } else if (strcmp(cmd, "store") == 0) {
        store(atoi(arg), 1);
    } else if (strcmp(cmd, "log") == 0) {
        log_message(arg);
    } else if (strcmp(cmd, "log-safe") == 0) {
        log_message_safe(arg);
    } else if (strcmp(cmd, "ratio") == 0) {
        printf("%d\n", ratio(100, atoi(arg)));
    } else if (strcmp(cmd, "lookup") == 0) {
        lookup(arg);
    } else if (strcmp(cmd, "clear") == 0) {
        clear(atoi(arg));
    } else if (strcmp(cmd, "fill") == 0) {
        fill(atoi(arg));
    } else if (strcmp(cmd, "fill-shifted") == 0) {
        fill_shifted(atoi(arg));
    }
    return 0;
}
