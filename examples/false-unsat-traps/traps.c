/* INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
 * Anti false-UNSAT suite, C part: integer arithmetic that the mathematical integers of the solver
 * would wrongly accept. */
#include <stdlib.h>
#include <string.h>

/* T10 signed integer overflow in a size computation (n = 600000000): undefined behaviour,
 * in practice a small allocation followed by a heap overflow */
char *alloc_records(int n) {
    if (n <= 0) {
        return 0;
    }
    int size = n * 4;
    return malloc(size);
}

/* S10 safe: n is bounded before the multiplication */
char *alloc_records_safe(int n) {
    if (n <= 0 || n > 100000) {
        return 0;
    }
    int size = n * 4;
    return malloc(size);
}

/* T11 overflow in an offset: count + 1 wraps at INT_MAX */
int next_slot(int count) {
    if (count < 0) {
        return 0;
    }
    return count + 1;
}

/* T18 a negative length passes a check made only from above: memcpy takes a size_t, so -1 is 2^64-1 */
void copy_name(const char *src, int len) {
    char buf[32];
    if (len > 32) {
        return;
    }
    memcpy(buf, src, len);
}

/* S18 safe: the length is checked from both sides */
void copy_name_safe(const char *src, int len) {
    char buf[32];
    if (len < 0 || len > 32) {
        return;
    }
    memcpy(buf, src, len);
}

/* T19 unsigned wrap-around defeats the check: off = 1, len = 4294967295 makes off + len == 0 */
void copy_at(const char *src, unsigned int off, unsigned int len) {
    char buf[64];
    if (off + len > 64) {
        return;
    }
    memcpy(buf, src, len);
}

/* S19 safe: idx is converted to size_t for the comparison, so a negative idx fails it */
char char_at(int idx) {
    char buf[16];
    memset(buf, 'a', sizeof(buf));
    if (idx < sizeof(buf)) {
        return buf[idx];
    }
    return 0;
}
