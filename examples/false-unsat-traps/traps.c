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
