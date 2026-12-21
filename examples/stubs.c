/* Stub implementations, only used to build vuln_server.c / safe_server.c
 * and reproduce the witnesses with AddressSanitizer. */
#include <stdio.h>

int is_admin(const char *user) {
    (void)user;
    return 0;   /* nobody is admin: a correct check must block */
}

void delete_record(int id) {
    printf("[stub] delete_record(%d) EXECUTED\n", id);
}
