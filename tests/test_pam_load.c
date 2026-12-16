#include "test_util.h"

#include <dlfcn.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <string.h>

typedef int (*pam_auth_fn)(pam_handle_t *, int, int, const char **);
typedef int (*pam_setcred_fn)(pam_handle_t *, int, int, const char **);

int main(void)
{
    void *h = dlopen("build/pam_deskknock.so", RTLD_NOW);
    CHECK(h != NULL);
    if (!h) {
        fprintf(stderr, "%s\n", dlerror());
        return TEST_SUMMARY();
    }
    void *sym_auth = dlsym(h, "pam_sm_authenticate");
    void *sym_setcred = dlsym(h, "pam_sm_setcred");
    CHECK(sym_auth != NULL);
    CHECK(sym_setcred != NULL);

    pam_auth_fn auth = NULL;
    pam_setcred_fn setcred = NULL;
    memcpy(&auth, &sym_auth, sizeof(auth));
    memcpy(&setcred, &sym_setcred, sizeof(setcred));
    if (auth && setcred) {
        CHECK(setcred(NULL, 0, 0, NULL) == PAM_SUCCESS);
        const char *argv[] = { "conf=/nonexistent/deskknock-test.conf" };
        CHECK(auth(NULL, 0, 1, argv) == PAM_IGNORE);
        const char *argv2[] = { "conf=/nonexistent/deskknock-test.conf",
                                "bogus=1" };
        CHECK(auth(NULL, 0, 2, argv2) == PAM_IGNORE);
    }
    dlclose(h);
    return TEST_SUMMARY();
}
