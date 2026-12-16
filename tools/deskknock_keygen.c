/* Generate a P-256 key pair for pam_deskknock. */
#include "deskknock/crypto.h"
#include "deskknock/deskknock.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *f)
{
    fprintf(f,
            "Usage: deskknock-keygen [--private FILE] [--public FILE]\n"
            "\n"
            "Generates an ECDSA P-256 key pair for the simulator/tests.\n"
            "Production keys are generated inside the Android app's hardware-backed\n"
            "Keystore; its exported public key goes into /etc/pam_deskknock.conf\n"
            "(public_key_file or public_key_b64). The private key written here is\n"
            "used by deskknock-sim-phone.\n"
            "\n"
            "Defaults: --private ./deskknock_private.pem --public ./deskknock_public.pem\n");
}

int main(int argc, char **argv)
{
    const char *priv_path = "./deskknock_private.pem";
    const char *pub_path = "./deskknock_public.pem";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--private") == 0 && i + 1 < argc) {
            priv_path = argv[++i];
        } else if (strcmp(argv[i], "--public") == 0 && i + 1 < argc) {
            pub_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 ||
                   strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            usage(stderr);
            return 2;
        }
    }

    char err[256] = { 0 };
    EVP_PKEY *key = NULL;
    if (dk_generate_p256(&key, err, sizeof(err)) != 0) {
        fprintf(stderr, "keygen failed: %s\n", err);
        return 1;
    }
    if (dk_write_private_pem(key, priv_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "write private key failed: %s\n", err);
        EVP_PKEY_free(key);
        return 1;
    }
    if (dk_write_public_pem(key, pub_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "write public key failed: %s\n", err);
        EVP_PKEY_free(key);
        return 1;
    }

    char b64[2048];
    if (dk_spki_der_b64(key, b64, sizeof(b64), err, sizeof(err)) != 0) {
        fprintf(stderr, "encode public key failed: %s\n", err);
        EVP_PKEY_free(key);
        return 1;
    }
    EVP_PKEY_free(key);

    printf("Wrote private key (mode 0600): %s\n", priv_path);
    printf("Wrote public key:              %s\n\n", pub_path);
    printf("PAM config snippet:\n");
    printf("public_key_file = %s\n", pub_path);
    printf("# or:\n");
    printf("public_key_b64 = %s\n", b64);
    return 0;
}
