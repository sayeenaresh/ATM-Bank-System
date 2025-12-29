#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/bn.h>

static int write_key(FILE *f, const unsigned char *key, size_t len) {
    if (fprintf(f, "KEY ") < 0) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (fprintf(f, "%02x", key[i]) < 0) {
            return 0;
        }
    }
    if (fprintf(f, "\n") < 0) {
        return 0;
    }
    return 1;
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Usage:  init <filename>\n");
        return 62;
    }

    const char *base = argv[1];

    char atm_path[1024];
    char bank_path[1024];

    if (snprintf(atm_path, sizeof(atm_path), "%s.atm", base) >= (int)sizeof(atm_path) ||
        snprintf(bank_path, sizeof(bank_path), "%s.bank", base) >= (int)sizeof(bank_path)) {
        printf("Error creating initialization files\n");
        return 64;
    }

    if (access(atm_path, F_OK) == 0 || access(bank_path, F_OK) == 0) {
        printf("Error:  one of the files already exists\n");
        return 63;
    }

    unsigned char key[32];
    if (RAND_bytes(key, sizeof(key)) != 1) {
        printf("Error creating initialization files\n");
        return 64;
    }

    RSA *rsa = NULL;
    BIGNUM *num = NULL;

    rsa = RSA_new();
    num = BN_new();
    if (!rsa || !num) {
        RSA_free(rsa);
        BN_free(num);
        printf("Error creating initialization files\n");
        return 64;
    }

    if (BN_set_word(num, RSA_F4) != 1) {
        RSA_free(rsa);
        BN_free(num);
        printf("Error creating initialization files\n");
        return 64;
    }

    if (RSA_generate_key_ex(rsa, 1024, num, NULL) != 1) {
        RSA_free(rsa);
        BN_free(num);
        printf("Error creating initialization files\n");
        return 64;
    }

    BN_free(num);

    FILE *fatm = fopen(atm_path, "w");
    if (!fatm) {
        printf("Error creating initialization files\n");
        RSA_free(rsa);
        return 64;
    }

    FILE *fbank = fopen(bank_path, "w");
    if (!fbank) {
        fclose(fatm);
        printf("Error creating initialization files\n");
        RSA_free(rsa);
        return 64;
    }

    if (!write_key(fatm, key, sizeof(key))) {
        fclose(fatm);
        fclose(fbank);
        RSA_free(rsa);
        printf("Error creating initialization files\n");
        return 64;
    }

    if (PEM_write_RSA_PUBKEY(fatm, rsa) != 1) {
        fclose(fatm);
        fclose(fbank);
        RSA_free(rsa);
        printf("Error creating initialization files\n");
        return 64;
    }

    if (!write_key(fbank, key, sizeof(key))) {
        fclose(fatm);
        fclose(fbank);
        RSA_free(rsa);
        printf("Error creating initialization files\n");
        return 64;
    }

    if (PEM_write_RSAPrivateKey(fbank, rsa, NULL, NULL, 0, NULL, NULL) != 1) {
        fclose(fatm);
        fclose(fbank);
        RSA_free(rsa);
        printf("Error creating initialization files\n");
        return 64;
    }

    RSA_free(rsa);

    if (fclose(fatm) != 0 || fclose(fbank) != 0) {
        printf("Error creating initialization files\n");
        return 64;
    }

    printf("Successfully initialized bank state\n");
    return 0;
}