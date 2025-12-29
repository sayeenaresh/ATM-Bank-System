#include "bank.h"
#include "ports.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <ctype.h>
#include "util/list.h"
#include "util/hash_table.h"
#include <openssl/evp.h>
#include <openssl/rand.h>


#define MAX_REMOTE_LINE 512
#define MAX_OPCODE_LEN  6 //"EXIST", "AUTH_", "BAL__", "WITHD" + null character
#define MAX_USER_LEN    251 //max username length + null character 
#define MAX_PIN_LEN     5 //max pin length + null character
#define MAX_AMT_LEN     11 //up to INT_MAX
#define ENC_BUF_LEN     2048 //ciphertext buffer
#define KEY_LEN 32
#define IV_LEN  12


Bank* bank_create()
{
    Bank *bank = (Bank*) malloc(sizeof(Bank));
    if(bank == NULL)
    {
        perror("Could not allocate Bank");
        exit(1);
    }

    // Set up the network state
    bank->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&bank->rtr_addr,sizeof(bank->rtr_addr));
    bank->rtr_addr.sin_family = AF_INET;
    bank->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&bank->bank_addr, sizeof(bank->bank_addr));
    bank->bank_addr.sin_family = AF_INET;
    bank->bank_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->bank_addr.sin_port = htons(BANK_PORT);
    bind(bank->sockfd,(struct sockaddr *)&bank->bank_addr,sizeof(bank->bank_addr));

    // Set up the protocol state
    // TODO set up more, as needed
    memset(bank->symmetric_key, 0, sizeof(bank->symmetric_key));
    bank->rsa_priv = NULL;
    bank->users = hash_table_create(101);
    return bank;
}

void bank_free(Bank *bank)
{
    if(bank != NULL)
    {
        hash_table_free(bank->users);
        if(bank->rsa_priv != NULL) {
            RSA_free(bank->rsa_priv);
        }
        close(bank->sockfd);
        free(bank);
    }
}

int read_file(const char *filename, unsigned char **data, size_t *len) {
    FILE *f = fopen(filename, "rb");
    if (!f) {
        return 0;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }

    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return 0;
    }
    rewind(f);

    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        return 0;
    }

    size_t read_len = fread(buf, 1, (size_t)sz, f);
    fclose(f);

    if (read_len != (size_t)sz) {
        free(buf);
        return 0;
    }

    *data = buf;
    *len = read_len;
    return 1;
}

int hex_to_bytes(const char *hex, unsigned char *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) {
        return 0;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte = 0;
        if (sscanf(hex + 2*i, "%2x", &byte) != 1) {
            return 0;
        }
        out[i] = (unsigned char)byte;
    }
    return 1;
}

int read_bank_init(const char *path, unsigned char sym_key[32], RSA **rsa_priv_out)
{
    unsigned char *buf = NULL;
    size_t len = 0;

    if (!read_file(path, &buf, &len)) {
        return 0;
    }

    size_t i;
    for (i = 0; i < len; i++) {
        if (buf[i] == '\n') break;
    }
    if (i == len) {
        free(buf);
        return 0;
    }

    char line[256];
    size_t line_len = (i < sizeof(line) - 1) ? i : (sizeof(line) - 1);
    memcpy(line, buf, line_len);
    line[line_len] = '\0';

    if (strncmp(line, "KEY ", 4) != 0) {
        free(buf);
        return 0;
    }

    char hexkey[65];
    if (sscanf(line + 4, "%64s", hexkey) != 1) {
        free(buf);
        return 0;
    }

    if (!hex_to_bytes(hexkey, sym_key, 32)) {
        free(buf);
        return 0;
    }

    unsigned char *pem_start = buf + i + 1;
    size_t pem_len = len - (i + 1);

    BIO *bio = BIO_new_mem_buf(pem_start, (int)pem_len);
    if (!bio) {
        free(buf);
        return 0;
    }

    RSA *rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    free(buf);

    if (!rsa) {
        return 0;
    }

    *rsa_priv_out = rsa;
    return 1;
}

ssize_t bank_send(Bank *bank, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(bank->sockfd, data, data_len, 0,
                  (struct sockaddr*) &bank->rtr_addr, sizeof(bank->rtr_addr));
}

ssize_t bank_recv(Bank *bank, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(bank->sockfd, data, max_data_len, 0, NULL, NULL);
}

int valid_username(const char *username) {
    if (!username) {
        return 0;
    }

    size_t len = strlen(username);
    if (len == 0 || len > 250) {
        return 0;
    }

    for (size_t i = 0; i < len; i++) {
        char c = username[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
            return 0;
        }
    }
    return 1;
}

int valid_pin(const char *pin) {
    if (!pin) {
        return 0;
    }
    if (strlen(pin) != 4) {
        return 0;
    }

    for (int i = 0; i < 4; i++) {
        if (pin[i] < '0' || pin[i] > '9') {
            return 0;
        }
    }
    return 1;
}


int valid_balance(const char *balance) {
    if (balance == NULL || balance[0] == '\0') {
        return 0;
    }

    for (size_t i = 0; balance[i] != '\0'; i++) {
        if (balance[i] < '0' || balance[i] > '9') {
            return 0; 
        }
    }

    errno = 0;
    char *endptr = NULL;
    long d = strtol(balance, &endptr, 10);

    if (errno != 0 || *endptr != '\0') {
        return 0;
    }

    if (d == INT_MAX && strcmp(balance, "2147483647") != 0) {
        return 0;
    }

    if (d < 0 || d > INT_MAX) {
        return 0;
    }
    return 1;
}

User *find_user(Bank *bank, const char *username) {
    if (!bank || !(valid_username(username)) || !bank->users) 
        return NULL;

    User *u = (User *) hash_table_find(bank->users, username);
    return u;
}

int create_user(Bank *bank, const char *username, const char *pin, int balance) {
    if (!bank || !username || !pin || !bank->users) {
        return 0;
    }
    if (!valid_username(username) || !valid_pin(pin) || (balance < 0)) {
        return 0;
    }

    if (find_user(bank, username) != NULL) {
        return 0;
    }

    User *u = malloc(sizeof(User));
    if (!u) {
        return 0;
    }
    strncpy(u->pin, pin, 5);
    u->pin[4] = '\0';
    u->balance = balance;

    char *copy_into_username = strdup(username);
    if (!copy_into_username) {
        free(u);
        return 0;
    }

    hash_table_add(bank->users, copy_into_username, u);
    return 1;
}

int deposit_to_user(Bank *bank, const char *username, int amt) {
    if (!bank || !bank->users || !valid_username(username) || (amt < 0)) {
        return 0;
    }

    User *u = find_user(bank, username);
    if (!u) {
        return 0;
    }

    long new_balance = (long)u->balance + (long)amt;
    if (new_balance > INT_MAX) {
        return -1;
    }

    u->balance = (int)new_balance;
    return 1;
}

int get_user_balance(Bank *bank, const char *username, int *out) {
    if (!bank || !bank->users || !valid_username(username) || !out) {
        return 0;
    }

    User *u = find_user(bank, username);
    if (!u) {
        return 0;
    }
    *out = u->balance;
    return 1;
}

int write_card_file(const char *username, const char *pin) {
    char filename[260];
    int n = snprintf(filename, sizeof(filename), "%s.card", username);
    if (n < 0 || (size_t)n >= sizeof(filename)) {
        return 0;
    }

    FILE *f = fopen(filename, "w");
    if (!f) {
        return 0;
    }

    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char *)pin, strlen(pin), hash);
    
    for (int i = 0; i < SHA_DIGEST_LENGTH; i++) {
        if (fprintf(f, "%02x", hash[i]) < 0) {
            fclose(f);
            return 0;
        }
    }
    
    if (fprintf(f, "\n") < 0) {
        fclose(f);
        return 0;
    }
    if (fclose(f) != 0) {
        return 0;
    }
    return 1;
}

void bank_process_local_command(Bank *bank, char *command, size_t len)
{
    char cmd[16];
    char user[256];
    char pin[32];
    char balance[32];

    command[len] = '\0';
    if (strlen(command) >= 1000) {
        printf("Invalid command\n");
        return;
    }

    int n = sscanf(command, "%15s %255s %31s %31s", cmd, user, pin, balance);
    if (n <= 0) {
        printf("Invalid command\n");
        return;
    }

    if (strcmp(cmd, "create-user") == 0) {
        if (n != 4) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        
        const char *username = user;
        const char *pin_str = pin;
        const char *balance_str = balance;
        
        if (!valid_username(username)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        if (!valid_pin(pin_str)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        if (!valid_balance(balance_str)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        errno = 0;
        char *endptr = NULL;
        long tmp = strtol(balance_str, &endptr, 10);
        int balance_int = (int)tmp;
        
        if (find_user(bank, username) != NULL) {
            printf("Error:  user %s already exists\n", username);
            return;
        }
        if (!write_card_file(username, pin_str)) {
            printf("Error creating card file for user %s\n", username);
            return;
        }
        if (!create_user(bank, username, pin_str, balance_int)) {
            printf("Error:  user %s already exists\n", username);
            return;
        }
        printf("Created user %s\n", username);
        return;
    
    } else if (strcmp(cmd, "deposit") == 0) {
        if (n != 3) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }
        const char *username = user;
        const char *amt_str = pin;
        
        if (!valid_username(username)) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }
        if (!valid_balance(amt_str)) { 
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }
        if (find_user(bank, username) == NULL) {
            printf("No such user\n");
            return;
        }
        errno = 0;
        char *endptr = NULL;
        long tmp = strtol(amt_str, &endptr, 10);
        int amt = (int)tmp;
        
        int rc = deposit_to_user(bank, username, amt);
        if (rc == -1) {
            printf("Too rich for this program\n");
            return;
        } else if (rc == 0) {
            printf("No such user\n");
            return;
        }
        printf("$%s added to %s's account\n", amt_str, username);
        return;
    } else if (strcmp(cmd, "balance") == 0) {
        if (n != 2) {
            printf("Usage:  balance <user-name>\n");
            return;
        }
        const char *username = user;
        if (!valid_username(username)) {
            printf("Usage:  balance <user-name>\n");
            return;
        }
        int bal = 0;
        if (!get_user_balance(bank, username, &bal)) {
            printf("No such user\n");
            return;
        }
        printf("$%d\n", bal);
        return;
    } else {
        printf("Invalid command\n");
    }
}

// AES-256-GCM encrypt into buffer.
// key: 32 bytes
// iv:  12 bytes
// plaintext_len <= a few hundred bytes
int aes_gcm_encrypt_buf(const unsigned char *plaintext, int plaintext_len, const unsigned char *key, const unsigned char *iv, int iv_len, unsigned char *ciphertext, int *ciphertext_len, unsigned char tag[TAG_LEN])
{
    int ok = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return 0;
    }

    int len = 0;
    int out_len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv_len, NULL) != 1)
        goto done;

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;

    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1)
        goto done;
    out_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &len) != 1)
        goto done;
    out_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1)
        goto done;

    *ciphertext_len = out_len;
    ok = 1;
    
    done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// AES-256-GCM decrypt from buffers.
int aes_gcm_decrypt_buf(const unsigned char *ciphertext, int ciphertext_len, const unsigned char *key, const unsigned char *iv, int iv_len, const unsigned char tag[TAG_LEN], unsigned char *plaintext, int *plaintext_len)
{
    int ok = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return 0;
    }

    int len = 0;
    int out_len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv_len, NULL) != 1)
        goto done;

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;

    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1)
        goto done;
    out_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1)
        goto done;

    if (EVP_DecryptFinal_ex(ctx, plaintext + out_len, &len) <= 0)
        goto done;
    out_len += len;

    *plaintext_len = out_len;
    ok = 1;
    
    done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int encrypt_and_sign(Bank *bank, const char *msg, size_t msg_len, unsigned char *out, size_t out_max, size_t *out_len)
{
    if (!bank || !msg || !out || !out_len) {
        return 0;
    }

    // [ IV (12) | CIPHERTEXT | TAG (16) ]
    if (msg_len > (out_max - IV_LEN - TAG_LEN)) {
        return 0;
    }

    unsigned char iv[IV_LEN];
    if (RAND_bytes(iv, IV_LEN) != 1) {
        return 0;
    }

    unsigned char *ciphertext = out + IV_LEN;
    unsigned char tag[TAG_LEN];
    int ciphertext_len = 0;

    if (!aes_gcm_encrypt_buf((const unsigned char *)msg, (int)msg_len, bank->symmetric_key, iv, IV_LEN, ciphertext, &ciphertext_len, tag)) {
        return 0;
    }

    memcpy(out, iv, IV_LEN);
    memcpy(out + IV_LEN + ciphertext_len, tag, TAG_LEN);

    *out_len = IV_LEN + (size_t)ciphertext_len + TAG_LEN;
    return 1;
}

int decrypt_and_verify(Bank *bank, const unsigned char *enc, size_t enc_len, char *out, size_t out_max, size_t *out_len)
{
    if (!bank || !enc || !out || !out_len) {
        return 0;
    }

    // Must be at least IV + TAG
    if (enc_len < IV_LEN + TAG_LEN) {
        return 0;
    }

    const unsigned char *iv = enc;
    const unsigned char *tag = enc + enc_len - TAG_LEN;
    const unsigned char *ciphertext = enc + IV_LEN;
    size_t ciphertext_len = enc_len - IV_LEN - TAG_LEN;

    if (ciphertext_len > out_max) {
        return 0;
    }

    int plaintext_len = 0;
    if (!aes_gcm_decrypt_buf(ciphertext, (int)ciphertext_len, bank->symmetric_key, iv, IV_LEN, tag, (unsigned char *)out, &plaintext_len)) {
        return 0;
    }

    *out_len = (size_t)plaintext_len;
    return 1;
}


void send_encrypted_response(Bank *bank, const char *msg)
{
    unsigned char enc[ENC_BUF_LEN];
    size_t enc_len = 0;

    if (!encrypt_and_sign(bank, msg, strlen(msg), enc, sizeof(enc), &enc_len)) {
        return;
    }

    bank_send(bank, (char *)enc, enc_len);
}

void bank_process_remote_command(Bank *bank, char *command, size_t len)
{
    if (!bank || !command || len == 0) {
        return;
    }
    char plain[MAX_REMOTE_LINE];
    size_t plain_len = 0;

    if (!decrypt_and_verify(bank,
                            (unsigned char *)command, len,
                            plain, sizeof(plain), &plain_len)) {
        send_encrypted_response(bank, "INVALID");
        return;
    }

    if (plain_len == 0 || plain_len >= sizeof(plain)) {
        send_encrypted_response(bank, "INVALID");
        return;
    }
    
    plain[plain_len] = '\0';

    while (plain_len > 0 &&
           (plain[plain_len - 1] == '\n' || plain[plain_len - 1] == '\r')) {
        plain[--plain_len] = '\0';
    }

    if (plain_len < 5) {
        send_encrypted_response(bank, "INVALID");
        return;
    }

    char opcode[6];
    memcpy(opcode, plain, 5);
    opcode[5] = '\0';

    char *p = plain + 5;

    while (*p && isspace((unsigned char)*p)) {
        p++;
    }

    if (strcmp(opcode, "EXIST") == 0) {
        char user[MAX_USER_LEN];

        if (*p == '\0') {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        if (sscanf(p, "%250s", user) != 1) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        if (!valid_username(user)) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        User *u = find_user(bank, user);
        if (u) {
            send_encrypted_response(bank, "EXIST_OK");
        } else {
            send_encrypted_response(bank, "NOUSER");
        }
        return;
    }

    if (strcmp(opcode, "AUTH_") == 0) {
        char user[MAX_USER_LEN];
        char pin[MAX_PIN_LEN];

        if (sscanf(p, "%250s %4s", user, pin) != 2) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        if (!valid_username(user) || !valid_pin(pin)) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        User *u = find_user(bank, user);
        if (!u) {
            send_encrypted_response(bank, "NOUSER");
            return;
        }

        if (strcmp(u->pin, pin) == 0) {
            send_encrypted_response(bank, "AUTH_OK");
        } else {
            send_encrypted_response(bank, "BADPIN");
        }
        return;
    }


    if (strcmp(opcode, "BAL__") == 0) {
        char user[MAX_USER_LEN];

        if (sscanf(p, "%250s", user) != 1) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        if (!valid_username(user)) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        int bal = 0;
        if (!get_user_balance(bank, user, &bal)) {
            send_encrypted_response(bank, "NOUSER");
            return;
        }

        char resp[64];
        snprintf(resp, sizeof(resp), "BAL %d", bal);
        send_encrypted_response(bank, resp);
        return;
    }

    if (strcmp(opcode, "WITHD") == 0) {
        char user[MAX_USER_LEN];
        char amt_str[MAX_AMT_LEN];

        if (sscanf(p, "%250s %10s", user, amt_str) != 2) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        if (!valid_username(user)) {
            send_encrypted_response(bank, "INVALID");
            return;
        }

        errno = 0;
        char *endptr = NULL;
        long v = strtol(amt_str, &endptr, 10);
        if (errno != 0 || *endptr != '\0' || v < 0 || v > INT_MAX) {
            send_encrypted_response(bank, "INVALID");
            return;
        }
        int amt = (int)v;

        User *u = find_user(bank, user);
        if (!u) {
            send_encrypted_response(bank, "NOUSER");
            return;
        }

        if (amt > u->balance) {
            send_encrypted_response(bank, "INSUFF");
            return;
        }

        u->balance -= amt;
        send_encrypted_response(bank, "WITHD_OK");
        return;
    }

    send_encrypted_response(bank, "INVALID");
}
