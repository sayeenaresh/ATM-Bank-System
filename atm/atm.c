#include "atm.h"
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
#include <openssl/evp.h>
#include <openssl/rand.h>

#define ENC_BUF_LEN     2048 //ciphertext buffer
#define KEY_LEN 32
#define IV_LEN  12

static int atm_send_request(ATM *atm, const char *plain, char *resp, size_t resp_max, size_t *resp_len);

ATM* atm_create()
{
    ATM *atm = (ATM*) malloc(sizeof(ATM));
    if(atm == NULL)
    {
        perror("Could not allocate ATM");
        exit(1);
    }

    // Set up the network state
    atm->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&atm->rtr_addr,sizeof(atm->rtr_addr));
    atm->rtr_addr.sin_family = AF_INET;
    atm->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&atm->atm_addr, sizeof(atm->atm_addr));
    atm->atm_addr.sin_family = AF_INET;
    atm->atm_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->atm_addr.sin_port = htons(ATM_PORT);
    bind(atm->sockfd,(struct sockaddr *)&atm->atm_addr,sizeof(atm->atm_addr));

    // Set up the protocol state
    // TODO set up more, as needed
    memset(atm->symmetric_key, 0, sizeof(atm->symmetric_key));
    atm->rsa_pub = NULL;

    atm->logged_in = 0;
    atm->current_user[0] = '\0';
    atm->current_balance = 0;

    return atm;
}

void atm_free(ATM *atm)
{
    if(atm != NULL)
    {
        if (atm->rsa_pub) {
            RSA_free(atm->rsa_pub);
        }

        close(atm->sockfd);
        free(atm);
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

    unsigned char *buf = (unsigned char*)malloc((size_t)sz);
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
    *len  = read_len;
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

int read_atm_init(const char *path, unsigned char sym_key[32], RSA **rsa_pub_out) {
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

    RSA *rsa = NULL;
    rsa = PEM_read_bio_RSA_PUBKEY(bio, NULL, NULL, NULL);

    if (!rsa) {
        BIO_free(bio);
        bio = BIO_new_mem_buf(pem_start, (int)pem_len);
        if (!bio) {
            free(buf);
            return 0;
        }

        rsa = PEM_read_bio_RSAPublicKey(bio, NULL, NULL, NULL);
    }

    BIO_free(bio);
    free(buf);

    if (!rsa) {
        return 0;
    }

    *rsa_pub_out = rsa;
    return 1;
}

ssize_t atm_send(ATM *atm, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(atm->sockfd, data, data_len, 0,
                  (struct sockaddr*) &atm->rtr_addr, sizeof(atm->rtr_addr));
}

ssize_t atm_recv(ATM *atm, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(atm->sockfd, data, max_data_len, 0, NULL, NULL);
}

int is_valid_username(const char *user) {
    if (!user) {
        return 0;
    }

    size_t len = strlen(user);
    while(len>0 && isspace((unsigned char)user[len-1])){
        len--;
    }

    if (len == 0 || len > 250) {
        return 0;
    }

    for (size_t i = 0; i < len; i++) {
        char c = user[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
            return 0;
        }
    }
    return 1;
}

int is_valid_pin(const char *pin) {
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

int verify_pin_with_card(const char *username, const char *pin) {
    char filename[300];
    int n = snprintf(filename, sizeof(filename), "%s.card", username);
    if (n < 0 || (size_t)n >= sizeof(filename)) {
        return 0;
    }

    FILE *f = fopen(filename, "r");
    if (!f) {
        return -1;
    }

    char stored_hex[SHA_DIGEST_LENGTH*2 + 2];
    if (!fgets(stored_hex, sizeof(stored_hex), f)) {
        fclose(f);
        return 0;
    }
    
    fclose(f);
    stored_hex[strcspn(stored_hex, "\n")] = '\0';

    unsigned char stored_hash[SHA_DIGEST_LENGTH];
    if (!hex_to_bytes(stored_hex, stored_hash, SHA_DIGEST_LENGTH)) {
        return 0;
    }

    unsigned char pin_hash[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char*)pin, strlen(pin), pin_hash);

    if (memcmp(stored_hash, pin_hash, SHA_DIGEST_LENGTH) == 0) {
        return 1;
    }
    return 0;
}

void begin_session(ATM *atm, const char *user_arg) {
    if(atm->logged_in){
        printf("A user is already logged in\n");
        return;
    }

    if (user_arg == NULL || !is_valid_username(user_arg)) {
        printf("Usage: begin-session <user-name>\n");
        return;
    }

    char req[512];
    char resp[128];
    size_t resp_len = 0;

    if (snprintf(req, sizeof(req), "EXIST %s", user_arg) >= (int)sizeof(req)) {
        printf("No such user\n");
        return;
    }

    if (!atm_send_request(atm, req, resp, sizeof(resp), &resp_len)) {
        printf("No such user\n");
        return;
    }

    if (strcmp(resp, "NOUSER") == 0) {
        printf("No such user\n");
        return;
    }
    if (strcmp(resp, "EXIST_OK") != 0) {
        printf("No such user\n");
        return;
    }

    char filename[260];
    int n = snprintf(filename, sizeof(filename), "%s.card", user_arg);
    if (n < 0 || (size_t)n >= sizeof(filename)) {
        printf("Unable to access %s's card\n", user_arg);
        return;
    }

    FILE *card = fopen(filename, "r");
    if (!card) {
        printf("Unable to access %s's card\n", user_arg);
        return;
    }

    fclose(card);

    for (int attempt = 0; attempt < 3; attempt++) {
        char pinbuf[64];

        printf("PIN? ");
        fflush(stdout);

        if (!fgets(pinbuf, sizeof(pinbuf), stdin)) {
            printf("Not authorized\n");
            return;
        }

        pinbuf[strcspn(pinbuf, "\n")] = '\0';

        if (!is_valid_pin(pinbuf)) {
            printf("Not authorized\n");
            return; 
        }

        int v = verify_pin_with_card(user_arg, pinbuf);
        if (v == -1) {
            printf("Unable to access %s's card\n", user_arg);
            return;
        }
        if (v != 1) {
            continue;
        }

        if (snprintf(req, sizeof(req), "AUTH_ %s %s", user_arg, pinbuf) >= (int)sizeof(req)) {
            printf("Not authorized\n");
            return;
        }

        if (!atm_send_request(atm, req, resp, sizeof(resp), &resp_len)) {
            printf("Not authorized\n");
            return;
        }

        if (strcmp(resp, "NOUSER") == 0) {
            printf("No such user\n");
            return;
        }
        if (strcmp(resp, "AUTH_OK") == 0) {
            atm->logged_in = 1;
            strncpy(atm->current_user, user_arg, sizeof(atm->current_user) - 1);
            atm->current_user[sizeof(atm->current_user) - 1] = '\0';

            atm->current_balance = 0;

            printf("Authorized\n");
            return;
        }
    }

    printf("Not authorized\n");
}

void withdraw(ATM *atm, const char *args) {
    if (!atm->logged_in) {
        printf("No user logged in\n");
        return;
    }

    if (args == NULL) {
        printf("Usage: withdraw <amt>\n");
        return;
    }

    char *endptr = NULL;
    errno = 0;
    long amt = strtol(args, &endptr, 10);
    if (errno != 0 || args == endptr || amt < 0) {
        printf("Usage: withdraw <amt>\n");
        return;
    }

    while (*endptr && isspace((unsigned char)*endptr)) {
        endptr++;
    }
    if (*endptr != '\0') {
        printf("Usage: withdraw <amt>\n");
        return;
    }

    if (amt > INT_MAX) {
        printf("Usage: withdraw <amt>\n");
        return;
    }

    char req[512];
    char resp[128];
    size_t resp_len = 0;

    if (snprintf(req, sizeof(req), "WITHD %s %ld", atm->current_user, amt) >= (int)sizeof(req)) {
        printf("Usage: withdraw <amt>\n");
        return;
    }

    if (!atm_send_request(atm, req, resp, sizeof(resp), &resp_len)) {
        printf("Insufficient funds\n");
        return;
    }

    if (strcmp(resp, "WITHD_OK") == 0) {
        printf("$%ld dispensed\n", amt);
        return;

    } else if (strcmp(resp, "INSUFF") == 0) {
        printf("Insufficient funds\n");
        return;

    } else if (strcmp(resp, "NOUSER") == 0) {
        printf("No such user\n");
        return;
    }

    printf("Insufficient funds\n");
}

void balance(ATM *atm, const char *args) {
    if (!atm->logged_in) {
        printf("No user logged in\n");
        return;
    }

    if (args != NULL) {
        const char *p = args;
        while (*p && isspace((unsigned char)*p)){
            p++;
        }

        if (*p != '\0') {
            printf("Usage: balance\n");
            return;
        }
    }

    char req[512];
    char resp[128];
    size_t resp_len = 0;

    if (snprintf(req, sizeof(req), "BAL__ %s", atm->current_user) >= (int)sizeof(req)) {
        printf("Usage: balance\n");
        return;
    }

    if (!atm_send_request(atm, req, resp, sizeof(resp), &resp_len)) {
        printf("No user logged in\n");
        return;
    }

    if (strncmp(resp, "BAL ", 4) == 0) {
        const char *num = resp + 4;
        errno = 0;
        char *endptr = NULL;
        long v = strtol(num, &endptr, 10);
        if (errno != 0 || num == endptr || v < 0 || v > INT_MAX) {
            printf("No user logged in\n");
            return;
        }

        printf("$%ld\n", v);
        return;

    } else if (strcmp(resp, "NOUSER") == 0) {
        printf("No such user\n");
        return;

    }

    printf("No user logged in\n");
}

void end_session(ATM *atm) {
    if (!atm->logged_in) {
        printf("No user logged in\n");
        return;
    }

    atm->logged_in = 0;
    atm->current_user[0] = '\0';
    atm->current_balance = 0;
    printf("User logged out\n");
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

int encrypt_and_sign(ATM *atm, const char *msg, size_t msg_len, unsigned char *out, size_t out_max, size_t *out_len)
{
    if (!atm || !msg || !out || !out_len) {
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

    if (!aes_gcm_encrypt_buf((const unsigned char *)msg, (int)msg_len, atm->symmetric_key, iv, IV_LEN, ciphertext, &ciphertext_len, tag)) {
        return 0;
    }

    memcpy(out, iv, IV_LEN);
    memcpy(out + IV_LEN + ciphertext_len, tag, TAG_LEN);

    *out_len = IV_LEN + (size_t)ciphertext_len + TAG_LEN;
    return 1;
}

int decrypt_and_verify(ATM *atm, const unsigned char *enc, size_t enc_len, char *out, size_t out_max, size_t *out_len)
{
    if (!atm || !enc || !out || !out_len) {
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
    if (!aes_gcm_decrypt_buf(ciphertext, (int)ciphertext_len, atm->symmetric_key, iv, IV_LEN, tag, (unsigned char *)out, &plaintext_len)) {
        return 0;
    }

    *out_len = (size_t)plaintext_len;
    return 1;
}

static int atm_send_request(ATM *atm, const char *plain, char *resp, size_t resp_max, size_t *resp_len) {
    if (!atm || !plain || !resp || resp_max == 0) {
        return 0;
    }

    unsigned char enc[ENC_BUF_LEN];
    size_t enc_len = 0;

    if (!encrypt_and_sign(atm, plain, strlen(plain), enc, sizeof(enc), &enc_len)) {
        return 0;
    }

    ssize_t sent = atm_send(atm, (char *)enc, enc_len);
    if (sent < 0 || (size_t)sent != enc_len) {
        return 0;
    }

    unsigned char enc_resp[ENC_BUF_LEN];
    ssize_t got = atm_recv(atm, (char *)enc_resp, sizeof(enc_resp));
    if (got <= 0) {
        return 0;
    }

    size_t out_len = 0;
    if (!decrypt_and_verify(atm, enc_resp, (size_t)got, resp, resp_max, &out_len)) {
        return 0;
    }

    if (out_len >= resp_max) {
        return 0;
    }

    resp[out_len] = '\0';
    if (resp_len) {
        *resp_len = out_len;
    }
    return 1;
}

void send_encrypted_response(ATM *atm, const char *msg)
{
    unsigned char enc[ENC_BUF_LEN];
    size_t enc_len = 0;

    if (!encrypt_and_sign(atm, msg, strlen(msg), enc, sizeof(enc), &enc_len)) {
        return;
    }

    atm_send(atm, (char *)enc, enc_len);
}

void atm_process_command(ATM *atm, char *command)
{
    // TODO: Implement the ATM's side of the ATM-bank protocol

	/*
	 * The following is a toy example that simply sends the
	 * user's command to the bank, receives a message from the
	 * bank, and then prints it to stdout.
	 */

	/*
    char recvline[10000];
    int n;

    atm_send(atm, command, strlen(command));
    n = atm_recv(atm,recvline,10000);
    recvline[n]=0;
    fputs(recvline,stdout);
	*/

    if (command == NULL) {
        return;
    }

    command[strcspn(command, "\n")] = '\0';

    char *p = command;

    while (*p && isspace((unsigned char)*p)) {
        p++;
    }

    if (*p == '\0') {
        return;
    }
    
    char *cmd = p;
    while (*p && !isspace((unsigned char)*p)) {
        p++;
    }

    
    if (*p) {
        *p++ = '\0';
    }

    while (*p && isspace((unsigned char)*p)) {
        p++;
    }

    const char *args = (*p != '\0') ? p : NULL;

    if (strcmp(cmd, "begin-session") == 0) {
        begin_session(atm, args);
    } else if (strcmp(cmd, "withdraw") == 0) {
        withdraw(atm, args);
    } else if (strcmp(cmd, "balance") == 0) {
        balance(atm, args);
    } else if (strcmp(cmd, "end-session") == 0) {
        end_session(atm);
    } else {
        printf("Invalid command\n");
    }
}
