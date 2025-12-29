/*
 * The ATM interfaces with the user.  User commands should be
 * handled by atm_process_command.
 *
 * The ATM can read .card files and the .atm init file, but not any
 * other files you want to create.
 *
 * Feel free to update the struct and the processing as you desire
 * (though you probably won't need/want to change send/recv).
 */

#ifndef __ATM_H__
#define __ATM_H__

#define TAG_LEN 16

#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>
#include <openssl/rsa.h>
#include "util/hash_table.h"

typedef struct _ATM
{
    // Networking state
    int sockfd;
    struct sockaddr_in rtr_addr;
    struct sockaddr_in atm_addr;

    // Protocol state
    // TODO add more, as needed

    unsigned char symmetric_key[32];
    RSA *rsa_pub;

    int  logged_in;
    char current_user[256];
    int  current_balance; 

} ATM;

ATM* atm_create();
void atm_free(ATM *atm);
ssize_t atm_send(ATM *atm, char *data, size_t data_len);
ssize_t atm_recv(ATM *atm, char *data, size_t max_data_len);
void atm_process_command(ATM *atm, char *command);

void begin_session(ATM *atm, const char *user_arg);
void withdraw(ATM *atm, const char *args);
void balance(ATM *atm, const char *args);
void end_session(ATM *atm);
int is_valid_username(const char *user);
int is_valid_pin(const char *pin);
int verify_pin_with_card(const char *username, const char *pin);
int read_file(const char *filename, unsigned char **data, size_t *len);
int hex_to_bytes(const char *hex, unsigned char *out, size_t out_len);
int read_atm_init(const char *path, unsigned char sym_key[32], RSA **rsa_pub_out);
int aes_gcm_encrypt_buf(const unsigned char *plaintext, int plaintext_len, const unsigned char *key, const unsigned char *iv, int iv_len, unsigned char *ciphertext, int *ciphertext_len, unsigned char tag[TAG_LEN]);
int aes_gcm_decrypt_buf(const unsigned char *ciphertext, int ciphertext_len, const unsigned char *key, const unsigned char *iv, int iv_len, const unsigned char tag[TAG_LEN], unsigned char *plaintext, int *plaintext_len);
int decrypt_and_verify(ATM *atm, const unsigned char *enc, size_t enc_len, char *out, size_t out_max, size_t *out_len);
int encrypt_and_sign(ATM *atm, const char *msg, size_t msg_len, unsigned char *out, size_t out_max, size_t *out_len);

#endif
