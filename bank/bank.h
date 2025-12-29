    /*
    * The Bank takes commands from stdin as well as from the ATM.  
    *
    * Commands from stdin be handled by bank_process_local_command.
    *
    * Remote commands from the ATM should be handled by
    * bank_process_remote_command.
    *
    * The Bank can read both .card files AND .pin files.
    *
    * Feel free to update the struct and the processing as you desire
    * (though you probably won't need/want to change send/recv).
    */

    #ifndef __BANK_H__
    #define __BANK_H__

    #define TAG_LEN 16

    #include <arpa/inet.h>
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <stdio.h>
    #include <openssl/rsa.h>
    #include "util/list.h"
    #include "util/hash_table.h"

    typedef struct _User
    {
        char pin[5];
        int balance;
    } User;

    typedef struct _Bank
    {
        // Networking state
        int sockfd;
        struct sockaddr_in rtr_addr;
        struct sockaddr_in bank_addr;

        // Protocol state
        unsigned char symmetric_key[32];
        RSA *rsa_priv;
        
        HashTable *users;

    } Bank;

    Bank* bank_create();
    void bank_free(Bank *bank);
    ssize_t bank_send(Bank *bank, char *data, size_t data_len);
    ssize_t bank_recv(Bank *bank, char *data, size_t max_data_len);
    void bank_process_local_command(Bank *bank, char *command, size_t len);
    void bank_process_remote_command(Bank *bank, char *command, size_t len);
    int read_file(const char *filename, unsigned char **data, size_t *len);
    int hex_to_bytes(const char *hex, unsigned char *out, size_t out_len);
    int read_bank_init(const char *path, unsigned char sym_key[32], RSA **rsa_priv_out);
    int valid_username(const char *username);
    int valid_pin(const char *pin);             
    int valid_balance(const char *balance);
    User *find_user(Bank *bank, const char *username);
    int create_user(Bank *bank, const char *username, const char *pin, int balance);
    int deposit_to_user(Bank *bank, const char *username, int amt);
    int get_user_balance(Bank *bank, const char *username, int *out);
    int write_card_file(const char *username, const char *pin);
    int aes_gcm_encrypt_buf(const unsigned char *plaintext, int plaintext_len, const unsigned char *key, const unsigned char *iv, int iv_len, unsigned char *ciphertext, int *ciphertext_len, unsigned char tag[TAG_LEN]);
    int aes_gcm_decrypt_buf(const unsigned char *ciphertext, int ciphertext_len, const unsigned char *key, const unsigned char *iv, int iv_len, const unsigned char tag[TAG_LEN], unsigned char *plaintext, int *plaintext_len);
    int decrypt_and_verify(Bank *bank, const unsigned char *enc, size_t enc_len, char *out, size_t out_max, size_t *out_len);
    int encrypt_and_sign(Bank *bank, const char *msg, size_t msg_len, unsigned char *out, size_t out_max, size_t *out_len);
    #endif

