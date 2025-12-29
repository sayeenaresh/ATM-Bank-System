/*
 * The main program for the Bank.
 *
 * You are free to change this as necessary.
 */

#include <string.h>
#include <sys/select.h>
#include <stdio.h>
#include <stdlib.h>
#include "bank.h"
#include "ports.h"
#include <openssl/rsa.h>
#include <openssl/pem.h>

static const char prompt[] = "BANK: ";

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        printf("Error opening bank initialization file\n");
        return 64;
    }

    unsigned char symmetric_key[32];
    RSA *rsa_priv = NULL;

    int n;
    char sendline[1000];
    char recvline[1000];

    if (!read_bank_init(argv[1], symmetric_key, &rsa_priv)) {
        printf("Error opening bank initialization file\n");
        return 64;
    }

    Bank *bank = bank_create();
    memcpy(bank->symmetric_key, symmetric_key, sizeof(symmetric_key));
    bank->rsa_priv = rsa_priv;

    printf("%s", prompt);
    fflush(stdout);

    while (1)
    {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(0, &fds);
        FD_SET(bank->sockfd, &fds);
        select(bank->sockfd + 1, &fds, NULL, NULL, NULL);

        if (FD_ISSET(0, &fds))
        {
            fgets(sendline, sizeof(sendline), stdin);
            bank_process_local_command(bank, sendline, strlen(sendline));
            printf("%s", prompt);
            fflush(stdout);
        }
        else if (FD_ISSET(bank->sockfd, &fds))
        {
            n = bank_recv(bank, recvline, sizeof(recvline));
            bank_process_remote_command(bank, recvline, n);
        }
    }
    
    bank_free(bank);
    return EXIT_SUCCESS;
}