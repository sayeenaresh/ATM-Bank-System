/* 
 * The main program for the ATM.
 *
 * You are free to change this as necessary.
 */

#include "atm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rsa.h>

static const char prompt[] = "ATM: ";

static void print__prompt_helper(ATM *atm) {
    if (atm->logged_in) {
        printf("ATM (%s):  ", atm->current_user);

    } else {
        printf("ATM: ");

    }

    fflush(stdout);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        printf("Error opening ATM initialization file\n");
        return 64;
    }

    unsigned char symmetric_key[32];
    RSA *rsa_pub = NULL;

    char user_input[1000];

    if (!read_atm_init(argv[1], symmetric_key, &rsa_pub)) {
        printf("Error opening ATM initialization file\n");
        return 64;
    }

    ATM *atm = atm_create();

    memcpy(atm->symmetric_key, symmetric_key, sizeof(symmetric_key));
    atm->rsa_pub = rsa_pub;

    print__prompt_helper(atm);

    while (fgets(user_input, sizeof(user_input),stdin) != NULL)
    {
        user_input[strcspn(user_input, "\n")] = '\0';
        
        atm_process_command(atm, user_input);
        print__prompt_helper(atm);
    }

    atm_free(atm);
    
	return EXIT_SUCCESS;
}
