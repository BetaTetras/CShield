#include <stdio.h>

#include "bt_input.h"
#include "bt_string.h"
#include "bt_log.h"

int getValidation(int defaultAnswer){
    int rep = getchar();
    int c = rep;
    while (c != '\n' && c != EOF){
        c = getchar();
    }

    if (rep == '\n' || rep == '\r'){ // Entrée seule : la réponse par défaut (la majuscule de [Y/n] ou [y/N])
        return defaultAnswer;
    }
    if (rep == 'Y' || rep == 'y'){
        return 1;
    }
    if (rep == 'N' || rep == 'n'){
        return 0;
    }

    return 2;
}

int fgets_safe(char* str){
    if(str == NULL){
        LOG_ERROR("Invalid parameter (str NULL or bad size)");
        return 1;
    }
    fflush(stdout);
    if(fgets(str,256,stdin) == NULL){
        LOG_ERROR("Something went wrong during listening to input (stdin)");
        return 1;
    }
    size_t len = bt_strlen(str);

    if(len > 0 && str[len-1] == '\n'){
        str[len-1] = '\0';
    }

    return 0;
}
