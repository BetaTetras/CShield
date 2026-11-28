#include <stdlib.h>

#ifdef _WIN32
    #include <windows.h>
    #include <bcrypt.h>
#else
    #include <sys/random.h>
#endif

#include "bt_pwdgen.h"
#include "bt_string.h"
#include "bt_memory.h"
#include "bt_log.h"

int bt_pwdGen(char** dest,GenParameter p){
    if(dest == NULL){
        LOG_ERROR("The destination was null (dest == NULL)");
        return 1;
    }
    if(p.uppercase == 0 && p.lowercase == 0 && p.digits == 0 && p.symbols == 0){
        return 1;
    }
    if(p.lenght <= 0){
        LOG_ERROR("Trying to generate a blank password (Whyyyyyy)");
        return 1;
    }

    char* tmp = realloc(*dest,(p.lenght+1) * sizeof(char));
    if(tmp == NULL){
        LOG_ERROR("Error while allocating memory (tmp = realloc(*dest,(length+1) * sizeof(char)))");
        return 1;
    }
    *dest = tmp;

    size_t len_alphabet = 0;
    char* alphabet = NULL;

    int state = 0;
    if(p.uppercase){
        state = bt_strcat(&alphabet,"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        if(state){
            free(alphabet);
            free(*dest);
            *dest = NULL;
            LOG_ERROR("Error while building the alphabet (bt_strcat)");
            return 1;
        }
        len_alphabet += 26;
    }
    if(p.lowercase){
        state = bt_strcat(&alphabet,"abcdefghijklmnopqrstuvwxyz");
        if(state){
            free(alphabet);
            free(*dest); 
            *dest = NULL;
            LOG_ERROR("Error while building the alphabet (bt_strcat)");
            return 1;
        }
        len_alphabet += 26;
    }
    if(p.digits){
        state = bt_strcat(&alphabet,"0123456789");
        if(state){
            free(alphabet);
            free(*dest); 
            *dest = NULL;
            LOG_ERROR("Error while building the alphabet (bt_strcat)");
            return 1;
        }
        len_alphabet += 10;
    }
    if(p.symbols){
        state = bt_strcat(&alphabet,"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
        if(state){
            free(alphabet);
            free(*dest); 
            *dest = NULL;
            LOG_ERROR("Error while building the alphabet (bt_strcat)");
            return 1;
        }
        len_alphabet += 32;
    }

    int limite = 256 - (256 % len_alphabet);
    size_t index = 0;
    while(index < (size_t)p.lenght){
        unsigned char oct;
        // Un octet aléatoire fourni par le système : seule différence entre Windows et Linux
        #ifdef _WIN32
            int echec = BCryptGenRandom(NULL, &oct, 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0;
        #else
            int echec = getrandom(&oct, 1, 0) != 1;
        #endif
        if(echec){
            free(alphabet);
            nukeString(*dest,p.lenght+1);
            free(*dest);
            *dest = NULL;
            LOG_ERROR("Random generation failed (BCryptGenRandom / getrandom)");
            return 1;
        }
        if(oct >= limite){
            continue;
        }
        (*dest)[index] = alphabet[oct % len_alphabet];
        index ++;
    }
    (*dest)[p.lenght] = '\0';

    free(alphabet);
    return 0;
}
