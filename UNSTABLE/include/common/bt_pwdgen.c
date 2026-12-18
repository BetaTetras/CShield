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

// Nombre d'octets aléatoires demandés au système à chaque appel (getrandom ne coupe jamais une demande de 256 octets ou moins)
#define PWDGEN_RANDOM_BLOCK 64

int bt_pwdGen(char** dest,GenParameter p){
    if(dest == NULL){
        LOG_ERROR("The destination was null (dest == NULL)");
        return 1;
    }
    if(p.uppercase == 0 && p.lowercase == 0 && p.digits == 0 && p.symbols == 0){
        return 1;
    }
    if(p.length <= 0){
        LOG_ERROR("Trying to generate a blank password (Whyyyyyy)");
        return 1;
    }

    char* tmp = realloc(*dest,((size_t)p.length+1) * sizeof(char));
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

    size_t limite = 256 - (256 % len_alphabet);     // au-delà, le modulo favoriserait les premiers caractères
    size_t index = 0;
    // Octets aléatoires tirés par paquets de PWDGEN_RANDOM_BLOCK (un appel système par paquet, pas par caractère).
    // Ils donnent le mot de passe : effacés avant de sortir.
    unsigned char random[PWDGEN_RANDOM_BLOCK];
    size_t used = PWDGEN_RANDOM_BLOCK;
    while(index < (size_t)p.length){
        if(used == PWDGEN_RANDOM_BLOCK){
            // Seule différence entre Windows et Linux : la source des octets aléatoires
            #ifdef _WIN32
                int echec = BCryptGenRandom(NULL, random, PWDGEN_RANDOM_BLOCK, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0;
            #else
                int echec = getrandom(random, PWDGEN_RANDOM_BLOCK, 0) != PWDGEN_RANDOM_BLOCK;
            #endif
            if(echec){
                nukeString((char*)random,PWDGEN_RANDOM_BLOCK);
                free(alphabet);
                nukeString(*dest,(size_t)p.length+1);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Random generation failed (BCryptGenRandom / getrandom)");
                return 1;
            }
            used = 0;
        }
        unsigned char oct = random[used++];
        if(oct >= limite){
            continue;
        }
        (*dest)[index] = alphabet[oct % len_alphabet];
        index ++;
    }
    (*dest)[p.length] = '\0';

    nukeString((char*)random,PWDGEN_RANDOM_BLOCK);
    free(alphabet);
    return 0;
}
