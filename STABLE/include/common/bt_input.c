#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <termios.h>
    #include <unistd.h>
#endif

#include "bt_input.h"
#include "bt_string.h"
#include "bt_memory.h"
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

// Lit une ligne de stdin quand ce n'est pas un terminal (pipe, script).
// 0 OK, 1 erreur, 2 ligne vide. Le '\n' et le '\r' de fin sont retirés.
static int readLineNoTerminal(char** dest){
    size_t len = 0;
    char* tmp = calloc(1,sizeof(char));
    if(tmp == NULL){
        LOG_ERROR("Error while allocating memory");
        return 1;
    }
    *dest = tmp;
    int c = getchar();
    while(c != '\n' && c != EOF){
        // Nouveau bloc plus grand, puis l'ancien est effacé avant d'être libéré (realloc le libérerait sans l'effacer)
        tmp = malloc(len + 2);
        if(tmp == NULL){
            nukeString(*dest,len);
            free(*dest);
            *dest = NULL;
            LOG_ERROR("Error while allocating memory");
            return 1;
        }
        for(size_t i = 0; i < len + 1; i++){
            tmp[i] = (*dest)[i];
        }
        nukeString(*dest,len + 1);
        free(*dest);
        *dest = tmp;
        (*dest)[len++] = (char)c;
        (*dest)[len] = '\0';
        c = getchar();
    }
    if(len > 0 && (*dest)[len-1] == '\r'){
        len--;
        (*dest)[len] = '\0';
    }
    if(len == 0){
        free(*dest);
        *dest = NULL;
        putchar('\n');
        return 2;
    }
    putchar('\n');
    return 0;
}

#ifdef _WIN32
    int bt_fgetss(char** dest){
        fflush(stdout);
        if(dest == NULL){
            LOG_ERROR("The destination was null (dest == NULL)");
            return 1;
        }
        *dest = NULL;
        HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
        DWORD ancienMode;

        if (!GetConsoleMode(hIn, &ancienMode)) {
            return readLineNoTerminal(dest);
        }

        // On désactive les flag q'on veut pas
        DWORD nouveauMode = ancienMode & ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
        SetConsoleMode(hIn, nouveauMode);

        size_t len_mdp = 0;
        size_t size = 0;
        char* tmp = calloc(len_mdp+1,sizeof(char));
        if(tmp == NULL){
            SetConsoleMode(hIn, ancienMode);
            LOG_ERROR("Error while allocating memory (tmp = calloc(len_mdp+1,sizeof(char)))");
            return 1;
        }
        *dest = tmp;
        char c;
        
        unsigned char uc;
        DWORD lus;
        while(1){
            if (!ReadFile(hIn, &c, 1, &lus, NULL) || lus == 0) {
                SetConsoleMode(hIn, ancienMode);
                nukeString(*dest, size + 1);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while reading inputs");
                
                return 1;
            }
            uc = (unsigned char)c;

            if (uc == '\r') { // Entrée
                break;                      
            } else if (uc == 8) { // Backspace
                if(len_mdp > 0){
                    fputs("\b \b", stdout);
                    fflush(stdout);
                    len_mdp --;
                }
            } else if (uc == 3){ // ctrl + c
                SetConsoleMode(hIn, ancienMode);
                nukeString(*dest, size + 1);
                free(*dest);
                *dest = NULL;
                putchar('\n');
                return 3;
            } else if (uc >= 32 && uc != 127) { // Tout caractère affichable, accents compris
                len_mdp ++;
                size ++ ;
                // Nouveau bloc plus grand, puis l'ancien est effacé avant d'être libéré (realloc le libérerait sans l'effacer)
                tmp = malloc(size+1);
                if(tmp == NULL){
                    SetConsoleMode(hIn, ancienMode);
                    nukeString(*dest, size);
                    free(*dest);
                    *dest = NULL;
                    LOG_ERROR("Error while allocating memory (tmp = malloc(size+1))");
                    return 1;
                }
                for(size_t i = 0; i < size; i++){
                    tmp[i] = (*dest)[i];
                }
                nukeString(*dest, size);
                free(*dest);
                *dest = tmp;
                (*dest)[len_mdp-1] = (char)uc;
                putchar('*');
                fflush(stdout);
            }
        }
        SetConsoleMode(hIn, ancienMode);
        putchar('\n');
        if(len_mdp == 0){
            nukeString(*dest, size + 1);
            free(*dest);
            *dest = NULL;
            return 2;
        }
        nukeString(*dest + len_mdp + 1, size - len_mdp);
        (*dest)[len_mdp] = '\0';

        // Le clavier envoie du Windows-1252 (voir initConsole), le vault attend de l'UTF-8
        char* utf8 = NULL;
        int state = bt_cp1252ToUtf8(&utf8,*dest);
        nukeString(*dest,len_mdp);
        free(*dest);
        *dest = utf8;
        if(state){
            LOG_ERROR("Conversion of the input failed (bt_cp1252ToUtf8)");
            return 1;
        }

        return 0;
    }
#else
    int bt_fgetss(char** dest){
        fflush(stdout);
        if(dest == NULL){
            LOG_ERROR("The destination was null (dest == NULL)");
            return 1;
        }
        *dest = NULL;
        struct termios ancien, nouveau;
        if (tcgetattr(STDIN_FILENO, &ancien) != 0) {
            return readLineNoTerminal(dest);
        }

        nouveau = ancien;
        nouveau.c_lflag &= ~(tcflag_t)(ICANON | ECHO | ISIG);
        nouveau.c_cc[VMIN] = 1;
        nouveau.c_cc[VTIME] = 0;

        tcsetattr(STDIN_FILENO, TCSAFLUSH, &nouveau);

        size_t len_mdp = 0;
        size_t size = 0;
        char* tmp = calloc(len_mdp+1,sizeof(char));
        if(tmp == NULL){
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
            LOG_ERROR("Error while allocating memory (tmp = calloc(len_mdp+1,sizeof(char)))");
            return 1;
        }
        *dest = tmp;
        char c;
        unsigned char uc;

        while(1){
            if (read(STDIN_FILENO, &c, 1) != 1){
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
                nukeString(*dest, size + 1);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while reading inputs");
                
                return 1;
            }
            uc = (unsigned char)c;

            if (uc == '\r' || uc == '\n') { // Entrée
                break;                      
            } else if (uc == 8 || uc == 127) { // Backspace
                if(len_mdp > 0){
                    // Un accent fait plusieurs octets en UTF-8 : on retire d'abord ses octets de suite (10xxxxxx)
                    while(len_mdp > 1 && ((unsigned char)(*dest)[len_mdp-1] & 0xC0) == 0x80){
                        len_mdp --;
                    }
                    fputs("\b \b", stdout);
                    fflush(stdout);
                    len_mdp --;
                }
            } else if (uc == 3){ // ctrl + c
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
                nukeString(*dest, size + 1);
                free(*dest);
                *dest = NULL;
                putchar('\n');
                return 3;
            } else if (uc == 27) { // Flèches, Suppr, F1... envoient 27 suivi d'autres octets : on les jette
                // read() n'attend plus que 0,1 s, pour que la touche Échap seule ne bloque pas la saisie
                nouveau.c_cc[VMIN] = 0;
                nouveau.c_cc[VTIME] = 1;
                tcsetattr(STDIN_FILENO, TCSANOW, &nouveau);
                if(read(STDIN_FILENO, &c, 1) == 1){
                    if(c == '[' || c == 'O'){
                        // La séquence finit au premier octet entre '@' et '~' ('[' exclu : F1 en console envoie 27 [ [ A)
                        while(read(STDIN_FILENO, &c, 1) == 1){
                            if(c >= '@' && c <= '~' && c != '['){
                                break;
                            }
                        }
                    }
                }
                nouveau.c_cc[VMIN] = 1;
                nouveau.c_cc[VTIME] = 0;
                tcsetattr(STDIN_FILENO, TCSANOW, &nouveau);
            } else if (uc >= 32) { // Tout caractère affichable, accents compris (127 est traité au-dessus)
                len_mdp ++;
                size ++ ;
                // Nouveau bloc plus grand, puis l'ancien est effacé avant d'être libéré (realloc le libérerait sans l'effacer)
                tmp = malloc(size+1);
                if(tmp == NULL){
                    tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
                    nukeString(*dest, size);
                    free(*dest);
                    *dest = NULL;
                    LOG_ERROR("Error while allocating memory (tmp = malloc(size+1))");
                    return 1;
                }
                for(size_t i = 0; i < size; i++){
                    tmp[i] = (*dest)[i];
                }
                nukeString(*dest, size);
                free(*dest);
                *dest = tmp;
                (*dest)[len_mdp-1] = (char)uc;
                if((uc & 0xC0) != 0x80){ // Une seule étoile par caractère, même sur plusieurs octets
                    putchar('*');
                    fflush(stdout);
                }
            }
        }

        tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
        putchar('\n');
        if(len_mdp == 0){
            nukeString(*dest, size + 1);
            free(*dest);
            *dest = NULL;
            return 2;
        }
        nukeString(*dest + len_mdp + 1, size - len_mdp);
        (*dest)[len_mdp] = '\0';

        return 0;
    }
#endif
