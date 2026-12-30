#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <termios.h>
    #include <unistd.h>
#endif

#include "bt_password.h"
#include "bt_string.h"
#include "bt_memory.h"
#include "bt_log.h"
#include "bt_printf.h"
#include "bt_password_words.h"

static const size_t nbWord = sizeof(commonWord) / sizeof(commonWord[0]);

/////////////////////////////// Saisie masquée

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
    int bt_fgetss(char** dest,int showScore){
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
        int shownScore = -2;     // niveau affiché sous la saisie (-2 : rien encore, -1 : tout en gris)
        while(1){
            // Force du mot de passe sous la saisie, redessinée seulement quand le niveau change
            if(showScore && bt_isFancy()){
                (*dest)[len_mdp] = '\0';     // pendant la saisie, le texte n'a pas encore de fin
                int score = len_mdp == 0 ? -1 : passwordScore(*dest);
                if(score != shownScore){
                    printf("\033[?25l\0337\n");    // cache le curseur, retient sa place, puis descend d'une ligne
                    printScore(score);
                    printf("\0338\033[?25h");      // revient après les étoiles et remontre le curseur
                    fflush(stdout);
                    shownScore = score;
                }
            }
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
                if(showScore && bt_isFancy()){
                    printf("\n\n");      // passe sous les barres
                }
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
        if(showScore && bt_isFancy()){
            printf("\n\n");              // passe sous les barres
        }else if(showScore && len_mdp > 0){
            // Affichage simple : le curseur ne peut pas remonter, la force est affichée une seule fois
            (*dest)[len_mdp] = '\0';
            printScore(passwordScore(*dest));
        }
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
    int bt_fgetss(char** dest,int showScore){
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

        int shownScore = -2;     // niveau affiché sous la saisie (-2 : rien encore, -1 : tout en gris)
        while(1){
            // Force du mot de passe sous la saisie, redessinée seulement quand le niveau change
            if(showScore && bt_isFancy()){
                (*dest)[len_mdp] = '\0';     // pendant la saisie, le texte n'a pas encore de fin
                int score = len_mdp == 0 ? -1 : passwordScore(*dest);
                if(score != shownScore){
                    printf("\033[?25l\0337\n");    // cache le curseur, retient sa place, puis descend d'une ligne
                    printScore(score);
                    printf("\0338\033[?25h");      // revient après les étoiles et remontre le curseur
                    fflush(stdout);
                    shownScore = score;
                }
            }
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
                if(showScore && bt_isFancy()){
                    printf("\n\n");      // passe sous les barres
                }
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
        if(showScore && bt_isFancy()){
            printf("\n\n");              // passe sous les barres
        }else if(showScore && len_mdp > 0){
            // Affichage simple : le curseur ne peut pas remonter, la force est affichée une seule fois
            (*dest)[len_mdp] = '\0';
            printScore(passwordScore(*dest));
        }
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

/////////////////////////////// Force du mot de passe

// 1 si le mot de passe est surtout un mot courant (moins de 8 caractères à côté), 0 sinon
static int isDumbPassword(const char* password){
    size_t len = bt_strlen(password);
    if(len >= 14 + 8){      // le plus long mot de la liste fait 14 lettres : il reste forcément 8 caractères à côté
        return 0;
    }
    for(size_t w=0;w<nbWord;w++){
        const char* mot = commonWord[w];
        for(size_t i=0;i<len;i++){
            size_t j = 0;
            while(mot[j] != '\0' && (mot[j] == password[i+j] || mot[j] - 32 == password[i+j])){
                j++;
            }
            if(mot[j] == '\0' && len - j < 8){
                return 1;
            }
        }
    }
    return 0;
}

int passwordScore(char* password){
    size_t len = bt_strlen(password);

    int min = 0;
    int maj = 0;
    int num = 0;
    int spe = 0;
    int valeur = 0;

    for(size_t i =0;i<len;i++){
        if(password[i] >= 'a' && password[i] <= 'z'){
            min = 1;
        }else if(password[i] >= 'A' && password[i] <= 'Z'){
            maj = 1;
        }else if(password[i] >= '0' && password[i] <= '9'){
            num = 1;
        }else{
            spe = 1;
        }
    }

    if(min) valeur += 26;
    if(maj) valeur += 26;
    if(num) valeur += 10;
    if(spe) valeur += 32; 

    int bits;
    if(valeur <= 10){
        bits = 33;
    }else if(valeur <= 26){
        bits = 47;
    }else if(valeur <= 36){
        bits = 52;
    }else if(valeur <= 52){
        bits = 57;
    }else if(valeur <= 62){
        bits = 60;
    }else{
        bits = 66;
    }

    int utils = 0;
    unsigned int previous = 0;          // caractère d'avant
    for(size_t i=0;i<len;i++){
        // Suite d'un caractère accentué (UTF-8) : déjà compté avec sa première case
        if((password[i] & 0xC0) == 0x80){
            continue;
        }

        // Un accent prend plusieurs cases : on les rassemble dans un seul nombre
        unsigned int current = (unsigned char)password[i];
        for(size_t j=i+1;(password[j] & 0xC0) == 0x80;j++){
            current = current * 256 + (unsigned char)password[j];
        }

        // Pareil que le caractère d'avant, ou juste à côté ("aa", "ab", "ba") : ne compte pas
        if(i == 0 || (current != previous && current != previous + 1 && current != previous - 1)){
            utils ++;
        }
        previous = current;
    }

    if(isDumbPassword(password)){
        return 0;
    }

    int score = utils * bits;
    if(score < PWD_WEAK){
        return 0;
    }else if(score < PWD_MEDIUM){
        return 1;
    }else if(score < PWD_STRONG){
        return 2;
    }else{
        return 3;
    }
}

void printScore(int codeScore){
    //  ━━━━━━━ ━━━━━━━ ━━━━━━━ ━━━━━━━
    //  Weak    Medium  Strong  Extreme
    const char* names[4] = {"Weak","Medium","Strong","Extreme"};
    const int colors[4][3] = {{248,113,113},{251,146,60},{74,222,128},{96,165,250}};
    const int grey[3] = {148,163,184};

    // Ligne 1 : les barres, en couleur jusqu'au niveau atteint (décalées pour s'aligner sur le bloc PWD de la question)
    printf("%s",bt_sym("    ",""));
    for(int i=0;i<4;i++){
        const int* c = i <= codeScore ? colors[i] : grey;
        printf_RGB(c[0],c[1],c[2],"%s ",i <= codeScore ? bt_sym("━━━━━━━","#######") : bt_sym("━━━━━━━","-------"));
    }
    printf("\n");
    // Ligne 2 : les noms
    printf("%s",bt_sym("    ",""));
    for(int i=0;i<4;i++){
        const int* c = i <= codeScore ? colors[i] : grey;
        printf_RGB(c[0],c[1],c[2],"%-7s ",names[i]);
    }
    printf("\n");
}
