#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stddef.h>
#include <time.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <sys/ioctl.h>
    #include <unistd.h>
#endif

#include "bt_printf.h"
#include "bt_utils.h"
#include "bt_log.h"

#include "../OpenSSL/bt_OpenSSL_usage.h"
#include "../yyJSON/bt_yyJSON_usage.h"

#ifdef _WIN32
    // Réglages d'origine de la console, pour les remettre à la fin du programme
    static UINT oldOutputCP = 0;
    static UINT oldInputCP = 0;
    static DWORD oldConsoleMode = 0;
    static int oldModeSaved = 0;
    static int oldConsole = 0;      // 1 : la console refuse les codes couleur (avant Windows 10)

    static void restoreConsole(void){
        if(oldOutputCP != 0){
            SetConsoleOutputCP(oldOutputCP);
        }
        if(oldInputCP != 0){
            SetConsoleCP(oldInputCP);
        }
        if(oldModeSaved){
            SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE),oldConsoleMode);
        }
    }
#endif

// 1 : boîtes UTF-8 en couleur, 0 : ASCII sans couleur ("fancy" de conf.json, réglé par bt_setFancy)
static int fancyMode = 1;

// Prépare la console au tout premier affichage : UTF-8 et codes couleur ANSI. Sans effet hors Windows.
void initConsole(void){
    static int done = 0;
    if(done){
        return;
    }
    done = 1;
    #ifdef _WIN32
        oldOutputCP = GetConsoleOutputCP();
        SetConsoleOutputCP(CP_UTF8);
        // Le clavier envoie du Windows-1252, que bt_fgetss convertit en UTF-8
        oldInputCP = GetConsoleCP();
        SetConsoleCP(1252);
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        if(GetConsoleMode(out,&oldConsoleMode)){
            oldModeSaved = 1;
            if(!SetConsoleMode(out,oldConsoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)){
                // Vieille console : les codes couleur s'afficheraient tels quels, affichage simple obligatoire
                oldConsole = 1;
                fancyMode = 0;
            }
        }
        atexit(restoreConsole);
    #endif
}

void bt_setFancy(int fancy){
    initConsole();
    fancyMode = (fancy != 0);
    #ifdef _WIN32
        if(oldConsole){
            fancyMode = 0;
        }
    #endif
}

const char* bt_sym(const char* fancy,const char* simple){
    if(fancyMode){
        return fancy;
    }
    return simple;
}

void printf_RGB(int r, int g, int b, const char* format, ...) {
    initConsole();
    va_list args;
    va_start(args, format);
    if(fancyMode){
        printf("\033[38;2;%d;%d;%dm", r, g, b);
    }
    vprintf(format, args);
    if(fancyMode){
        printf("\033[0m");
    }
    va_end(args);
}

void printf_RGB_BG(int fr, int fg, int fb, int br, int bg, int bb, const char* format, ...) {
    initConsole();
    va_list args;
    va_start(args, format);
    if(fancyMode){
        printf("\033[38;2;%d;%d;%dm\033[48;2;%d;%d;%dm", fr, fg, fb, br, bg, bb);
    }
    vprintf(format, args);
    if(fancyMode){
        printf("\033[0m");
    }
    va_end(args);
}

void char_RGB(int r, int g, int b, char c) {
    initConsole();
    if(!fancyMode){
        printf("%c", c);
        return;
    }
    printf("\033[38;2;%d;%d;%dm", r, g, b);
    printf("%c", c);
    printf("\033[0m");
}

static void printLevel(int r, int g, int b, const char* symbol, const char* label, const char* format, va_list args) BT_PRINTF_CHECK(6,0);

static void printLevel(int r, int g, int b, const char* symbol, const char* label, const char* format, va_list args){
    initConsole();
    if(!fancyMode){
        printf("[%s] ",label);
        vprintf(format,args);
        printf("\n");
        return;
    }
    printf_RGB(r,g,b," %s  ",symbol);
    printf_RGB_BG(0,0,0,r,g,b," %s ",label);
    printf("\033[38;2;%d;%d;%dm ",r,g,b);
    vprintf(format,args);
    printf(" \n\033[0m");
}

void print_ERR(const char* format, ...){
    va_list args;
    va_start(args,format);
    printLevel(255,0,0,"✗","ERR",format,args);
    va_end(args);
}

void print_INF(const char* format, ...){
    va_list args;
    va_start(args,format);
    printLevel(167,139,250,"ℹ","INF",format,args);  // lavande
    va_end(args);
}

void print_WRN(const char* format, ...){
    va_list args;
    va_start(args,format);
    printLevel(255,165,0,"⚑","WRN",format,args);
    va_end(args);
}

void print_SUC(const char* format, ...){
    va_list args;
    va_start(args,format);
    printLevel(0,255,0,"✓","SUC",format,args);
    va_end(args);
}

///////////////////////////// Invites de saisie : PWD (mot de passe), ASK (validation Y/n), ENT (texte)

// Couleurs des invites (r,g,b) : à changer ici seulement
#define PROMPT_PWD_COLOR    96,165,250      // bleu       : tout ce qui touche à un mot de passe
#define PROMPT_ASK_COLOR    251,191,36      // ambre      : validations, suit le WRN qui pose la question
#define PROMPT_ENT_COLOR    74,222,128      // vert       : saisie de texte
#define PROMPT_LABEL_COLOR  148,163,184     // gris       : libellé (« - Master password : »)
#define PROMPT_YES_COLOR    74,222,128      // vert doux  : Y
#define PROMPT_NO_COLOR     248,113,113     // rouge doux : n

void bt_printPromptPassword(const char* context,const char* subContext,const char* label){
    if(label == NULL){
        label = "Password";
    }
    initConsole();
    if(!fancyMode){
        printf("[PWD] ");
        if(context != NULL && subContext != NULL){
            printf("%s / %s - ",context,subContext);
        }else if(context != NULL){
            printf("%s - ",context);
        }
        printf("%s : ",label);
        fflush(stdout);
        return;
    }
    printf_RGB(PROMPT_PWD_COLOR," ›  ");
    printf_RGB_BG(0,0,0,PROMPT_PWD_COLOR," PWD ");
    if(context != NULL && subContext != NULL){
        printf_RGB(PROMPT_PWD_COLOR," %s / %s ",context,subContext);
    }else if(context != NULL){
        printf_RGB(PROMPT_PWD_COLOR," %s ",context);
    }else{
        printf(" ");
    }
    printf_RGB(PROMPT_LABEL_COLOR,"- %s : ",label);
    fflush(stdout);
}

void bt_printPromptConfirm(const char* label,int defaultAnswer){
    if(label == NULL){
        label = "Accept";
    }
    // La réponse par défaut (Entrée seule) est en majuscule
    const char* yes = "y";
    const char* no = "N";
    if(defaultAnswer){
        yes = "Y";
        no = "n";
    }
    initConsole();
    if(!fancyMode){
        printf("[ASK] %s ? [%s/%s] : ",label,yes,no);
        fflush(stdout);
        return;
    }
    printf_RGB(PROMPT_ASK_COLOR," ›  ");
    printf_RGB_BG(0,0,0,PROMPT_ASK_COLOR," ASK ");
    printf_RGB(PROMPT_LABEL_COLOR," - %s ? [",label);
    printf_RGB(PROMPT_YES_COLOR,"%s",yes);
    printf_RGB(PROMPT_LABEL_COLOR,"/");
    printf_RGB(PROMPT_NO_COLOR,"%s",no);
    printf_RGB(PROMPT_LABEL_COLOR,"] : ");
    fflush(stdout);
}

void bt_printPromptText(const char* context,const char* label){
    if(label == NULL){
        label = "Text";
    }
    initConsole();
    if(!fancyMode){
        printf("[ENT] ");
        if(context != NULL){
            printf("%s - ",context);
        }
        printf("%s : ",label);
        fflush(stdout);
        return;
    }
    printf_RGB(PROMPT_ENT_COLOR," ›  ");
    printf_RGB_BG(0,0,0,PROMPT_ENT_COLOR," ENT ");
    if(context != NULL){
        printf_RGB(PROMPT_ENT_COLOR," %s ",context);
    }else{
        printf(" ");
    }
    printf_RGB(PROMPT_LABEL_COLOR,"- %s : ",label);
    fflush(stdout);
}

int bt_isFancy(void){
    return fancyMode;
}
