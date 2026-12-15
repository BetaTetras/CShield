#ifndef BT_TYPES_H
#define BT_TYPES_H

#include <stddef.h>

#define VERSION_CSHIELD 0.1

typedef struct{
    int lenght;
    int uppercase;
    int lowercase;
    int digits;
    int symbols;
}GenParameter;

typedef struct {
    char* vault;
    char* app;
    char* id;
    char* pwd;
    char* note;
    char** tags;
    size_t nbOfTags;
    char* newAppName;
    char* newIDName;
    int newPassword;
    int tagsMethode;

    int show;
    char** searchedWords;
    size_t nbOfSearchedWord;
    char OpeLogTAGS;
    char OpeLogWORD;

    int history;

    GenParameter genParam;
}CShieldParams;

typedef struct{
    char* app;
    char* id;
    char* pwd;
    char* note;
    char** tags;
    size_t nbOfTags;
    char* created;
    char* updated;
    char* matchingSrc;
    char** password_history;
    char** password_history_dates;
    size_t nbOfOldPassword;
}CShieldEntry;

// Une app pour la liste des apps (bt_boxApps) : aucun secret, juste de quoi la décrire
typedef struct{
    char* app;
    char** ids;             // les ID de l'app, nbOfEntries éléments (NULL si l'app est vide)
    size_t nbOfEntries;
    char* updated;          // date de la dernière modification d'une entrée de l'app (NULL si l'app est vide)
}CShieldAppInfo;

typedef struct{
    const char* integrityErrorMsg;
    const char* appConcerned;
    const char* idConcerned;
    const char* fieldConcerned;
}CShieldIntegrityRes;

typedef struct{
    char* default_vault;
    char* vaults_dir_path;
    int log_action;
    char* log_action_path;
    int pbkdf2_iterations;
    int fancy;              // 1 : affichage en boîtes (bt_box*), 0 : affichage simple
    GenParameter gen;
}CShieldConf;

typedef struct{
    char symbole;
    char* date;
    char* vault;
    char* action;
}CShieldLogAction;

typedef struct{
    char* date;
    char* where;
    char* reason;
}CShieldLogError;

typedef struct{
    int error; // 1 = Error log, 0 = Action log
    int length;
    char** vaults;          // pointe dans argv (rien à libérer), NULL : tous les vaults
    size_t nbOfVaults;
    char actions[12];       // symboles des actions voulues (ex : "+-"), "" : toutes les actions
    char* since;
}CShieldLogFilter;



#endif
