#ifndef BT_TYPES_H
#define BT_TYPES_H

#include <stddef.h>

#define VERSION_CSHIELD 0.5

// VERSION_CSHIELD écrite en texte ("0.4"), pour la coller dans une chaîne à la compilation.
// Deux macros : la première remplace d'abord VERSION_CSHIELD par 0.4, la seconde le met entre guillemets.
#define BT_STRINGIFY(x) #x
#define BT_TO_STRING(x) BT_STRINGIFY(x)
#define VERSION_CSHIELD_STR BT_TO_STRING(VERSION_CSHIELD)

typedef struct{
    int length;
    int uppercase;
    int lowercase;
    int digits;
    int symbols;
}GenParameter;

// Mots donnés après --tags ou --search : items[0..count-1] (copies, à libérer), op '&' (--and, par défaut) ou '|' (--or).
// Vide : items NULL et count 0.
typedef struct{
    char** items;
    size_t count;
    char op;
}CShieldTermList;

// Paramètres de crt, mdf, dlt et shw, lus dans argv par fillUpEntryFromARGV (gen a son propre GenParameter).
// Valeurs de tagsMethod (0 : les tags ne sont pas modifiés)
#define TAGS_REPLACE 1      // --tags        : remplace tous les tags
#define TAGS_ADD     2      // --add-tags    : ajoute aux tags existants
#define TAGS_REMOVE  3      // --remove-tags : retire des tags existants

// À libérer avec bt_freeCShieldParams : pwd (effacé avant), vault, tags et searchedWords. app, id, note, link, newAppName
// et newIDName pointent dans argv (rien à libérer).
typedef struct {
    char* vault;
    char* app;
    char* id;
    char* pwd;
    char* note;
    char* link;
    CShieldTermList tags;
    char* newAppName;
    char* newIDName;
    int newPassword;
    int tagsMethod;

    int show;
    CShieldTermList searchedWords;

    int history;
}CShieldParams;

typedef struct{
    char* app;
    char* id;
    char* pwd;
    char* note;
    char* link;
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
    int backups;
    GenParameter gen;
}CShieldConf;

typedef struct{
    char symbol;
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
