#include <stdint.h> 
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
    #include <direct.h>
    #define MKDIR(p) _mkdir(p)
#else
    #include <sys/stat.h>
    #define MKDIR(p) mkdir(p, 0700)
#endif

#include "bt_yyJSON_usage.h"
#include "bt_utils.h"
#include "bt_log.h"
#include "bt_types.h"
#include "bt_conf.h"
#include "bt_printf.h"

// Ne jamais appeler LOG_ERROR depuis bt_strcpy / bt_strcat / bt_strlen : bt_logError les utilise (boucle infinie).
void bt_logError(const char* file,int line,const char* func,const char* reason){
    char* path = NULL;
    if(getCShieldDir(&path) || bt_strcat(&path,"/log")){
        free(path);
        return;
    }
    MKDIR(path);    // crée log/ s'il n'existe pas
    if(bt_strcat(&path,"/error.log")){
        free(path);
        return;
    }
    FILE* log_f = fopen(path, "a");
    free(path);
    if(log_f == NULL){
        return;
    }

    char time_str[32] = "?";
    time_t t = time(NULL);
    struct tm* now = localtime(&t);
    if(now != NULL){
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", now);
    }

    fprintf(log_f, "[%s] - Error : %s:%d %s() - %s\n", time_str, file, line, func, reason);
    fclose(log_f);
}    

// Ouvre le fichier du journal des actions en ajout et remplit time_str (heure locale).
// Renvoie NULL si log_action vaut false ou en cas d'erreur (écrite dans error.log) : il n'y a alors rien à écrire.
static FILE* openActionLog(char time_str[32]){
    int state;
    state = isActionLoggerActivated();
    if(state == -1){
        LOG_ERROR("Something went wrong while fetching the status of log_action in the conf");
        return NULL;
    }else if(state == 0){
        // Logger == false -> On log rien
        return NULL;
    }

    char* logActionPath = NULL;
    state = getActionLoggerPath(&logActionPath);
    if(state == 1){
        LOG_ERROR("Something went wrong while fetching the path of the action logger");
        return NULL;
    }
    // Chemin en UTF-8 ; sous Windows, fopen attend du Windows-1252
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&logActionPath,logActionPath)){
            LOG_ERROR("Path of the action logger not convertible to Windows-1252 (bt_utf8ToCp1252)");
            free(logActionPath);
            return NULL;
        }
    #endif
    FILE* log_f = fopen(logActionPath, "a");
    free(logActionPath);
    if(log_f == NULL){
        LOG_ERROR("Impossible to open the action log file (log_action_path in conf.json, does the folder exist ?)");
        return NULL;
    }

    time_str[0] = '?';
    time_str[1] = '\0';
    time_t t = time(NULL);
    struct tm* now = localtime(&t);
    if(now != NULL){
        strftime(time_str, 32, "%Y-%m-%d %H:%M:%S", now);
    }
    return log_f;
}

void bt_logAction(char method,const char* vault,int numberOfModif){
    char time_str[32];
    FILE* log_f = openActionLog(time_str);
    if(log_f == NULL){
        return;
    }

    if(method == ACTION_DELETE){
        if(numberOfModif > 1){
            fprintf(log_f,"[%c] - %s - \"%s\" - Remove %d entries\n",method,time_str,vault,numberOfModif);
        }else{
            fprintf(log_f,"[%c] - %s - \"%s\" - Remove %d entry\n",method,time_str,vault,numberOfModif);
        }
    }else if( method == ACTION_ADD){
        fprintf(log_f,"[%c] - %s - \"%s\" - Add new entry\n",method,time_str,vault);
    }else if(method == ACTION_MODIFY){
        fprintf(log_f,"[%c] - %s - \"%s\" - Modify an entry\n",method,time_str,vault);
    }else if(method == ACTION_VAULT_PWD){
        fprintf(log_f,"[%c] - %s - \"%s\" - Password of vault changed\n",method,time_str,vault);
    }else if(method == ACTION_WRONG_PWD){
        fprintf(log_f,"[%c] - %s - \"%s\" - Wrong password\n",method,time_str,vault);
    }else if(method == ACTION_VAULT_CREATED){
        fprintf(log_f,"[v] - %s - \"%s\" - Vault created\n",time_str,vault);
    }else{
        fprintf(log_f,"[%c] - %s - \"%s\" - unknown action\n",'?',time_str,vault);
    }
    fclose(log_f);
}

void bt_logVaultAction(char method,const char* vault,const char* target){
    char time_str[32];
    FILE* log_f = openActionLog(time_str);
    if(log_f == NULL){
        return;
    }
    if(target == NULL){
        target = "?";
    }

    if(method == ACTION_DECRYPT){
        fprintf(log_f,"[>] - %s - \"%s\" - Decrypted to plain JSON '%s'\n",time_str,vault,target);
    }else if(method == ACTION_ENCRYPT){
        fprintf(log_f,"[<] - %s - \"%s\" - Vault created from JSON '%s'\n",time_str,vault,target);
    }else if(method == ACTION_ENCRYPT_REPLACE){
        fprintf(log_f,"[<] - %s - \"%s\" - Vault replaced from JSON '%s'\n",time_str,vault,target);
    }else if(method == ACTION_REMOVE){
        fprintf(log_f,"[x] - %s - \"%s\" - Vault removed\n",time_str,vault);
    }else if(method == ACTION_RENAME){
        fprintf(log_f,"[~] - %s - \"%s\" - Vault renamed to '%s'\n",time_str,vault,target);
    }else if(method == ACTION_COPY){
        fprintf(log_f,"[=] - %s - \"%s\" - Vault copied to '%s'\n",time_str,vault,target);
    }else{
        fprintf(log_f,"[?] - %s - \"%s\" - unknown action\n",time_str,vault);
    }
    fclose(log_f);
}

int getAllActionLog(CShieldLogAction** actions,size_t* nbrOfAction){
    if(actions == NULL || nbrOfAction == NULL){
        LOG_ERROR("Corrupted pointer (actions == NULL || nbrOfAction == NULL)");
        return 1;
    }
    *actions = NULL;
    *nbrOfAction = 0;

    char* logActionPath = NULL;
    if(getActionLoggerPath(&logActionPath)){
        LOG_ERROR("Impossible to fetch the action log path");
        return 1;
    }
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&logActionPath,logActionPath)){
            LOG_ERROR("Path of the action log not convertible to Windows-1252");
            free(logActionPath);
            return 1;
        }
    #endif

    FILE* logAction = fopen(logActionPath,"r");
    free(logActionPath);
    if(logAction == NULL){
        return 2;       // pas encore de log : aucune action enregistrée
    }

    char line[4096];
    while(fgets(line,sizeof(line),logAction) != NULL){
        CShieldLogAction action;
        int state = parseActionLogLine(&action,line);
        if(state == 2){
            // Ligne abîmée : on passe à la suivante
            bt_multiFree(3,action.date,action.vault,action.action);
            continue;
        }

        // Une case de plus dans le tableau
        CShieldLogAction* tmp = NULL;
        if(state == 0){
            tmp = realloc(*actions,(*nbrOfAction + 1) * sizeof(CShieldLogAction));
        }
        if(tmp == NULL){
            LOG_ERROR("Error while reading the action log (parseActionLogLine or realloc)");
            bt_multiFree(3,action.date,action.vault,action.action);
            for(size_t i=0;i<*nbrOfAction;i++){
                bt_multiFree(3,(*actions)[i].date,(*actions)[i].vault,(*actions)[i].action);
            }
            free(*actions);
            *actions = NULL;
            *nbrOfAction = 0;
            fclose(logAction);
            return 1;
        }
        *actions = tmp;
        (*actions)[*nbrOfAction] = action;
        (*nbrOfAction)++;
    }

    fclose(logAction);
    return 0;
}

int parseActionLogLine(CShieldLogAction* action,char* line){
    if(action == NULL || line == NULL){
        LOG_ERROR("Corrupted pointer (action == NULL or line == NULL)");
        return 1;
    }
    *action = (CShieldLogAction){0};
    size_t len = bt_strlen(line);
    if(len > 0 && line[len-1] == '\n'){
        len --;
    }

    // Fin du vault = 2e " de la ligne (interdit dans un nom de vault). Ligne abîmée, trop courte ou sans action : 2
    int endVault = bt_strchrxt(line,'"',1);
    if(endVault < 30 || (size_t)endVault + 4 > len - 1){
        return 2;
    }

    // Symbole
    if(bt_strcoot(line[1],"+*-!@><~=xv?") == 0){
        return 2;
    }
    action->symbol = line[1];
    // Date
    int state = bt_strcpybxy(&action->date,line,6,24);
    if(state){
        LOG_ERROR("Error while copying a part of the log action (date)");
        return 1;
    }
    // Vault
    state = bt_strcpybxy(&action->vault,line,29,(size_t)endVault-1);
    if(state){
        LOG_ERROR("Error while copying a part of the log action (vault)");
        return 1;
    }
    // Action, sans le '\n' final
    state = bt_strcpybxy(&action->action,line,(size_t)endVault+4,len-1);
    if(state){
        LOG_ERROR("Error while copying a part of the log action (action)");
        return 1;
    }

    return 0;
}

int parseErrorLogLine(CShieldLogError* error,char* line){
    if(error == NULL || line == NULL ){
        LOG_ERROR("error == NULL || line == NULL");
        return 1;
    }

    *error = (CShieldLogError){0};
    size_t len = bt_strlen(line);
    if(len > 0 && line[len-1] == '\n'){
        len --;
    }

    // Séparateur entre l'emplacement et la raison : "() - ", écrit juste après le nom de la fonction.
    // Compter les '-' ne suffit pas : le chemin du fichier peut en contenir.
    const char* end = strstr(line,"() - ");
    if(end == NULL){
        return 2;
    }
    int sep = (int)(end - line) + 3;      // position du '-' dans "() - "
    if(sep < 34 || line[0] != '[' || line[20] != ']' || line[22] != '-' || (size_t)sep + 2 > len - 1){
        return 2;
    }

    // Date
    int state = bt_strcpybxy(&error->date,line,1,19);
    if(state){
        LOG_ERROR("Error while copying a part of the log error (date)");
        return 1;
    }
    // Where : entre "- Error : " (son '-' est en 22, vérifié plus haut) et sep
    state = bt_strcpybxy(&error->where,line,32,(size_t)sep-2);
    if(state){
        LOG_ERROR("Error while copying a part of the log error (where)");
        return 1;
    }
    // Reason
    state = bt_strcpybxy(&error->reason,line,(size_t)sep+2,len-1);
    if(state){
        LOG_ERROR("Error while copying a part of the log error (reason)");
        return 1;
    }

    return 0;
}

int getAllErrorLog(CShieldLogError** errors,size_t* nbrOfError){
    if(errors == NULL || nbrOfError == NULL){
        LOG_ERROR("Corrupted pointer (errors == NULL || nbrOfError == NULL)");
        return 1;
    }
    *errors = NULL;
    *nbrOfError = 0;

    char* logErrorPath = NULL;
    if(getErrorLogPath(&logErrorPath)){
        LOG_ERROR("Impossible to fetch the error log path");
        return 1;
    }
    // Chemin déjà prêt pour fopen (Windows-1252 sous Windows) : pas de conversion

    FILE* logError = fopen(logErrorPath,"r");
    free(logErrorPath);
    if(logError == NULL){
        return 2;
    }

    char line[4096];
    while(fgets(line,sizeof(line),logError) != NULL){
        CShieldLogError error;
        int state = parseErrorLogLine(&error,line);
        if(state == 2){
            bt_multiFree(3,error.date,error.reason,error.where);
            continue;
        }

        CShieldLogError* tmp = NULL;
        if(state == 0){
            tmp = realloc(*errors,(*nbrOfError + 1) * sizeof(CShieldLogError));
        }
        if(tmp == NULL){
            LOG_ERROR("Error while reading the error log (parseErrorLogLine or realloc)");
            bt_multiFree(3,error.date,error.reason,error.where);
            for(size_t i=0;i<*nbrOfError;i++){
                bt_multiFree(3,(*errors)[i].date,(*errors)[i].reason,(*errors)[i].where);
            }
            free(*errors);
            *errors = NULL;
            *nbrOfError = 0;
            fclose(logError);
            return 1;
        }
        *errors = tmp;
        (*errors)[*nbrOfError] = error;
        (*nbrOfError) ++;
    }

    fclose(logError);
    return 0;
}

int fillUpFilterLogFromARGV(CShieldLogFilter* filter,char* argv[],int argc){
    *filter = (CShieldLogFilter){0};
    filter->error = -1;
    filter->length = -1;
    filter->vaults = NULL;
    filter->since = NULL;

    int state;
    for(int i=2;i<argc;i++){
        if(isOneOfThemEqual(argv[i],2,"-t","--type")){
            if(filter->error != -1){
                print_WRN("Parameter '%s' already used",argv[i]);
                return 1;
            }
            if(i+1 >= argc){
                print_WRN("Log type missing after '%s' flag",argv[i]);
                return 1;
            }
            if(isOneOfThemEqual(argv[i+1],2,"error","action")){
                if(bt_strcmp(argv[i+1],"error") == 0){
                    filter->error = 1;
                }else{
                    filter->error = 0;
                }
            }else{
                print_WRN("Unknown log type '%s', use 'error' or 'action'",argv[i+1]);
                return 1;
            }
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"-l","--length")){
            if(filter->length != -1){
                print_WRN("Parameter '%s' already used",argv[i]);
                return 1;
            }
            if(i+1 >= argc){
                print_WRN("Length missing after '%s' flag",argv[i]);
                return 1;
            }
            int length_tmp = 0;
            state = bt_strtoi(argv[i+1],&length_tmp);
            if(state != 0 || length_tmp <= 0){
                print_WRN("'%s' is not a valid length, it must be a positive integer",argv[i+1]);
                return 1;
            }
            filter->length = length_tmp;
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"-v","--vault")){
            // On fais les check habituelle
            if(filter->vaults != NULL){
                print_WRN("Parameter '%s' already used",argv[i]);
                return 1;
            }
            if(i+1 >= argc){
                print_WRN("Vault name missing after '%s' flag",argv[i]);
                return 1;
            }
            // On vérifie qu'il y'a au moins un vault
            if(argv[i+1][0] == '-'){
                print_WRN("Vault name missing after '%s' flag",argv[i]);
                return 1;
            }
            // On cherche le nombre de vault 
            int nbrVault = 0;
            for(int j=i+1;j<argc;j++){
                if(argv[j][0] == '-'){
                    break;
                }else{
                    nbrVault++;
                }
            }
            // Les noms restent dans argv : rien à copier ni à libérer
            filter->vaults = &argv[i+1];
            filter->nbOfVaults = (size_t)nbrVault;
            i += nbrVault;
        }else if(isOneOfThemEqual(argv[i],2,"-s","--since")){
            if(filter->since != NULL){
                print_WRN("Parameter '%s' already used",argv[i]);
                return 1;
            }
            if(i+1 >= argc){
                print_WRN("Date missing after '%s' flag",argv[i]);
                return 1;
            }

            if(isValidDate(argv[i+1]) == 0){
                print_WRN("Invalid date '%s', expected YYYY-MM-DD (ex: 2026-12-01)",argv[i+1]);
                return 1;
            }
            filter->since = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"-a","--action")){
            if(filter->actions[0] != '\0'){
                print_WRN("Parameter '%s' already used",argv[i]);
                return 1;
            }
            if(i+1 >= argc || argv[i+1][0] == '-'){
                print_WRN("Action missing after '%s' flag",argv[i]);
                return 1;
            }
            // Une ou plusieurs actions, jusqu'au prochain flag : on garde leur symbole dans filter->actions
            while(i+1 < argc && argv[i+1][0] != '-'){
                i++;
                char s = 0;
                if(bt_strcmp(argv[i],"init") == 0) s = 'v';
                else if(bt_strcmp(argv[i],"crt") == 0) s = '+';
                else if(bt_strcmp(argv[i],"mdf") == 0) s = '*';
                else if(bt_strcmp(argv[i],"dlt") == 0) s = '-';
                else if(bt_strcmp(argv[i],"password") == 0) s = '!';
                else if(bt_strcmp(argv[i],"wrong") == 0) s = '@';
                else if(bt_strcmp(argv[i],"decrypt") == 0) s = '>';
                else if(bt_strcmp(argv[i],"encrypt") == 0) s = '<';
                else if(bt_strcmp(argv[i],"remove") == 0) s = 'x';
                else if(bt_strcmp(argv[i],"rename") == 0) s = '~';
                else if(bt_strcmp(argv[i],"copy") == 0) s = '=';
                if(s == 0){
                    print_WRN("Unknown action '%s'",argv[i]);
                    return 1;
                }
                // Pas de doublon : 11 symboles au plus, actions[12] ne déborde pas
                if(bt_strcoot(s,filter->actions) == 0){
                    filter->actions[bt_strlen(filter->actions)] = s;
                }
            }
        }else{
            print_WRN("Unknown parameter '%s'",argv[i]);
            return 1;
        }
    }

    if(filter->error == 1){
        if(filter->vaults != NULL){
            print_WRN("'--vault' is ignored with the error log");
        }
        if(filter->actions[0] != '\0'){
            print_WRN("'--action' is ignored with the error log");
        }
    }

    return 0;
}

int isValidDate(const char* date){
    if(bt_strlen(date) != 10){
        return 0;
    }
    for(int i=0;i<10;i++){
        if(i == 4 || i == 7){
            if(date[i] != '-'){
                return 0;
            }
        }else if(date[i] < '0' || date[i] > '9'){
            return 0;
        }
    }
    int month = (date[5]-'0')*10 + (date[6]-'0');
    int day = (date[8]-'0')*10 + (date[9]-'0');
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

int applyFilterActionLog(CShieldLogFilter filter,CShieldLogAction* old,size_t old_size,CShieldLogAction** new,size_t* new_size){
    // old peut être NULL si le log est vide (old_size == 0)
    if((old == NULL && old_size != 0) || new == NULL || new_size == NULL){
        LOG_ERROR("Corrupted pointer ((old == NULL && old_size != 0) || new == NULL || new_size == NULL)");
        return 1;
    }

    CShieldLogAction* tmp = NULL;
    *new_size = 0;

    CShieldLogAction* validList = NULL;
    size_t nbOfValid = 0;
    
    for(size_t i = old_size; i > 0; i--){
        int isValid = 1;
        // VAULT
        if(filter.vaults != NULL){
            isValid = 0;
            for(size_t j=0;j<filter.nbOfVaults;j++){
                if(bt_strcmp(filter.vaults[j],old[i-1].vault) == 0){
                    isValid = 1;
                    break;
                }
            }
        }
        // DATE
        if(filter.since != NULL){
            if(bt_strcmp(old[i-1].date,filter.since) < 0){
                isValid = 0;
            }
        }
        // ACTION
        if(filter.actions[0] != '\0'){
            if(bt_strcoot(old[i-1].symbol,filter.actions) == 0){
                isValid = 0;
            }
        }

        if(isValid == 1){
            nbOfValid++;
            tmp = realloc(validList,nbOfValid * sizeof(CShieldLogAction));
            if(tmp == NULL){
                LOG_ERROR("Something when wrong while allocating memory");
                free(validList);
                (*new) = NULL;
                return 1;
            }
            validList = tmp;
            tmp[nbOfValid-1] = old[i-1];
        }
    }

    *new = validList;
    *new_size = nbOfValid;
    if(filter.length != -1 && *new_size > (size_t)filter.length){
        *new_size = (size_t)filter.length;
    }
    return 0;
}

int applyFilterErrorLog(CShieldLogFilter filter,CShieldLogError* old,size_t old_size,CShieldLogError** new,size_t* new_size){
    // old peut être NULL si le log est vide (old_size == 0)
    if((old == NULL && old_size != 0) || new == NULL || new_size == NULL){
        LOG_ERROR("Corrupted pointer ((old == NULL && old_size != 0) || new == NULL || new_size == NULL)");
        return 1;
    }

    CShieldLogError* tmp = NULL;
    *new_size = 0;

    CShieldLogError* validList = NULL;
    size_t nbOfValid = 0;

    // Seuls since et length existent pour le log d'erreur (pas de vault ni d'action dans ses lignes)
    for(size_t i = old_size; i > 0; i--){
        // DATE
        if(filter.since != NULL){
            if(bt_strcmp(old[i-1].date,filter.since) < 0){
                continue;
            }
        }

        nbOfValid++;
        tmp = realloc(validList,nbOfValid * sizeof(CShieldLogError));
        if(tmp == NULL){
            LOG_ERROR("Something when wrong while allocating memory");
            free(validList);
            (*new) = NULL;
            return 1;
        }
        validList = tmp;
        tmp[nbOfValid-1] = old[i-1];
    }

    *new = validList;
    *new_size = nbOfValid;
    if(filter.length != -1 && *new_size > (size_t)filter.length){
        *new_size = (size_t)filter.length;
    }
    return 0;
}
