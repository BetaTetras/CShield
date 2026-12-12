#include <stdint.h> 
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

#ifdef _WIN32
    #include <direct.h>
    #define MKDIR(p) _mkdir(p)
#else
    #include <sys/stat.h>
    #define MKDIR(p) mkdir(p, 0700)
#endif

#include "cson.h"
#include "bt_utils.h"
#include "bt_log.h"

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

void bt_logAction(char methode,char* vault,int numberOfModif){
    char time_str[32];
    FILE* log_f = openActionLog(time_str);
    if(log_f == NULL){
        return;
    }

    if(methode == '-'){
        if(numberOfModif > 1){
            fprintf(log_f,"[%c] - %s - '%s' - Remove %d entries\n",methode,time_str,vault,numberOfModif);
        }else{
            fprintf(log_f,"[%c] - %s - '%s' - Remove %d entry\n",methode,time_str,vault,numberOfModif);
        }
    }else if( methode == '+'){
        fprintf(log_f,"[%c] - %s - '%s' - Add new entry\n",methode,time_str,vault);
    }else if(methode == '*'){
        fprintf(log_f,"[%c] - %s - '%s' - Modify an entry\n",methode,time_str,vault);
    }else if(methode == '!'){
        fprintf(log_f,"[%c] - %s - '%s' - Password of vault changed\n",methode,time_str,vault);
    }else if(methode == '@'){
        fprintf(log_f,"[%c] - %s - '%s' - Wrong password\n",methode,time_str,vault);
    }else if(methode == 'v'){
        fprintf(log_f,"[+] - %s - '%s' - Vault created\n",time_str,vault);
    }else{
        fprintf(log_f,"[%c] - %s - '%s' - unknown action\n",'?',time_str,vault);
    }
    fclose(log_f);
}

void bt_logVaultAction(char methode,const char* vault,const char* target){
    char time_str[32];
    FILE* log_f = openActionLog(time_str);
    if(log_f == NULL){
        return;
    }
    if(target == NULL){
        target = "?";
    }

    if(methode == 'd'){
        fprintf(log_f,"[>] - %s - '%s' - Decrypted to plain JSON '%s'\n",time_str,vault,target);
    }else if(methode == 'e'){
        fprintf(log_f,"[<] - %s - '%s' - Vault created from JSON '%s'\n",time_str,vault,target);
    }else if(methode == 'E'){
        fprintf(log_f,"[<] - %s - '%s' - Vault replaced from JSON '%s'\n",time_str,vault,target);
    }else if(methode == 'x'){
        fprintf(log_f,"[x] - %s - '%s' - Vault removed\n",time_str,vault);
    }else if(methode == 'r'){
        fprintf(log_f,"[~] - %s - '%s' - Vault renamed to '%s'\n",time_str,vault,target);
    }else if(methode == 'c'){
        fprintf(log_f,"[=] - %s - '%s' - Vault copied to '%s'\n",time_str,vault,target);
    }else{
        fprintf(log_f,"[?] - %s - '%s' - unknown action\n",time_str,vault);
    }
    fclose(log_f);
}
