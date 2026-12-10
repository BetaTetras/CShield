// Sous Linux : fait déclarer readlink malgré -std=c11 (doit rester avant les #include)
#ifndef _WIN32
    #define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <unistd.h>
#endif

#include "cson.h"
#include "bt_conf.h"
#include "bt_string.h"
#include "bt_log.h"

int getConfPath(char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }

    int state;
    char* projectRoot = NULL;
    char* confPath = calloc(512, sizeof(char));
    if(confPath == NULL){
        LOG_ERROR("Error while allocating memory (confPath calloc)");
        return 1;
    }
    state = getCShieldDir(&projectRoot);
    if(state){
        free(confPath);
        LOG_ERROR("Impossible to fetch the CShield directory (getCShieldDir)");
        return 1;
    }

    snprintf(confPath,512,"%s/.config/conf.json",projectRoot);
    free(projectRoot);
    *dest = confPath;
    return 0;
}

int getGenParam(GenParameter* p){
    JsonValue conf;
    size_t indexor;
    int state = getConf(&conf);
    if(state){
        return 1;
    }

    if(conf.type != JSON_OBJECT){
        freeValue(conf);
        LOG_ERROR("conf.json altered (conf.json is not an object)");
        return 1;
    }

    indexor = getIndexFromObjectWithKey(conf.value.object,"generator");
    if(indexor == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'generator' key)");
        return 1;
    }

    JsonValue* generator_obj = &conf.value.object->listeOfPair[indexor].value;
    if(generator_obj->type != JSON_OBJECT){
        freeValue(conf);
        LOG_ERROR("conf.json altered or corrupted, value of 'generator' is not an object");
        return 1;
    }
    size_t indexLenght = getIndexFromObjectWithKey(generator_obj->value.object,"length");
    if(indexLenght == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'length' key inside 'generator' object)");
        return 1;
    }
    if(generator_obj->value.object->listeOfPair[indexLenght].value.type != JSON_NUMBER){
        freeValue(conf);
        LOG_ERROR("conf.json altered ('length' value is not an integer)");
        return 1;
    }
    p->lenght = generator_obj->value.object->listeOfPair[indexLenght].value.value.integer;
    
    size_t indexUppercase = getIndexFromObjectWithKey(generator_obj->value.object,"uppercase");
    if(indexUppercase == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'uppercase' key inside 'generator' object)");
        return 1;
    }
    if(generator_obj->value.object->listeOfPair[indexUppercase].value.type != JSON_BOOL){
        freeValue(conf);
        LOG_ERROR("conf.json altered ('uppercase' value is not a boolean)");
        return 1;
    }
    p->uppercase = generator_obj->value.object->listeOfPair[indexUppercase].value.value.integer;

    size_t indexLowercase = getIndexFromObjectWithKey(generator_obj->value.object,"lowercase");
    if(indexLowercase == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'lowercase' key inside 'generator' object)");
        return 1;
    }
    if(generator_obj->value.object->listeOfPair[indexLowercase].value.type != JSON_BOOL){
        freeValue(conf);
        LOG_ERROR("conf.json altered ('lowercase' value is not a boolean)");
        return 1;
    }
    p->lowercase = generator_obj->value.object->listeOfPair[indexLowercase].value.value.integer;

    size_t indexDigits = getIndexFromObjectWithKey(generator_obj->value.object,"digits");
    if(indexDigits == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'digits' key inside 'generator' object)");
        return 1;
    }
    if(generator_obj->value.object->listeOfPair[indexDigits].value.type != JSON_BOOL){
        freeValue(conf);
        LOG_ERROR("conf.json altered ('digits' value is not a boolean)");
        return 1;
    }
    p->digits = generator_obj->value.object->listeOfPair[indexDigits].value.value.integer;

    size_t indexSymbols = getIndexFromObjectWithKey(generator_obj->value.object,"symbols");
    if(indexSymbols == (size_t)-1){
        freeValue(conf);
        LOG_ERROR("conf.json altered (no 'symbols' key inside 'generator' object)");
        return 1;
    }
    if(generator_obj->value.object->listeOfPair[indexSymbols].value.type != JSON_BOOL){
        freeValue(conf);
        LOG_ERROR("conf.json altered ('symbols' value is not a boolean)");
        return 1;
    }
    p->symbols = generator_obj->value.object->listeOfPair[indexSymbols].value.value.integer;

    freeValue(conf);
    return 0;
}

int getErrorLogPath(char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }

    int state;
    char* projectRoot = NULL;
    char* confPath = calloc(512, sizeof(char));
    if(confPath == NULL){
        LOG_ERROR("Error while allocating memory (confPath calloc)");
        return 1;
    }
    state = getCShieldDir(&projectRoot);
    if(state){
        free(confPath);
        LOG_ERROR("Impossible to fetch the CShield directory (getCShieldDir)");
        return 1;
    }

    snprintf(confPath,512,"%s/log/error.log",projectRoot);
    free(projectRoot);
    *dest = confPath;
    return 0;
}

int getActionLoggerPath(char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    JsonValue conf;
    if(getConf(&conf)){
        LOG_ERROR("Impossible to get conf.json");
        return 1;
    }
    if(conf.type != JSON_OBJECT){
        LOG_ERROR("conf.json altered (conf.json is not an object)");
        freeValue(conf);
        return 1;
    }

    size_t indexPath = getIndexFromObjectWithKey(conf.value.object,"log_action_path");
    if(indexPath == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'log_action_path' key)");
        freeValue(conf);
        return 1;
    }
    if(conf.value.object->listeOfPair[indexPath].value.type != JSON_STRING){
        LOG_ERROR("conf.json altered ('log_action_path' is not a string)");
        freeValue(conf);
        return 1;
    }
    char* path = NULL;
    if(bt_strcpy(&path,conf.value.object->listeOfPair[indexPath].value.value.string)){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        free(path);
        freeValue(conf);
        return 1;
    }
    *dest = path;
    freeValue(conf);
    return 0;
}

int getConf(JsonValue* destConf){
    int state;
    char* confPath = NULL;

    state = getConfPath(&confPath);
    if(state == 1){
        return 1;
    }

    *destConf = initCsonFromFile(confPath);
    free(confPath);
    if(destConf->type == JSON_ERROR){
        LOG_ERROR("Impossible to read conf.json (initCsonFromFile)");
        return 1;
    }

    return 0;
}

int setDefaultVault(char* newDefaultVault){
    JsonValue conf;
    if(getConf(&conf)){
        return 1;
    }

    size_t indexDefaultVault = getIndexFromObjectWithKey(conf.value.object,"default_vault");
    if(indexDefaultVault == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'default_vault' key)");
        freeValue(conf);
        return 1;
    }

    if(conf.value.object->listeOfPair[indexDefaultVault].value.type != JSON_STRING){
        LOG_ERROR("conf.json altered ('default_vault' is not a string)");
        freeValue(conf);
        return 1;
    }

    JsonPair newDefaultVault_pair;
    JsonValue newDefaultVault_v;
    if(newJsonString(&newDefaultVault_v,newDefaultVault)){
        LOG_ERROR("Something when wrong while initializing a new JsonString (newJsonString)");
        freeValue(conf);
        return 1;
    }
    newDefaultVault_pair.key = "default_vault";
    newDefaultVault_pair.value = newDefaultVault_v;

    if(modifyObject(conf.value.object,newDefaultVault_pair,indexDefaultVault)){
        LOG_ERROR("Something when wrong while modifing an Json object (modifyObject)");
        freeValue(conf);
        freeValue(newDefaultVault_v);
        return 1;
    }
    freeValue(newDefaultVault_v);   // modifyObject en a fait une copie

    if(writeConf(&conf)){
        freeValue(conf);
        return 1;
    }

    freeValue(conf);
    return 0;
}

int writeConf(const JsonValue* newConf){
    if(newConf == NULL){
        LOG_ERROR("One of the pointers was null or size was zero (newConf == NULL)");
        return 1;
    }

    char* confPath = NULL;
    if(getConfPath(&confPath)){
        LOG_ERROR("Something when wrong while fetching the path of the conf (getConfPath)");
        return 1;
    }
    char* confPathTmp = NULL;
    if(bt_strcpy(&confPathTmp,confPath) || bt_strcat(&confPathTmp,".tmp")){
        LOG_ERROR("Something when wrong while copying a string (bt_strcat(&pathTmp,'.tmp'))");
        free(confPathTmp);
        free(confPath);
        return 1;
    }

    FILE* f = fopen(confPathTmp,"wb");
    if(f == NULL){
        LOG_ERROR(strerror(errno));
        free(confPathTmp);
        free(confPath);
        return 1;
    }

    if(fprintfValue(f,*newConf)){
        LOG_ERROR("Something when wrong while writing inside the temporary conf file (fprintfValue(f,*newConf))");
        fclose(f);
        remove(confPathTmp);
        free(confPathTmp);
        free(confPath);
        return 1;
    }

    if(fclose(f) != 0){
        LOG_ERROR("Something when wrong while closing the file (fclose(f))");
        remove(confPathTmp);
        free(confPathTmp);
        free(confPath);
        return 1;
    }

    #ifdef _WIN32
        if(!MoveFileExA(confPathTmp, confPath, MOVEFILE_REPLACE_EXISTING)){
            char error[64];
            sprintf(error,"MoveFileExA failed (code = %lu)",(long unsigned)GetLastError());
            LOG_ERROR(error);
            remove(confPathTmp);
            free(confPathTmp);
            free(confPath);
            return 1;
        }
    #else
        if(rename(confPathTmp,confPath)){
            LOG_ERROR(strerror(errno));
            remove(confPathTmp);
            free(confPathTmp);
            free(confPath);
            return 1;
        }
    #endif

    free(confPathTmp);
    free(confPath);
    return 0;

}

int getDefaultVault(char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    JsonValue conf;
    if(getConf(&conf)){
        return 1;
    }
    size_t indexDefaultVault = getIndexFromObjectWithKey(conf.value.object,"default_vault");
    if(indexDefaultVault == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'default_vault' key)");
        freeValue(conf);
        return 1;
    }
    JsonValue* target = &conf.value.object->listeOfPair[indexDefaultVault].value;
    if(target->type != JSON_STRING){
        LOG_ERROR("conf.json altered ('default_vault' is not a string)");
        freeValue(conf);
        return 1;
    }
    if(bt_strcpy(dest,target->value.string)){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        freeValue(conf);
        return 1;
    }
    
    freeValue(conf);
    return 0;
}

// Dossier de CShield = dossier de l'exécutable.
// Pas de LOG_ERROR ici : bt_logError appelle cette fonction (boucle infinie). Les appelants logguent.
int getCShieldDir(char** pathDest){
    if(pathDest == NULL){
        return 1;
    }

    char exe[4096];
    #ifdef _WIN32
        DWORD len = GetModuleFileNameA(NULL,exe,sizeof(exe));
        if(len == 0 || len >= sizeof(exe)){
            return 1;
        }
    #else
        ssize_t len = readlink("/proc/self/exe",exe,sizeof(exe) - 1);
        if(len <= 0){
            return 1;
        }
    #endif
    exe[len] = '\0';
    bt_strrc(exe,'\\','/');

    // On coupe au dernier '/' pour ne garder que le dossier
    size_t fin = 0;
    for(size_t i=0;exe[i] != '\0';i++){
        if(exe[i] == '/'){
            fin = i;
        }
    }
    if(fin == 0){
        return 1;
    }

    return bt_strcpybxy(pathDest,exe,0,fin - 1);
}

double getVersionCShield(void){
    JsonValue conf;
    if(getConf(&conf)){
        return -1;
    }

    size_t versionIndex = getIndexFromObjectWithKey(conf.value.object,"version");
    if(versionIndex == (size_t)-1){
        LOG_ERROR("conf.json altered or corrupted, key 'version' not found");
        freeValue(conf);
        return -1;
    }
    
    if(conf.value.object->listeOfPair[versionIndex].value.type != JSON_DECIMAL){
        LOG_ERROR("conf.json altered or corrupted, value of 'version' is not a decimal");
        freeValue(conf);
        return -1;
    }

    double version = conf.value.object->listeOfPair[versionIndex].value.value.decimal;
    freeValue(conf);
    return version;
}

int getVaultsPath(char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    JsonValue conf;
    if(getConf(&conf)){
        LOG_ERROR("Impossible to get conf.json");
        return 1;
    }
    if(conf.type != JSON_OBJECT){
        LOG_ERROR("conf.json altered (conf.json is not an object)");
        freeValue(conf);
        return 1;
    }
    
    size_t indexPath = getIndexFromObjectWithKey(conf.value.object,"vaults_dir_path");
    if(indexPath == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'vaults_dir_path' key)");
        freeValue(conf);
        return 1;
    }
    if(conf.value.object->listeOfPair[indexPath].value.type != JSON_STRING){
        LOG_ERROR("conf.json altered ('vaults_dir_path' is not a string)");
        freeValue(conf);
        return 1;
    }
    char* path = NULL;
    if(bt_strcpy(&path,conf.value.object->listeOfPair[indexPath].value.value.string)){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        free(path);
        freeValue(conf);
        return 1;
    }
    *dest = path;
    freeValue(conf);
    return 0;
}

int isActionLoggerActivated(void){
    int state;
    JsonValue conf;
    state = getConf(&conf);
    if(state == 1){
        LOG_ERROR("Impossible to fetch the conf (getConf)");
        return -1;
    }
    if(conf.type != JSON_OBJECT){
        // Conf non valide
        freeValue(conf);
        LOG_ERROR("conf.json invalid (root is not an object)");
        return -1;
    }

    size_t indexActionLoggerState = getIndexFromObjectWithKey(conf.value.object,"log_action");
    if(indexActionLoggerState == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'log_action' key)");
        freeValue(conf);
        return -1;
    }
    if(conf.value.object->listeOfPair[indexActionLoggerState].value.type != JSON_BOOL){
        LOG_ERROR("conf.json invalid (log_action is not a boolean)");
        freeValue(conf);
        return -1;
    }

    int activated = conf.value.object->listeOfPair[indexActionLoggerState].value.value.integer;
    freeValue(conf);
    return activated;
}