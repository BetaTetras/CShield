// Sous Linux : fait déclarer readlink malgré -std=c11 (doit rester avant les #include)
#ifndef _WIN32
    #define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <unistd.h>
#endif

#include "cson.h"
#include "bt_conf.h"
#include "bt_string.h"
#include "bt_log.h"
#include "bt_printf.h"
#include "bt_memory.h"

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
    if(unescapeString(&path,conf.value.object->listeOfPair[indexPath].value.value.string)){     // "C:\\x" dans le JSON -> C:\x
        LOG_ERROR("Decoding of a string failed (unescapeString)");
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

// En dessous, la dérivation de clé devient trop rapide à attaquer par force brute (600 000 par défaut, recommandation OWASP)
#define PBKDF2_MIN_ITERATIONS 100000

// Valeur qui suit le flag argv[i] : NULL (et WRN affiché) si le flag est déjà utilisé ou si la valeur manque.
// allowEmpty : "" est accepté comme valeur (ex : --default_vault "" pour ne plus avoir de vault par défaut).
// Marque le flag comme utilisé et avance i sur la valeur.
static char* confFlagValue(char* argv[],int argc,int* i,int* alreadyUsed,int allowEmpty){
    if(*alreadyUsed == 1){
        print_WRN("Parameter '%s' already used",argv[*i]);
        return NULL;
    }
    if(*i+1 >= argc || argv[*i+1][0] == '-' || (argv[*i+1][0] == '\0' && !allowEmpty)){
        print_WRN("Value missing after '%s'",argv[*i]);
        return NULL;
    }
    *alreadyUsed = 1;
    (*i)++;
    return argv[*i];
}

// "true" -> 1, "false" -> 0, sinon -1 (et WRN affiché)
static int confBoolValue(const char* flag,const char* value){
    if(bt_strcmp(value,"true") == 0){
        return 1;
    }else if(bt_strcmp(value,"false") == 0){
        return 0;
    }
    print_WRN("'%s' must be 'true' or 'false' (got '%s')",flag,value);
    return -1;
}

// Entier strictement positif -> sa valeur, sinon -1 (et WRN affiché)
static int confPositiveIntValue(const char* flag,const char* value){
    int res = 0;
    int state = bt_strtoi(value,&res);
    if(state == 3){
        print_WRN("Value of '%s' too big to fit in an integer",flag);
        return -1;
    }else if(state != 0 || res <= 0){
        print_WRN("'%s' must be a positive integer (got '%s')",flag,value);
        return -1;
    }
    return res;
}

// Remplace *field (déjà alloué ou NULL) par une copie de value : 0 si OK, 1 erreur (écrite dans error.log)
static int confReplaceString(char** field,const char* value){
    char* copy = NULL;
    if(bt_strcpy(&copy,value)){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        free(copy);
        return 1;
    }
    free(*field);
    *field = copy;
    return 0;
}

// Valeurs actuelles de conf.json dans conf (chaînes allouées) : 0 si OK, 1 erreur (écrite dans error.log, conf remis à zéro)
static int readConfStruct(CShieldConf* conf){
    *conf = (CShieldConf){0};
    if(getDefaultVault(&conf->default_vault) || getVaultsPath(&conf->vaults_dir_path) ||
       getActionLoggerPath(&conf->log_action_path) || getGenParam(&conf->gen)){
        LOG_ERROR("Impossible to read the current values of conf.json");
        bt_freeCShieldConf(conf);
        return 1;
    }
    conf->log_action = isActionLoggerActivated();
    conf->fancy = isFancyActivated();
    if(conf->log_action == -1 || conf->fancy == -1){
        bt_freeCShieldConf(conf);
        return 1;
    }

    JsonValue confJson;
    if(getConf(&confJson)){
        bt_freeCShieldConf(conf);
        return 1;
    }
    size_t indexPbkdf2 = getIndexFromObjectWithKey(confJson.value.object,"pbkdf2_iterations");
    if(indexPbkdf2 == (size_t)-1 || confJson.value.object->listeOfPair[indexPbkdf2].value.type != JSON_NUMBER){
        LOG_ERROR("conf.json altered (no 'pbkdf2_iterations' key or not an integer)");
        freeValue(confJson);
        bt_freeCShieldConf(conf);
        return 1;
    }
    conf->pbkdf2_iterations = confJson.value.object->listeOfPair[indexPbkdf2].value.value.integer;
    freeValue(confJson);
    return 0;
}


// cshield <commande> --default_vault <name> --vaults_dir_path <path> --log_action <true|false> --log_action_path <path>
//                    --pbkdf2_iterations <n> --fancy <true|false>
//                    --length <n> --uppercase|--lowercase|--digits|--symbols <true|false>
// conf part des valeurs actuelles de conf.json : seuls les paramètres donnés les remplacent.
// --default_vault "" : plus de vault par défaut. --pbkdf2_iterations : au moins PBKDF2_MIN_ITERATIONS.
// Toutes les chaînes de conf sont en UTF-8, comme conf.json et argv (convertARGV).
// Vérifie la syntaxe et que le générateur garde au moins un type de caractère. L'existence du vault, du dossier... est à l'appelant.
// 0 si OK (libérer ensuite avec bt_freeCShieldConf), 1 paramètre invalide (WRN déjà affiché),
// 2 erreur système (écrite dans error.log, afficher ERR_SYSTEM_MSG). Si 1 ou 2, conf est déjà libéré et remis à zéro.
int fillUpConfFromARGV(CShieldConf* conf,char* argv[],int argc){
    int paramDefault = 0;
    int paramVaultPath = 0;
    int paramLogAction = 0;
    int paramLogActionPath = 0;
    int paramPbkdf2 = 0;
    int paramFancy = 0;
    int length = 0;
    int uppercase = 0;
    int lowercase = 0;
    int digits = 0;
    int symbols = 0;

    *conf = (CShieldConf){0};

    if(argc <= 2){
        print_WRN("No parameter given, see 'cshield --help'");
        return 1;
    }

    // 1. Valeurs actuelles : tout paramètre non donné garde celle de conf.json
    if(readConfStruct(conf)){
        return 2;
    }

    // 2. Paramètres donnés. ret : 0 OK, 1 paramètre invalide, 2 erreur système
    int ret = 0;
    int number = 0;
    for(int i=2;i<argc && ret == 0;i++){
        char* flag = argv[i];
        char* value = NULL;
        if(bt_strcmp("--default_vault",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramDefault,1);
            if(value == NULL){
                ret = 1;
            }else if(value[0] == '.' || bt_strpbrk(value,"/\\:*?\"<>|") != -1){
                print_WRN("Invalid vault name '%s'",value);
                ret = 1;
            }else if(confReplaceString(&conf->default_vault,value)){
                ret = 2;
            }
        }else if(bt_strcmp("--vaults_dir_path",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramVaultPath,0);
            if(value == NULL){
                ret = 1;
            }else if(confReplaceString(&conf->vaults_dir_path,value)){
                ret = 2;
            }
        }else if(bt_strcmp("--log_action",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramLogAction,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->log_action = number;
            }
        }else if(bt_strcmp("--log_action_path",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramLogActionPath,0);
            if(value == NULL){
                ret = 1;
            }else if(confReplaceString(&conf->log_action_path,value)){
                ret = 2;
            }
        }else if(bt_strcmp("--pbkdf2_iterations",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramPbkdf2,0);
            if(value == NULL || (number = confPositiveIntValue(flag,value)) == -1){
                ret = 1;
            }else if(number < PBKDF2_MIN_ITERATIONS){
                print_WRN("'%s' must be at least %d (got %d), fewer iterations make brute force too easy",flag,PBKDF2_MIN_ITERATIONS,number);
                ret = 1;
            }else{
                conf->pbkdf2_iterations = number;
            }
        }else if(bt_strcmp("--fancy",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramFancy,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->fancy = number;
            }
        }else if(bt_strcmp("--length",flag) == 0){
            value = confFlagValue(argv,argc,&i,&length,0);
            if(value == NULL || (number = confPositiveIntValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.lenght = number;
            }
        }else if(bt_strcmp("--uppercase",flag) == 0){
            value = confFlagValue(argv,argc,&i,&uppercase,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.uppercase = number;
            }
        }else if(bt_strcmp("--lowercase",flag) == 0){
            value = confFlagValue(argv,argc,&i,&lowercase,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.lowercase = number;
            }
        }else if(bt_strcmp("--digits",flag) == 0){
            value = confFlagValue(argv,argc,&i,&digits,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.digits = number;
            }
        }else if(bt_strcmp("--symbols",flag) == 0){
            value = confFlagValue(argv,argc,&i,&symbols,0);
            if(value == NULL || (number = confBoolValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.symbols = number;
            }
        }else{
            print_WRN("Unknown parameter '%s'",flag);
            ret = 1;
        }
    }

    // Sous Windows, '\\' devient '/' comme dans getCShieldDir : conf.json n'a qu'une seule écriture des chemins
    #ifdef _WIN32
        if(ret == 0){
            bt_strrc(conf->vaults_dir_path,'\\','/');
            bt_strrc(conf->log_action_path,'\\','/');
        }
    #endif

    // 3. Le générateur doit garder au moins un type de caractère (conf->gen contient déjà les valeurs combinées)
    if(ret == 0 && (uppercase || lowercase || digits || symbols) &&
       !conf->gen.uppercase && !conf->gen.lowercase && !conf->gen.digits && !conf->gen.symbols){
        print_WRN("The generator needs at least one character type (uppercase, lowercase, digits or symbols) set to true");
        ret = 1;
    }

    if(ret){
        bt_freeCShieldConf(conf);
    }
    return ret;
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

// Réécrit conf.json avec toutes les valeurs de newConf (chaînes non NULL) : 0 si OK, 1 sinon (raison dans error.log)
int setUpNewConf(CShieldConf newConf){

    JsonValue conf,gen;
    JsonValue version_v,default_vault_v,vaults_dir_path_v,log_action_v,log_action_path_v,pbkdf2_iterations_v,fancy_v;
    JsonValue length_v,uppercase_v,lowercase_v,digits_v,symbols_v;

    // Tout part de JSON_NULL (freeValue ne fait rien dessus) : un seul bt_multiFreeValue à la fin, où que l'erreur arrive
    JsonValue* allValues[] = {&conf,&gen,&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,
                              &pbkdf2_iterations_v,&fancy_v,&length_v,&uppercase_v,&lowercase_v,&digits_v,&symbols_v};
    for(size_t i=0;i<sizeof(allValues)/sizeof(allValues[0]);i++){
        newJsonNull(allValues[i]);
    }

    int ret = 0;
    if(newJsonObject(&conf) || newJsonObject(&gen)){
        LOG_ERROR("Something happened while initializing a new Json Object (conf or gen)");
        ret = 1;
    }else if(newJsonDecimal(&version_v,VERSION_CSHIELD) ||
             newJsonString(&default_vault_v,newConf.default_vault) ||
             newJsonString(&vaults_dir_path_v,newConf.vaults_dir_path) ||
             newJsonBool(&log_action_v,newConf.log_action) ||
             newJsonString(&log_action_path_v,newConf.log_action_path) ||
             newJsonNumber(&pbkdf2_iterations_v,newConf.pbkdf2_iterations) ||
             newJsonBool(&fancy_v,newConf.fancy)){
        LOG_ERROR("Something happened while initializing the values of the conf");
        ret = 1;
    }else if(newJsonNumber(&length_v,newConf.gen.lenght) ||
             newJsonBool(&uppercase_v,newConf.gen.uppercase) ||
             newJsonBool(&lowercase_v,newConf.gen.lowercase) ||
             newJsonBool(&digits_v,newConf.gen.digits) ||
             newJsonBool(&symbols_v,newConf.gen.symbols)){
        LOG_ERROR("Something happened while initializing the values of the generator");
        ret = 1;
    }

    if(pbkdf2_iterations_v.value.integer < 100000){
        pbkdf2_iterations_v.value.integer = 600000;
    }

    // addToObject ajoute une COPIE : les valeurs d'origine sont libérées à la fin dans tous les cas
    char reason[128];
    char* tabOfKeyGen[] = {"length","uppercase","lowercase","digits","symbols"};
    JsonValue* tabOfGen[] = {&length_v,&uppercase_v,&lowercase_v,&digits_v,&symbols_v};
    for(size_t i=0;i<5 && ret == 0;i++){
        if(addToObject(gen.value.object,tabOfKeyGen[i],*tabOfGen[i],i)){
            snprintf(reason,sizeof(reason),"Something happened while adding the key '%s' to the object generator",tabOfKeyGen[i]);
            LOG_ERROR(reason);
            ret = 1;
        }
    }

    char* tabOfValueKey[] = {"version","default_vault","vaults_dir_path","log_action","log_action_path","pbkdf2_iterations","fancy","generator"};
    JsonValue* tabOfValue[] = {&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,&pbkdf2_iterations_v,&fancy_v,&gen};
    for(size_t i=0;i<8 && ret == 0;i++){
        if(addToObject(conf.value.object,tabOfValueKey[i],*tabOfValue[i],i)){
            snprintf(reason,sizeof(reason),"Something happened while adding the key '%s' to the object conf",tabOfValueKey[i]);
            LOG_ERROR(reason);
            ret = 1;
        }
    }

    if(ret == 0 && writeConf(&conf)){      // writeConf écrit lui-même la raison dans error.log
        ret = 1;
    }

    bt_multiFreeValue(14,&conf,&gen,&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,
                      &pbkdf2_iterations_v,&fancy_v,&length_v,&uppercase_v,&lowercase_v,&digits_v,&symbols_v);
    return ret;
}

// path en UTF-8. Pas de LOG_ERROR : un chemin invalide est une erreur de l'utilisateur, à l'appelant de l'afficher
int isValideFolder(const char* path){
    if(path == NULL){
        return 1;
    }
    // Sous Windows, opendir attend du Windows-1252
    const char* pathOnDisk = path;
    char* pathCp1252 = NULL;
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&pathCp1252,path)){
            free(pathCp1252);
            return 1;
        }
        pathOnDisk = pathCp1252;
    #endif
    DIR* d = opendir(pathOnDisk);
    free(pathCp1252);
    if(d == NULL){
        return 1;
    }
    closedir(d);
    return 0;
}

// path en UTF-8. Ouvre en ajout comme le journal (bt_log.c) : crée le fichier s'il n'existe pas, ne l'efface jamais
int isValideFile(const char* path){
    if(path == NULL){
        return 1;
    }
    // Sous Windows, fopen attend du Windows-1252
    const char* pathOnDisk = path;
    char* pathCp1252 = NULL;
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&pathCp1252,path)){
            free(pathCp1252);
            return 1;
        }
        pathOnDisk = pathCp1252;
    #endif
    FILE* f = fopen(pathOnDisk,"a");
    free(pathCp1252);
    if(f == NULL){
        return 1;
    }
    fclose(f);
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

int getPBKDF2Tours(int* dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    JsonValue conf;
    if(getConf(&conf)){
        return 1;
    }
    size_t indexPbkdf2_iterations = getIndexFromObjectWithKey(conf.value.object,"pbkdf2_iterations");
    if(indexPbkdf2_iterations == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'pbkdf2_iterations' key)");
        freeValue(conf);
        return 1;
    }
    JsonValue* target = &conf.value.object->listeOfPair[indexPbkdf2_iterations].value;
    if(target->type != JSON_NUMBER){
        LOG_ERROR("conf.json altered ('pbkdf2_iterations' is not a number)");
        freeValue(conf);
        return 1;
    }
    long long int tour = target->value.integer;

    freeValue(conf);
    if(tour < 100000){
        *dest = 0;
        return 2;
    }else if(tour > 2147483647){
        *dest = 0;
        return 3;
    }else{
        *dest = (int)tour;
    }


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
    if(unescapeString(&path,conf.value.object->listeOfPair[indexPath].value.value.string)){     // "C:\\x" dans le JSON -> C:\x
        LOG_ERROR("Decoding of a string failed (unescapeString)");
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

int isValidePaht(const char* path){
    if(path == NULL){
        LOG_ERROR("Corrupted pointer (path == NULL)");
        return 1;
    }

    if(path[0] == '\0'){
        return 3;
    }

    #ifdef _WIN32
        if(bt_strlen(path) >= MAX_PATH){
            // path too big
            return 2;
        }
        if(!((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
           path[1] != ':' || (path[2] != '/' && path[2] != '\\')){
            // not a full path
            return 4;
        }

        if(bt_strpbrk(path + 2,":*?\"<>|") != -1){
            // invalide path
            return 5;
        }
    
    #else
        if(path[0] != '/'){
            return 4;
        }
    #endif
    return 0;
}

int isFancyActivated(void){
    JsonValue conf;
    if(getConf(&conf)){
        LOG_ERROR("Impossible to fetch the conf (getConf)");
        return -1;
    }
    if(conf.type != JSON_OBJECT){
        LOG_ERROR("conf.json invalid (root is not an object)");
        freeValue(conf);
        return -1;
    }

    size_t indexFancy = getIndexFromObjectWithKey(conf.value.object,"fancy");
    if(indexFancy == (size_t)-1){
        LOG_ERROR("conf.json altered (no 'fancy' key)");
        freeValue(conf);
        return -1;
    }
    if(conf.value.object->listeOfPair[indexFancy].value.type != JSON_BOOL){
        LOG_ERROR("conf.json invalid ('fancy' is not a boolean)");
        freeValue(conf);
        return -1;
    }

    int fancy = conf.value.object->listeOfPair[indexFancy].value.value.integer;
    freeValue(conf);
    return fancy;
}
