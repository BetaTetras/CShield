// Sous Linux : fait déclarer readlink malgré -std=c11 (doit rester avant les #include)
#ifndef _WIN32
    #define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>

#ifdef _WIN32
    #include <windows.h>
    #include <io.h>          // _commit
#else
    #include <unistd.h>
#endif

#include "bt_yyJSON_usage.h"
#include "bt_conf.h"
#include "bt_string.h"
#include "bt_vault.h"
#include "bt_log.h"
#include "bt_printf.h"
#include "bt_memory.h"

#define DEFAULT_BACKUPS_NUMBER 5

static int getLoadedConf(JsonValue* dest);
static void forgetLoadedConf(void);
static const JsonValue* getConfValue(const JsonValue* parent,char* key,JsonType type);
static int getConfBool(const JsonValue* parent,char* key);
static int getConfInteger(const JsonValue* parent,char* key,long long int* dest);
static int getConfString(char* key,char** dest);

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
    const JsonValue* generator = getConfValue(NULL,"generator",JSON_OBJECT);
    if(generator == NULL){
        return 1;
    }

    long long int length = 0;
    if(getConfInteger(generator,"length",&length)){
        return 1;
    }
    if(length < INT_MIN || length > INT_MAX){       // ne tient pas dans un int : il serait tronqué
        LOG_ERROR("conf.json altered ('length' value does not fit in an integer)");
        return 1;
    }

    int uppercase = getConfBool(generator,"uppercase");
    int lowercase = getConfBool(generator,"lowercase");
    int digits = getConfBool(generator,"digits");
    int symbols = getConfBool(generator,"symbols");
    if(uppercase == -1 || lowercase == -1 || digits == -1 || symbols == -1){
        return 1;
    }

    p->length = (int)length;
    p->uppercase = uppercase;
    p->lowercase = lowercase;
    p->digits = digits;
    p->symbols = symbols;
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
    return getConfString("log_action_path",dest);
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

// conf.json lu une seule fois par exécution pour les lectures (getDefaultVault, getVaultsPath, ...).
// Les fonctions qui MODIFIENT la conf (setDefaultVault) gardent getConf : elles ont leur propre copie.
static JsonValue loadedConf;
static int isConfLoaded = 0;

static void forgetLoadedConf(void){
    if(isConfLoaded){
        freeValue(&loadedConf);
        isConfLoaded = 0;
    }
}

// Copie de surface : dest pointe sur la conf en mémoire, l'appelant ne doit PAS faire freeValue dessus
static int getLoadedConf(JsonValue* dest){
    if(!isConfLoaded){
        if(getConf(&loadedConf)){
            return 1;
        }
        static int isAtexitSet = 0;
        if(!isAtexitSet){
            atexit(forgetLoadedConf);
            isAtexitSet = 1;
        }
        isConfLoaded = 1;
    }
    *dest = loadedConf;
    return 0;
}

int isConfReadable(void){
    JsonValue conf;
    return getLoadedConf(&conf);
}

// Lecture d'une clé de conf.json. parent : un objet de la conf (comme "generator"), ou NULL pour la racine.
// Renvoie la valeur si elle existe et a le type attendu, NULL sinon (raison écrite dans error.log).
// Pointe dans la conf en mémoire : ne pas la libérer ni la modifier.
static const JsonValue* getConfValue(const JsonValue* parent,char* key,JsonType type){
    JsonValue root;
    if(parent == NULL){
        if(getLoadedConf(&root)){
            LOG_ERROR("Impossible to read conf.json");
            return NULL;
        }
        parent = &root;
    }
    if(parent->type != JSON_OBJECT){
        LOG_ERROR("conf.json altered (an object was expected)");
        return NULL;
    }
    char reason[128];
    size_t index = getIndexFromObjectWithKey(parent->value.object,key);
    if(index == (size_t)-1){
        snprintf(reason,sizeof(reason),"conf.json altered (no '%s' key)",key);
        LOG_ERROR(reason);
        return NULL;
    }
    const JsonValue* value = &parent->value.object->listeOfPair[index].value;
    if(value->type != type){
        snprintf(reason,sizeof(reason),"conf.json altered ('%s' has not the expected type)",key);
        LOG_ERROR(reason);
        return NULL;
    }
    return value;
}

// Booléen de la clé key : 1 ou 0, -1 si absent ou pas un booléen (raison dans error.log)
static int getConfBool(const JsonValue* parent,char* key){
    const JsonValue* value = getConfValue(parent,key,JSON_BOOL);
    if(value == NULL){
        return -1;
    }
    return value->value.integer != 0;
}

// Entier de la clé key dans *dest : 0 si OK, 1 si absent ou pas un entier (raison dans error.log)
static int getConfInteger(const JsonValue* parent,char* key,long long int* dest){
    const JsonValue* value = getConfValue(parent,key,JSON_NUMBER);
    if(value == NULL){
        return 1;
    }
    *dest = value->value.integer;
    return 0;
}

// Chaîne de la clé key (de la racine), décodée ("C:\\x" dans le JSON -> C:\x) dans une nouvelle chaîne *dest à libérer.
// 0 si OK, 1 sinon (raison dans error.log)
static int getConfString(char* key,char** dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    const JsonValue* value = getConfValue(NULL,key,JSON_STRING);
    if(value == NULL){
        return 1;
    }
    char* decoded = NULL;
    if(unescapeString(&decoded,value->value.string)){
        LOG_ERROR("Decoding of a string failed (unescapeString)");
        free(decoded);
        return 1;
    }
    *dest = decoded;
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
        freeValue(&conf);
        return 1;
    }

    if(conf.value.object->listeOfPair[indexDefaultVault].value.type != JSON_STRING){
        LOG_ERROR("conf.json altered ('default_vault' is not a string)");
        freeValue(&conf);
        return 1;
    }

    JsonPair newDefaultVault_pair;
    JsonValue newDefaultVault_v;
    if(newJsonString(&newDefaultVault_v,newDefaultVault)){
        LOG_ERROR("Something when wrong while initializing a new JsonString (newJsonString)");
        freeValue(&conf);
        return 1;
    }
    newDefaultVault_pair.key = "default_vault";
    newDefaultVault_pair.value = newDefaultVault_v;

    if(modifyObject(conf.value.object,newDefaultVault_pair,indexDefaultVault)){
        LOG_ERROR("Something when wrong while modifing an Json object (modifyObject)");
        freeValue(&conf);
        freeValue(&newDefaultVault_v);
        return 1;
    }
    freeValue(&newDefaultVault_v);   // modifyObject en a fait une copie

    if(writeConf(&conf)){
        freeValue(&conf);
        return 1;
    }

    freeValue(&conf);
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

int readConfStruct(CShieldConf* conf){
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

    long long int iterations = 0;
    if(getConfInteger(NULL,"pbkdf2_iterations",&iterations)){
        bt_freeCShieldConf(conf);
        return 1;
    }
    // Hors des limites d'un int : 0, que setUpNewConf remplace par 600000 (comme getPBKDF2Iterations au lancement)
    if(iterations < 0 || iterations > INT_MAX){
        conf->pbkdf2_iterations = 0;
    }else{
        conf->pbkdf2_iterations = (int)iterations;
    }

    if(getBackups(&conf->backups)){
        bt_freeCShieldConf(conf);
        return 1;
    }
    return 0;
}


// cshield <commande> --default_vault <name> --vaults_dir_path <path> --log_action <true|false> --log_action_path <path>
//                    --pbkdf2_iterations <n> --fancy <true|false> --backups <0-100>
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
    int paramBackups = 0;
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
            }else if(value[0] != '\0' && !isValidVaultName(value)){    // "" : aucun vault par défaut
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
        }else if(bt_strcmp("--backups",flag) == 0){
            value = confFlagValue(argv,argc,&i,&paramBackups,0);
            if(value == NULL){
                ret = 1;
            }else if(bt_strtoi(value,&number) != 0 || number < 0 || number > 100){     // 0 : pas de sauvegarde
                print_WRN("'%s' must be between 0 and 100 (got '%s')",flag,value);
                ret = 1;
            }else{
                conf->backups = number;
            }
        }else if(bt_strcmp("--length",flag) == 0){
            value = confFlagValue(argv,argc,&i,&length,0);
            if(value == NULL || (number = confPositiveIntValue(flag,value)) == -1){
                ret = 1;
            }else{
                conf->gen.length = number;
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

    // Force l'écriture sur le disque AVANT le renommage : sinon une coupure de courant peut laisser une conf vide
    int syncState = fflush(f);
    if(syncState == 0){
        #ifdef _WIN32
            syncState = _commit(_fileno(f));
        #else
            syncState = fsync(fileno(f));
        #endif
    }
    if(syncState != 0){
        LOG_ERROR(strerror(errno));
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
    forgetLoadedConf();     // la conf a changé sur le disque : la prochaine lecture la recharge
    return 0;
}

// Réécrit conf.json avec toutes les valeurs de newConf (chaînes non NULL) : 0 si OK, 1 sinon (raison dans error.log)
int setUpNewConf(CShieldConf newConf){

    JsonValue conf,gen;
    JsonValue version_v,default_vault_v,vaults_dir_path_v,log_action_v,log_action_path_v,pbkdf2_iterations_v,fancy_v,backups_v;
    JsonValue length_v,uppercase_v,lowercase_v,digits_v,symbols_v;

    // Tout part de JSON_NULL (freeValue ne fait rien dessus) : un seul bt_multiFreeValue à la fin, où que l'erreur arrive
    JsonValue* allValues[] = {&conf,&gen,&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,
                              &pbkdf2_iterations_v,&fancy_v,&backups_v,&length_v,&uppercase_v,&lowercase_v,&digits_v,&symbols_v};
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
             newJsonBool(&fancy_v,newConf.fancy) ||
             newJsonNumber(&backups_v,newConf.backups)){
        LOG_ERROR("Something happened while initializing the values of the conf");
        ret = 1;
    }else if(newJsonNumber(&length_v,newConf.gen.length) ||
             newJsonBool(&uppercase_v,newConf.gen.uppercase) ||
             newJsonBool(&lowercase_v,newConf.gen.lowercase) ||
             newJsonBool(&digits_v,newConf.gen.digits) ||
             newJsonBool(&symbols_v,newConf.gen.symbols)){
        LOG_ERROR("Something happened while initializing the values of the generator");
        ret = 1;
    }

    if(pbkdf2_iterations_v.value.integer < PBKDF2_MIN_ITERATIONS){
        pbkdf2_iterations_v.value.integer = 600000;
    }

    if(backups_v.value.integer < 0 || backups_v.value.integer > 100){
        backups_v.value.integer = DEFAULT_BACKUPS_NUMBER;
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

    char* tabOfValueKey[] = {"version","default_vault","vaults_dir_path","log_action","log_action_path","pbkdf2_iterations","fancy","backups","generator"};
    JsonValue* tabOfValue[] = {&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,&pbkdf2_iterations_v,&fancy_v,&backups_v,&gen};
    for(size_t i=0;i<9 && ret == 0;i++){
        if(addToObject(conf.value.object,tabOfValueKey[i],*tabOfValue[i],i)){
            snprintf(reason,sizeof(reason),"Something happened while adding the key '%s' to the object conf",tabOfValueKey[i]);
            LOG_ERROR(reason);
            ret = 1;
        }
    }

    if(ret == 0 && writeConf(&conf)){      // writeConf écrit lui-même la raison dans error.log
        ret = 1;
    }

    bt_multiFreeValue(15,&conf,&gen,&version_v,&default_vault_v,&vaults_dir_path_v,&log_action_v,&log_action_path_v,
                      &pbkdf2_iterations_v,&fancy_v,&backups_v,&length_v,&uppercase_v,&lowercase_v,&digits_v,&symbols_v);
    return ret;
}

// path en UTF-8. Pas de LOG_ERROR : un chemin invalide est une erreur de l'utilisateur, à l'appelant de l'afficher
int isValidFolder(const char* path){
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
int isValidFile(const char* path){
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
    return getConfString("default_vault",dest);
}

int getPBKDF2Iterations(int* dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    long long int iterations = 0;
    if(getConfInteger(NULL,"pbkdf2_iterations",&iterations)){
        return 1;
    }

    *dest = 0;
    if(iterations < PBKDF2_MIN_ITERATIONS){
        return 2;
    }else if(iterations > INT_MAX){
        return 3;
    }
    *dest = (int)iterations;
    return 0;
}

int getBackups(int* dest){
    if(dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }

    // Conf illisible : une erreur, pas la valeur par défaut (createBackup effacerait des sauvegardes en trop)
    JsonValue conf;
    if(getLoadedConf(&conf) || conf.type != JSON_OBJECT){
        LOG_ERROR("Impossible to read conf.json");
        return 1;
    }

    // Clé absente (conf d'avant la 0.5) ou valeur impossible : valeur par défaut
    *dest = DEFAULT_BACKUPS_NUMBER;
    for(size_t i=0;i<conf.value.object->nbOfElement;i++){
        if(bt_strcmp(conf.value.object->listeOfPair[i].key,"backups") == 0){
            JsonValue value = conf.value.object->listeOfPair[i].value;
            if(value.type == JSON_NUMBER && value.value.integer >= 0 && value.value.integer <= 100){
                *dest = (int)value.value.integer;
            }
        }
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

int getVaultsPath(char** dest){
    return getConfString("vaults_dir_path",dest);
}

int isActionLoggerActivated(void){
    return getConfBool(NULL,"log_action");
}

int isValidPath(const char* path){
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
    return getConfBool(NULL,"fancy");
}
