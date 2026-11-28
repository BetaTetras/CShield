#ifndef _WIN32
    #define _DEFAULT_SOURCE
#endif


#include <stdio.h>
#include <stdint.h> 
#include <stdlib.h>
#include <stdarg.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>

#ifdef _WIN32
    #include <windows.h>
    #include <bcrypt.h>
#else
    #include <termios.h>
    #include <unistd.h>
    #include <sys/random.h>
#endif

#include "cson.h"
#include "AES.h"
#include "bt_utils.h"
#include "bt_log.h"

// 64 MO =  67 108 864 O
#define VAULT_MAX_SIZE (64L * 1024 * 1024)

// len = lenght
size_t bt_strlen(const char* str){
    if(str == NULL){
        return 0;
    }
    size_t i =0;
    while(str[i] != '\0'){
        i++;
    }
    return i;
}

// cmp = compare
int bt_strcmp(const char* str1,const char* str2){
    if(str1 == NULL && str2 == NULL){
        return 0;
    }else if(str1 == NULL && str2 != NULL){
        return -1;
    }else if(str1 != NULL && str2 == NULL){
        return 1;
    }

    size_t size_1 = bt_strlen(str1);

    for(size_t i=0;i <= size_1;i++){
        unsigned char c1 = str1[i];
        unsigned char c2 = str2[i];
        if(c1 == c2){
            continue;
        }else if(c1 > c2){
            return 1;
        }else if(c1 < c2){
            return -1;
        }
    }
    return 0;
}

int bt_strpbrk(const char* str,const char* list){
    size_t len_str = bt_strlen(str);
    size_t len_list = bt_strlen(list);
    for(size_t i = 0;i<len_str;i++){
        for(size_t j=0;j<len_list;j++){
            if(str[i] == list[j]){
                return i;
            }
        }
    }
    return -1;
}

// chr = cherche
int bt_strchr(char* str,char c){
    size_t len_str = bt_strlen(str);
    for(size_t i=0;i<len_str;i++){
        if(str[i] == c){
            return i;
        }
    }
    return -1;
}

// chrxt = cherche x time
int bt_strchrxt(const char* str,char c,int x){
    size_t len_str = bt_strlen(str);
    int y = 0;
    for(size_t i=0;i<len_str;i++){
        if(str[i] == c){
            if(x == y){
                return i;
            }else{
                y++;
            }
        }
    }
    return -1;
}

// cpybxy = copy between x and y
int bt_strcpybxy(char **dest, const char *src, size_t x, size_t y){
    if(src == NULL){
        return 1;
    }

    if (y < x) {
        return 1;
    }

    size_t size = y - x + 2;
    // realloc dans tmp : s'il échoue, *dest garde l'ancien bloc (sinon il fuit)
    char* tmp;
    if (*dest == NULL) {
        tmp = malloc(size);
    } else {
        tmp = realloc(*dest, size);
    }
    if (tmp == NULL) {
        return 1;
    }
    *dest = tmp;

    size_t index = 0;
    for (size_t i = x; i <= y; i++) {
        (*dest)[index] = src[i];
        index++;
    }

    (*dest)[index] = '\0';
    return 0;
}

// cpy = copy
int bt_strcpy(char** dest,const char* src){
    if(src == NULL){
        return 1;
    }
    size_t size = bt_strlen(src) + 1;

    // realloc dans tmp : s'il échoue, *dest garde l'ancien bloc (sinon il fuit)
    char* tmp;
    if (*dest == NULL) {
        tmp = malloc(size);
    } else {
        tmp = realloc(*dest, size);
    }
    if (tmp == NULL) {
        return 1;
    }
    *dest = tmp;

    for(size_t i = 0;i<size;i++){
        (*dest)[i] = src[i];
    }
    (*dest)[size-1] = '\0';
    return 0;
}

// cat = concaténation
int bt_strcat(char** str1,const char* str2){
    if(str1 == NULL || str2 == NULL){
        return 1;
    }
    size_t len_str1 =  bt_strlen(*str1);
    size_t len_str2 = bt_strlen(str2);
    char* tmp = realloc(*str1,(len_str1 + len_str2 + 1) * sizeof(char));
    if(tmp == NULL){
        return 1;
    }
    *str1 = tmp;

    size_t index = 0;
    for(size_t i=len_str1;i<len_str1+len_str2;i++){
        (*str1)[i] = str2[index];
        index++;
    }

    (*str1)[len_str1+len_str2] = '\0';
    return 0;
}

// rc = replace char
int bt_strrc(char* str,char target,char replacementChar){
    if(str == NULL){
        return 1;
    }
    size_t str_len = bt_strlen(str);

    for(size_t i=0;i<str_len;i++){
        if(str[i] == target){
            str[i] = replacementChar;
        }
    }
    return 0;
}

// strii = is inside
int bt_strii(char* str,char* part){
    if(str == NULL || part == NULL){
        return -1;
    }
    size_t len_str = bt_strlen(str);
    size_t len_part = bt_strlen(part);
    if(len_str < len_part || len_part == 0 || len_str == 0){
        return 0;
    }

    size_t index = 0;
    size_t combo = 0;
    for(size_t i=0;i<len_str;i++){
        combo = 0;
        index = i;
        for(size_t j=0;j<len_part;j++){
            char str_c = str[index];
            char part_c = part[j];
            if(str_c >= 'a' && str_c <= 'z'){
                str_c = str_c - 32;
            }
            if(part_c >= 'a' && part_c <= 'z'){
                part_c = part_c - 32;
            }
            // Minuscules accentuées : en UTF-8, "é" = 0xC3 0xA9 et "É" = 0xC3 0x89 (0xB7 = "÷", pas une lettre)
            if(index > 0 && (unsigned char)str[index-1] == 0xC3){
                unsigned char u = (unsigned char)str_c;
                if(u >= 0xA0 && u <= 0xBE && u != 0xB7){
                    str_c = str_c - 32;
                }
            }
            if(j > 0 && (unsigned char)part[j-1] == 0xC3){
                unsigned char u = (unsigned char)part_c;
                if(u >= 0xA0 && u <= 0xBE && u != 0xB7){
                    part_c = part_c - 32;
                }
            }
            // "œ" = 0xC5 0x93 et "Œ" = 0xC5 0x92
            if(index > 0 && (unsigned char)str[index-1] == 0xC5 && (unsigned char)str_c == 0x93){
                str_c = str_c - 1;
            }
            if(j > 0 && (unsigned char)part[j-1] == 0xC5 && (unsigned char)part_c == 0x93){
                part_c = part_c - 1;
            }

            if(str_c == part_c){
                combo++;
                index++;
            }else{
                break;
            }

            if(combo == len_part){
                return 1;
            }
        }
    }
    return 0;
}

// strtoi = string to int
int bt_strtoi(const char* str,int* res){
    if(str == NULL || res == NULL){
        return 1;
    }
    size_t len = bt_strlen(str);
    if(len > 0 && str[len-1] == '\n'){
        len--;
    }
    size_t i = 0;
    int boolNeg = 0;
    if(len > 0 && str[0] == '-'){
        boolNeg = 1;
        i++;
    }
    if(i >= len){
        return 1;       // aucun chiffre : "", "-" ou "\n"
    }

    // On calcule en NÉGATIF : un int va jusqu'à -2147483648, mais seulement jusqu'à +2147483647.
    // Le minimum n'a pas d'équivalent positif.
    int result = 0;
    for(;i<len;i++){
        if(str[i] < '0' || str[i] > '9'){
            return 2;   // caractère invalide
        }
        int digit = str[i] - '0';
        if(result < (INT32_MIN + digit) / 10){
            return 3;   // result * 10 - digit passerait sous INT32_MIN
        }
        result = result * 10 - digit;
    }
    if(boolNeg == 1){
        *res = result;
    }else{
        if(result == INT32_MIN){
            return 3;   // +2147483648 ne tient pas dans un int
        }
        *res = -result;
    }
    return 0;
}

int isOneOfThemEqual(const char* str,size_t nbrOfElement,...){
    va_list liste;
    va_start(liste, nbrOfElement);
    int res = 0;
    for(size_t i=0;i<nbrOfElement;i++){
        if(bt_strcmp(va_arg(liste, const char*),str) == 0){
            res = 1;
            break;
        }
    }
    va_end(liste);
    return res; 
}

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
        LOG_ERROR("conf.json altered (conf.json is not a object)");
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
        LOG_ERROR("conf.json altered ('lenght' value is not a integer)");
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
        LOG_ERROR("conf.json altered (conf.json is not a object)");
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

int isFileOpenable(char* path){
    if(path == NULL){
        return 0;
    }

    FILE* f = fopen(path,"r");
    if(f == NULL){
        return 0;
    }
    fclose(f);
    return 1;
}

int vaultAreadyCreated(const char* selectedName){
    int state = 0;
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

    size_t indexPath = getIndexFromObjectWithKey(conf.value.object,"vaults_dir_path");
    if(indexPath == (size_t) -1){
        // pas de clé "vaults_dir_path" dans le conf.json
        freeValue(conf);
        LOG_ERROR("conf.json altered or corrupted, key 'vaults_dir_path' not found");
        return -1;
    }
    char* vaultsPath = calloc(512,sizeof(char));
    if(vaultsPath == NULL){
        free(vaultsPath);
        freeValue(conf);
        LOG_ERROR("Error while allocating memory (vaultsPath calloc)");
        return -1;
    }

    if(conf.value.object->listeOfPair[indexPath].value.type != JSON_STRING){
        free(vaultsPath);
        freeValue(conf);
        LOG_ERROR("conf.json altered or corrupted, value from 'vaults_dir_path' is not an string    ");
        return -1;
    }
    state = bt_strcpy(&vaultsPath,conf.value.object->listeOfPair[indexPath].value.value.string);
    if(state){
        free(vaultsPath);
        freeValue(conf);
        LOG_ERROR("copy of an string failed (bt_strcpy)");
        return -1;
    }

    DIR *d = opendir(vaultsPath);
    if(d == NULL){
        free(vaultsPath);
        freeValue(conf);
        LOG_ERROR("Impossible to open the vaults directory (opendir)");
        return -1;
    }
    struct dirent *e;

    while ((e = readdir(d)) != NULL) {
        if(bt_strcmp(e->d_name,".") == 0 || bt_strcmp(e->d_name,"..") == 0){
            continue;
        }
        char *parsedName = NULL;
        state = parseVaultName(&parsedName,e->d_name);
        if(state){
            free(parsedName);
            continue;
        }
        if(bt_strcmp(selectedName,parsedName) == 0){
            free(parsedName);
            closedir(d);
            free(vaultsPath);
            freeValue(conf);
            return 1;
        }
        free(parsedName);
    }

    closedir(d);
    freeValue(conf);
    free(vaultsPath);
    
    return 0;
}

int parseVaultName(char** dest, const char* src){
    if(dest == NULL || src == NULL){
        return 1;
    }

    size_t len = bt_strlen(src);
    int dot = -1;
    for(size_t i = 0; i < len; i++){
        if(src[i] == '.'){
            dot = (int)i;
        }
    }

    if(dot <= 0){
        return 1;
    }
    if(bt_strcmp(src + dot, ".cshield") != 0){
        return 1;
    }
    int state = 0;
    state = bt_strcpybxy(dest, src, 0, dot - 1);
    if(state){
        return 1;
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

int getVaultPathFromName(char** destPath,const char* vaultName){
    if(destPath == NULL || vaultName == NULL){
        LOG_ERROR("One of the pointer was null (destPath == NULL or vaultName == NULL)");
        return 1;
    }

    char* vaultsPath = NULL;
    if(getVaultsPath(&vaultsPath)){
        LOG_ERROR("Error while getting the vaults path");
        return 1;
    }
    size_t vaultsPath_size = bt_strlen(vaultsPath);
    size_t final_size = vaultsPath_size + bt_strlen(vaultName) + sizeof("/.cshield"); // sizeof inclut le '\0'
    char* ThaoLin = realloc(vaultsPath,final_size);
    if(ThaoLin == NULL){
        free(vaultsPath);
        LOG_ERROR("Error while allocating memory");
        return 1;
    }
    vaultsPath = ThaoLin;

    int state = snprintf(vaultsPath + vaultsPath_size,final_size - vaultsPath_size,"/%s.cshield",vaultName);
    if(state < 0 || (size_t) state >= final_size - vaultsPath_size){
        free(vaultsPath);
        LOG_ERROR("Path troncate    ");
        return 1;
    }

    free(*destPath); 
    *destPath = vaultsPath; 
    return 0;
}

int readVault(uint8_t** dest,size_t* size,const char* path){
    if(dest == NULL || size == NULL || path == NULL){
        LOG_ERROR("One of the parameter is null");
        return 1;
    }
    FILE* f = fopen(path,"rb");
    if(f == NULL){
        LOG_ERROR(strerror(errno));
        return 1;
    }

    if(fseek(f,0,SEEK_END) != 0){
        LOG_ERROR("Error fseek");
        fclose(f);
        return 1;
    }
    long len = ftell(f);
    if(len > VAULT_MAX_SIZE){
        LOG_ERROR("Vault too big or wrong path (ftell > 64MO)");
        fclose(f);
        return 2;
    }
    if(len <= 0){
        LOG_ERROR("Error from ftell");
        fclose(f);
        return 1;
    }
    rewind(f);
    
    uint8_t* buffer = calloc((size_t)len,sizeof(uint8_t));
    if(buffer == NULL){
        LOG_ERROR("Error while allocating memory");
        fclose(f);
        return 1;
    }
    if(fread(buffer,1,(size_t)len,f) != (size_t)len){
        LOG_ERROR("Read the wrong amount of octet");
        free(buffer);
        fclose(f);
        return 1;
    }
    fclose(f);
    *dest = buffer;
    *size = (size_t)len;
    return 0;
}

int writeVault(const uint8_t* src,const size_t size,const char* path){
    if(src == NULL || size == 0 || path == NULL){
        LOG_ERROR("One of the pointer was null or size was zero (src == NULL or size == 0 or path == NULL)");
        return 1;
    }
    char* pathTmp = NULL;
    if(bt_strcpy(&pathTmp,path)){
        LOG_ERROR("Error while copying a string (bt_strcpy(&pathTmp,path))");
        free(pathTmp);
        return 1;
    }
    if(bt_strcat(&pathTmp,".tmp")){
        LOG_ERROR("Error while copying a string (bt_strcat(&pathTmp,'.tmp'))");
        free(pathTmp);
        return 1;
    }
    FILE* f = fopen(pathTmp,"wb");
    if(f == NULL){
        LOG_ERROR(strerror(errno));
        free(pathTmp);
        return 1;
    }

    if(fwrite(src,size,1,f) != 1){
        LOG_ERROR(strerror(errno));
        fclose(f);
        remove(pathTmp);
        free(pathTmp);
        return 1;
    }
    
    if(fclose(f) != 0){
        LOG_ERROR(strerror(errno));
        remove(pathTmp);
        free(pathTmp);
        return 1;
    }

    #ifdef _WIN32
        if(!MoveFileExA(pathTmp, path, MOVEFILE_REPLACE_EXISTING)){
            char error[64];
            sprintf(error,"MoveFileExA failed (code = %lu)",(long unsigned)GetLastError());
            LOG_ERROR(error);
            remove(pathTmp);
            free(pathTmp);
            return 1;
        }
    #else
        if(rename(pathTmp,path)){
            LOG_ERROR(strerror(errno));
            remove(pathTmp);
            free(pathTmp);
            return 1;
        }
    #endif

    free(pathTmp);
    return 0;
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
        LOG_ERROR("conf.json altered (conf.json is not a object)");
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
        LOG_ERROR("conf.json invalid (log_action is not an boolean)");
        freeValue(conf);
        return -1;
    }

    int activated = conf.value.object->listeOfPair[indexActionLoggerState].value.value.integer;
    freeValue(conf);
    return activated;
}

int getValidation(void){
    int rep = getchar();
    int c = rep;
    while (c != '\n' && c != EOF){
        c = getchar();
    }

    if (rep == 'Y' || rep == 'y'){
        return 1;
    }
    if (rep == 'N' || rep == 'n'){
        return 0;
    }

    return 2;
}

int getAllVaultNameAndSize(char*** dest,size_t** sizes,size_t* numberOfSize){
    if(dest == NULL || sizes == NULL || numberOfSize == NULL){
        LOG_ERROR("Destination null (dest == NULL)");
        return 1;
    }
    *dest = NULL; *sizes = NULL; *numberOfSize = 0;


    char* vaultsPath = NULL;
    int state = getVaultsPath(&vaultsPath);
    if(state){
        return 1;
    }

    DIR *d = opendir(vaultsPath);
    if(d == NULL){
        free(vaultsPath);
        LOG_ERROR("Impossible to open a dir (DIR *d = opendir(vaultsPath))");
        return 1;
    }
    struct dirent *e;
    
    size_t index = 0;
    while((e = readdir(d)) != NULL){
        if(bt_strcmp(e->d_name,".") == 0 || bt_strcmp(e->d_name,"..") == 0){
            continue;
        }
        char* vaultName = NULL;
        state = parseVaultName(&vaultName,e->d_name);
        if(state){
            free(vaultName);
            continue;
        }

        char** tmp_str = realloc(*dest,(index+1)*sizeof(char*));
        if(tmp_str == NULL){
            LOG_ERROR("Error while allocating memory ( tmp_str = realloc(*dest,(index+1)*sizeof(char*)))");
            free(vaultName);
            closedir(d);
            free(vaultsPath);
            bt_deepFree(index,(void**)*dest);
            free(*sizes);
            *dest = NULL;
            *sizes = NULL;
            *numberOfSize = 0;
            return 1;
        }
        *dest = tmp_str;
        size_t* tmp_size = realloc(*sizes,(index+1)*sizeof(size_t));
        if(tmp_size == NULL){
            LOG_ERROR("Error while allocating memory (tmp_size = realloc(*sizes,(index+1)*sizeof(size_t)))");
            free(vaultName);
            closedir(d);
            free(vaultsPath);
            bt_deepFree(index,(void**)*dest);
            free(*sizes);
            *dest = NULL;
            *sizes = NULL;
            *numberOfSize = 0;
            return 1;
        }
        *sizes = tmp_size;

        (*dest)[index] = vaultName;

        char* vaultPath = NULL;
        state = getVaultPathFromName(&vaultPath,vaultName);
        if(state){
            free(vaultName);
            closedir(d);
            free(vaultsPath);
            bt_deepFree(index,(void**)*dest);
            free(*sizes);
            *dest = NULL;
            *sizes = NULL;
            *numberOfSize = 0;
            return 1;
        }   
        
        state = getSizeFromPath(vaultPath,&(*sizes)[index]);
        if(state){
            closedir(d);
            free(vaultPath);
            free(vaultName);
            free(vaultsPath);
            bt_deepFree(index,(void**)*dest);
            free(*sizes);
            *dest = NULL;
            *sizes = NULL;
            *numberOfSize = 0;
            return 1;
        }
        free(vaultPath);

        index ++;
    }

    closedir(d);
    free(vaultsPath);
    *numberOfSize = index;
    return 0;
}

int getSizeFromPath(char* path, size_t* dest){
    if(path == NULL || dest == NULL){
        LOG_ERROR("Corrupted pointer (path == NULL || dest == NULL)");
        return 1;
    }
    FILE* f = fopen(path,"rb");
    if(f == NULL){
        LOG_ERROR("Impossible to open a file (fopen(path,\"rb\"))");
        return 1; 
    }

    if(fseek(f,0,SEEK_END) != 0){
        fclose(f);
        LOG_ERROR("Impossible to go a the end of a file (fseek(f,0,SEEK_END))");
        return 1;
    }
    long len = ftell(f);
    fclose(f);
    if(len < 0){
        LOG_ERROR("State impossible, len negative");
        return 1; 
    }

    *dest = (size_t)len;
    return 0;
}

void bt_multiFree(size_t numberToFree,...){
    va_list liste;
    va_start(liste, numberToFree);
    for(size_t i=0;i<numberToFree;i++){
        free(va_arg(liste,void*));
    }
    va_end(liste);
}

void bt_multiFreeValue(size_t numberToFree,...){
    va_list liste;
    va_start(liste, numberToFree);
    for(size_t i=0;i<numberToFree;i++){
        freeValue(*va_arg(liste,JsonValue*));
    }
    va_end(liste);
}

void bt_deepFree(size_t numberToFree,void** p){
    if(p == NULL){
        return;
    }
    for(size_t i=0;i<numberToFree;i++){
        free(p[i]);
    }
    free(p);
}

void bt_freeCShieldEntry(CShieldEntry *entry){
    nukeString(entry->pwd,bt_strlen(entry->pwd));
    bt_multiFree(7,entry->app,entry->id,entry->pwd,entry->note,entry->created,entry->updated,entry->matchingSrc);
    bt_deepFree(entry->nbOfTags,(void**)entry->tags);

    if(entry->password_history != NULL){
        for(size_t i=0;i<entry->nbOfOldPassword;i++){
            nukeString(entry->password_history[i],bt_strlen(entry->password_history[i]));
        }
    }
    bt_deepFree(entry->nbOfOldPassword,(void**)entry->password_history);
    bt_deepFree(entry->nbOfOldPassword,(void**)entry->password_history_dates);

    *entry = (CShieldEntry){0};
}

void bt_freeCShieldAppInfo(CShieldAppInfo* info){
    bt_multiFree(2,info->app,info->updated);
    bt_deepFree(info->nbOfEntries,(void**)info->ids);

    *info = (CShieldAppInfo){0};
}

void nukeString(char* str,size_t size){
    volatile char* p = str;
    for(size_t i=0;i<size;i++){
        p[i] = 0x00;
    }
}

int initNewBlankVault(char* nomVault){
    if(nomVault == NULL){
        LOG_ERROR("Corrupted pointer (nomVault == NULL)");
        return 1;
    }
    // Nom invalide : vide, commence par '.', ou contient un caractère de chemin / interdit sous Windows
    if(nomVault[0] == '\0' || nomVault[0] == '.' || bt_strpbrk(nomVault,"/\\:*?\"<>|") != -1){
        return 2;
    }
    if(vaultAreadyCreated(nomVault) == 1){
        return 3;
    }
    int state;
    double version_d = getVersionCShield();
    if(version_d == -1){
        LOG_ERROR("Impossible to fetch the version of CShield (getVersionCShield)");
        return 1;
    }
    JsonValue newVault = initJsonValue(JSON_OBJECT);
    state = newJsonObject(&newVault);
    if(state == 1){
        LOG_ERROR("Something append while creating a new Json object (newJsonObject(&newVault))");
        return 1;
    }
    JsonValue version_v = initJsonValue(JSON_DECIMAL);
    version_v.value.decimal = version_d;
    JsonValue apps_obj = initJsonValue(JSON_OBJECT);
    state = newJsonObject(&apps_obj);
    if(state == 1){
        LOG_ERROR("Something append while creating a new Json object (newJsonObject(&apps_obj))");
        freeValue(newVault);
        return 1;
    }

    state = addToObject(newVault.value.object,"version",version_v,0);
    if(state == 1){
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        freeValue(apps_obj);
        freeValue(newVault);
        return 1;
    }
    state = addToObject(newVault.value.object,"apps",apps_obj,1);
    freeValue(apps_obj);    // addToObject en a fait une copie : l'original est à libérer
    if(state == 1){
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        freeValue(newVault);
        return 1;
    }

    char* fullPath = NULL;
    state = getVaultPathFromName(&fullPath,nomVault);
    if(state == 1){
        LOG_ERROR("Error while getting the vault path (getVaultPathFromName)");
        freeValue(newVault);
        return 1;
    }

    // "wx" : échoue si le fichier existe déjà (même s'il a été créé entre-temps), il n'est donc jamais écrasé
    FILE* json = fopen(fullPath,"wx");
    if(json == NULL){
        int alreadyExists = (errno == EEXIST);
        if(!alreadyExists){
            LOG_ERROR(strerror(errno));
        }
        free(fullPath);
        freeValue(newVault);
        if(alreadyExists){
            return 3;
        }
        return 1;
    }

    state = fprintfValue(json,newVault);
    freeValue(newVault);
    if(state == 1){
        LOG_ERROR("Error while writting the json file");
        fclose(json);
        remove(fullPath);       // On l'a créé nous-même juste avant : on peut le supprimer
        free(fullPath);
        return 1;
    }
    if(fclose(json) != 0){
        LOG_ERROR("Error while closing the json file");
        remove(fullPath);
        free(fullPath);
        return 1;
    }
    free(fullPath);
    return 0;
}

int bt_cp1252ToUtf8(char** dest,const char* src){
    if(dest == NULL || src == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL || src == NULL)");
        return 1;
    }
    // 0x80 à 0x9F : les seuls octets dont le numéro Unicode n'est pas leur valeur
    static const unsigned short table[32] = {
        0x20AC,0x0081,0x201A,0x0192,0x201E,0x2026,0x2020,0x2021,
        0x02C6,0x2030,0x0160,0x2039,0x0152,0x008D,0x017D,0x008F,
        0x0090,0x2018,0x2019,0x201C,0x201D,0x2022,0x2013,0x2014,
        0x02DC,0x2122,0x0161,0x203A,0x0153,0x009D,0x017E,0x0178
    };

    size_t len = bt_strlen(src);
    char* out = malloc(3 * len + 1);    // au pire 3 octets par caractère
    if(out == NULL){
        LOG_ERROR("Error while allocating memory (out = malloc)");
        return 1;
    }

    size_t j = 0;
    for(size_t i=0;i<len;i++){
        unsigned char c = (unsigned char)src[i];
        unsigned int code = (c >= 0x80 && c <= 0x9F) ? table[c - 0x80] : c;

        if(code < 0x80){
            out[j++] = (char)code;
        }else if(code < 0x800){
            out[j++] = (char)(0xC0 | (code >> 6));
            out[j++] = (char)(0x80 | (code & 0x3F));
        }else{
            out[j++] = (char)(0xE0 | (code >> 12));
            out[j++] = (char)(0x80 | ((code >> 6) & 0x3F));
            out[j++] = (char)(0x80 | (code & 0x3F));
        }
    }
    out[j] = '\0';

    free(*dest);
    *dest = out;
    return 0;
}

int convertARGV(char* argv[],size_t argc){
    for(size_t i=3;i<argc;i++){
        char* buffer = NULL;
        if(bt_cp1252ToUtf8(&buffer,argv[i])){
            return 1;
        }
        argv[i] = buffer;
    }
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
            LOG_ERROR("Not a real terminal (redirected input, Git Bash ?)");
            return 1;
        }

        // On désactive les flag q'on veut pas
        DWORD nouveauMode = ancienMode & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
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
            uc = c;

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
                tmp = realloc(*dest,size+1);
                if(tmp == NULL){
                    SetConsoleMode(hIn, ancienMode);
                    nukeString(*dest, size);
                    free(*dest);
                    *dest = NULL;
                    LOG_ERROR("Error while allocating memory (tmp = realloc(*dest,size+1))");
                    return 1;
                }
                *dest = tmp;
                (*dest)[len_mdp-1] = uc;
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

    int bt_pwdGen(char** dest,GenParameter p){
        if(dest == NULL){
            LOG_ERROR("The destination was null (dest == NULL)");
            return 1;
        }
        if(p.uppercase == 0 && p.lowercase == 0 && p.digits == 0 && p.symbols == 0){
            return 1;
        }
        if(p.lenght <= 0){
            LOG_ERROR("Trying to generate a blank password (Whyyyyyy)");
            return 1;
        }

        char* tmp = realloc(*dest,(p.lenght+1) * sizeof(char));
        if(tmp == NULL){
            LOG_ERROR("Error while allocating memory (tmp = realloc(*dest,(length+1) * sizeof(char)))");
            return 1;
        }
        *dest = tmp;

        size_t len_alphabet = 0;
        char* alphabet = NULL;

        int state = 0;
        if(p.uppercase){
            state = bt_strcat(&alphabet,"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
            if(state){
                free(alphabet);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 26;
        }
        if(p.lowercase){
            state = bt_strcat(&alphabet,"abcdefghijklmnopqrstuvwxyz");
            if(state){
                free(alphabet);
                free(*dest); 
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 26;
        }
        if(p.digits){
            state = bt_strcat(&alphabet,"0123456789");
            if(state){
                free(alphabet);
                free(*dest); 
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 10;
        }
        if(p.symbols){
            state = bt_strcat(&alphabet,"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
            if(state){
                free(alphabet);
                free(*dest); 
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 32;
        }

        int limite = 256 - (256 % len_alphabet);
        size_t index = 0;
        while(index < (size_t)p.lenght){
            unsigned char oct;
            NTSTATUS st = BCryptGenRandom(NULL, &oct, 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if(st != 0){
                free(alphabet);
                nukeString(*dest,p.lenght+1);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Random generation failed (BCryptGenRandom)");
                return 1;
            }
            if(oct >= limite){
                continue;
            }
            (*dest)[index] = alphabet[oct % len_alphabet];
            index ++;
        }
        (*dest)[p.lenght] = '\0';

        free(alphabet);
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
            LOG_ERROR("Not a real terminal (redirected input)");
            return 1;
        }

        nouveau = ancien;
        nouveau.c_lflag &= ~(ICANON | ECHO | ISIG);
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
            uc = c;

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
                tmp = realloc(*dest,size+1);
                if(tmp == NULL){
                    tcsetattr(STDIN_FILENO, TCSAFLUSH, &ancien);
                    nukeString(*dest, size);
                    free(*dest);
                    *dest = NULL;
                    LOG_ERROR("Error while allocating memory (tmp = realloc(*dest,size+1))");
                    return 1;
                }
                *dest = tmp;
                (*dest)[len_mdp-1] = uc;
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

    int bt_pwdGen(char** dest,GenParameter p){
        if(dest == NULL){
            LOG_ERROR("The destination was null (dest == NULL)");
            return 1;
        }
        if(p.uppercase == 0 && p.lowercase == 0 && p.digits == 0 && p.symbols == 0){
            return 1;
        }
        if(p.lenght <= 0){
            LOG_ERROR("Trying to generate a blank password (Whyyyyyy)");
            return 1;
        }

        char* tmp = realloc(*dest,(p.lenght+1) * sizeof(char));
        if(tmp == NULL){
            LOG_ERROR("Error while allocating memory (tmp = realloc(*dest,(lenght+1) * sizeof(char)))");
            return 1;
        }
        *dest = tmp;

        size_t len_alphabet = 0;
        char* alphabet = NULL;

        int state = 0;
        if(p.uppercase){
            state = bt_strcat(&alphabet,"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
            if(state){
                free(alphabet);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 26;
        }
        if(p.lowercase){
            state = bt_strcat(&alphabet,"abcdefghijklmnopqrstuvwxyz");
            if(state){
                free(alphabet);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 26;
        }
        if(p.digits){
            state = bt_strcat(&alphabet,"0123456789");
            if(state){
                free(alphabet);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 10;
        }
        if(p.symbols){
            state = bt_strcat(&alphabet,"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
            if(state){
                free(alphabet);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Error while building the alphabet (bt_strcat)");
                return 1;
            }
            len_alphabet += 32;
        }

        int limite = 256 - (256 % len_alphabet);
        size_t index = 0;
        while(index < (size_t)p.lenght){
            unsigned char oct;
            if(getrandom(&oct, 1, 0) != 1){
                free(alphabet);
                nukeString(*dest,p.lenght+1);
                free(*dest);
                *dest = NULL;
                LOG_ERROR("Random generation failed (getrandom)");
                return 1;
            }
            if(oct >= limite){
                continue;
            }
            (*dest)[index] = alphabet[oct % len_alphabet];
            index ++;
        }
        (*dest)[p.lenght] = '\0';

        free(alphabet);
        return 0;
    }
#endif
