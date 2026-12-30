#ifndef _WIN32
    #define _DEFAULT_SOURCE     // fileno et fsync, cachés par -std=c11
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>

#ifdef _WIN32
    #include <windows.h>
    #include <io.h>
#else
    #include <fcntl.h>      // open
    #include <unistd.h>
#endif

#include "cson.h"
#include "bt_vault.h"
#include "bt_conf.h"
#include "bt_string.h"
#include "bt_memory.h"
#include "bt_log.h"
#include "bt_types.h"

static int checkIntegrityApps(JsonValue* apps,CShieldIntegrityRes* res);
static int checkIntegrityIDs(JsonValue* IDs,CShieldIntegrityRes* res);
static int checkIntegrityEntry(JsonValue* entry,CShieldIntegrityRes* res);
static int checkIntegrityTags(JsonArray* ary);
static int checkIntegrityPasswordHistory(JsonArray* ary);


// 64 MO =  67 108 864 O
#define VAULT_MAX_SIZE (64L * 1024 * 1024)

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

int isValidVaultName(const char* name){
    if(name == NULL || name[0] == '\0' || name[0] == '.' || name[0] == '-'){
        return 0;
    }
    return bt_strpbrk(name,"/\\:*?\"<>|") == -1;
}

int vaultAlreadyCreated(const char* selectedName,const char* path){
    if(selectedName == NULL){
        LOG_ERROR("Corrupted pointer (selectedName == NULL)");
        return -1;
    }

    // path NULL : dossier des vaults de conf.json
    char* vaultsPath = NULL;
    if(path == NULL){
        if(getVaultsPath(&vaultsPath)){
            LOG_ERROR("Error while getting the vaults path (getVaultsPath)");
            return -1;
        }
        path = vaultsPath;
    }

    // path est en UTF-8 (argv ou conf.json) ; sous Windows, opendir attend du Windows-1252
    const char* pathOnDisk = path;
    char* pathCp1252 = NULL;
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&pathCp1252,path)){
            LOG_ERROR("Vaults path not convertible to Windows-1252 (bt_utf8ToCp1252)");
            free(pathCp1252);
            free(vaultsPath);
            return -1;
        }
        pathOnDisk = pathCp1252;
    #endif

    DIR *d = opendir(pathOnDisk);
    free(pathCp1252);
    if(d == NULL){
        char reason[512];
        snprintf(reason,sizeof(reason),"Impossible to open the vaults directory '%s' (opendir)",path);
        LOG_ERROR(reason);
        free(vaultsPath);
        return -1;
    }
    free(vaultsPath);       // path n'est plus utilisé après opendir
    struct dirent *e;
    int state = 0;

    while ((e = readdir(d)) != NULL) {
        if(bt_strcmp(e->d_name,".") == 0 || bt_strcmp(e->d_name,"..") == 0){
            continue;
        }
        char *parsedName = NULL;
        state = parseVaultName(&parsedName,e->d_name);
        if(state == 1){
            free(parsedName);
            continue;
        }else if(state == 2){
            LOG_ERROR("Memory allocation failed (parseVaultName)");
            free(parsedName);
            closedir(d);
            return -1;          // on ne sait pas si le vault existe
        }
        #ifdef _WIN32
            // Nom lu sur le disque en Windows-1252, selectedName est en UTF-8
            if(bt_cp1252ToUtf8(&parsedName,parsedName)){
                free(parsedName);
                closedir(d);
                return -1;
            }
        #endif
        if(bt_strcmp(selectedName,parsedName) == 0){
            free(parsedName);
            closedir(d);
            return 1;
        }
        free(parsedName);
    }

    closedir(d);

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
    state = bt_strcpybxy(dest, src, 0, (size_t)dot - 1);
    if(state){
        return 2;
    }

    return 0;
}

int getVaultPathFromName(char** destPath,const char* vaultName){
    if(destPath == NULL || vaultName == NULL){
        LOG_ERROR("One of the pointers was null (destPath == NULL or vaultName == NULL)");
        return 1;
    }

    char* vaultsPath = NULL;
    if(getVaultsPath(&vaultsPath)){
        LOG_ERROR("Error while getting the vaults path");
        return 1;
    }
    size_t vaultsPath_size = bt_strlen(vaultsPath);
    size_t final_size = vaultsPath_size + bt_strlen(vaultName) + sizeof("/.cshield"); // sizeof inclut le '\0'
    char* resized = realloc(vaultsPath,final_size);
    if(resized == NULL){
        free(vaultsPath);
        LOG_ERROR("Error while allocating memory");
        return 1;
    }
    vaultsPath = resized;

    int state = snprintf(vaultsPath + vaultsPath_size,final_size - vaultsPath_size,"/%s.cshield",vaultName);
    if(state < 0 || (size_t) state >= final_size - vaultsPath_size){
        free(vaultsPath);
        LOG_ERROR("Path truncated    ");
        return 1;
    }

    // Dossier et nom sont en UTF-8 ; sous Windows, les fichiers s'ouvrent avec un chemin en Windows-1252
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&vaultsPath,vaultsPath)){
            LOG_ERROR("Vault path not convertible to Windows-1252 (bt_utf8ToCp1252)");
            free(vaultsPath);
            return 1;
        }
    #endif

    free(*destPath);
    *destPath = vaultsPath; 
    return 0;
}

int readVault(uint8_t** dest,size_t* size,const char* path){
    if(dest == NULL || size == NULL || path == NULL){
        LOG_ERROR("One of the parameters is null");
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
        LOG_ERROR("Vault too big or wrong path (ftell > 64 MB)");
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
        LOG_ERROR("Read the wrong amount of bytes");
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
        LOG_ERROR("One of the pointers was null or size was zero (src == NULL or size == 0 or path == NULL)");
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

    // Force l'écriture sur le disque AVANT le renommage : sinon une coupure de courant peut laisser un vault vide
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
        // WRITE_THROUGH : attend que le renommage soit vraiment sur le disque
        if(!MoveFileExA(pathTmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)){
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

        // Force aussi le renommage sur le disque : sous Linux, il faut un fsync du dossier.
        // Le vault est déjà en place : un échec est seulement noté (EINVAL : ce disque ne sait pas le faire)
        char* slash = strrchr(pathTmp,'/');
        int folder = -1;
        if(slash == NULL){
            folder = open(".",O_RDONLY);
        }else{
            slash[1] = '\0';            // "vaults/perso.cshield.tmp" -> "vaults/"
            folder = open(pathTmp,O_RDONLY);
        }
        if(folder == -1){
            LOG_ERROR(strerror(errno));
        }else{
            if(fsync(folder) != 0 && errno != EINVAL){
                LOG_ERROR(strerror(errno));
            }
            close(folder);
        }
    #endif

    free(pathTmp);
    return 0;
}

int compareVault(const char* vaultPath1,const char* vaultPath2){
    uint8_t* vault1_b = NULL;
    size_t vault1_size = 0;

    uint8_t* vault2_b = NULL;
    size_t vault2_size = 0;

    if(readVault(&vault1_b,&vault1_size,vaultPath1) || readVault(&vault2_b,&vault2_size,vaultPath2)){
        free(vault1_b);
        LOG_ERROR("Something when wrong while reading an vault");
        return -1;
    }

    if(vault1_size != vault2_size){
        free(vault1_b);
        free(vault2_b);
        return 1;
    }

    for(size_t i=0;i<vault1_size;i++){
        if(vault1_b[i] != vault2_b[i]){
            free(vault1_b);
            free(vault2_b);
            return 1;
        }
    }

    free(vault1_b);
    free(vault2_b);
    return 0;
}

int eraseVault(const char* path){
    FILE* f = fopen(path,"r+b");
    if(f == NULL){
        LOG_ERROR(strerror(errno));
        return 1;
    }

    // 1. Écrasement du contenu par des zéros (par blocs)
    int overwriteOK = 0;
    if(fseek(f,0,SEEK_END) == 0){
        long len = ftell(f);
        if(len >= 0){
            rewind(f);
            uint8_t zeros[4096] = {0};
            long left = len;
            overwriteOK = 1;
            while(left > 0){
                size_t chunk = sizeof(zeros);
                if(left < (long)sizeof(zeros)){
                    chunk = (size_t)left;
                }
                if(fwrite(zeros,1,chunk,f) != chunk){
                    overwriteOK = 0;
                    break;
                }
                left -= (long)chunk;
            }
            if(fflush(f) != 0){
                overwriteOK = 0;
            }
        }
    }
    if(!overwriteOK){
        LOG_ERROR("Error while overwriting the file before removing it");
    }

    if(fclose(f) != 0){
        overwriteOK = 0;
    }

    // 2. Suppression (même si l'écrasement a échoué : mieux vaut ne pas laisser le fichier)
    if(remove(path)){
        LOG_ERROR(strerror(errno));
        return 1;
    }
    if(overwriteOK){
        return 0;
    }
    return 2;
}

int renameVault(const char* oldName,const char* newName){
    char* oldPath = NULL;
    char* newPath = NULL;
    if(getVaultPathFromName(&oldPath,oldName)){
        return 1;
    }
    if(getVaultPathFromName(&newPath,newName)){
        free(oldPath);
        return 1;
    }

    #ifdef _WIN32
        if(!MoveFileExA(oldPath,newPath,0)){ 
            char error[64];
            sprintf(error,"MoveFileExA failed (code = %lu)",(long unsigned)GetLastError());
            LOG_ERROR(error);
            free(oldPath);
            free(newPath);
            return 1;
        }
    #else
        if(rename(oldPath,newPath) != 0){
            LOG_ERROR(strerror(errno));
            free(oldPath);
            free(newPath);
            return 1;
        }
    #endif

    free(oldPath);
    free(newPath);
    return 0;
}

int copyVault(const char* srcVaultName,const char* destVaultName){
    uint8_t* srcVault_b = NULL;
    size_t srcVault_size = 0;

    char* srcPath = NULL;
    char* destPath = NULL;
    if(getVaultPathFromName(&srcPath,srcVaultName)){
        return 1;
    }
    if(getVaultPathFromName(&destPath,destVaultName)){
        free(srcPath);
        return 1;
    }

    if(readVault(&srcVault_b,&srcVault_size,srcPath)){
        free(srcPath);
        free(destPath);
        return 1;
    }

    if(writeVault(srcVault_b,srcVault_size,destPath)){
        free(srcPath);
        free(destPath);
        free(srcVault_b);
        return 1;
    }

    free(srcPath);
    free(destPath);
    free(srcVault_b);
    return 0;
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
    // Chemin en UTF-8 ; sous Windows, opendir attend du Windows-1252
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&vaultsPath,vaultsPath)){
            LOG_ERROR("Vaults path not convertible to Windows-1252 (bt_utf8ToCp1252)");
            free(vaultsPath);
            return 1;
        }
    #endif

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
        #ifdef _WIN32
            // Nom lu sur le disque en Windows-1252 : les noms renvoyés sont en UTF-8
            if(bt_cp1252ToUtf8(&vaultName,vaultName)){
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
        #endif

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
        LOG_ERROR("Impossible to go to the end of a file (fseek(f,0,SEEK_END))");
        return 1;
    }
    long len = ftell(f);
    fclose(f);
    if(len < 0){
        LOG_ERROR("Impossible state, negative len");
        return 1; 
    }

    *dest = (size_t)len;
    return 0;
}

int initNewBlankVault(char* vaultName){
    if(vaultName == NULL){
        LOG_ERROR("Corrupted pointer (vaultName == NULL)");
        return 1;
    }
    if(!isValidVaultName(vaultName)){
        return 2;
    }
    if(vaultAlreadyCreated(vaultName,NULL) == 1){
        return 3;
    }
    int state;
    JsonValue newVault = initJsonValue(JSON_OBJECT);
    state = newJsonObject(&newVault);
    if(state == 1){
        LOG_ERROR("Something went wrong while creating a new Json object (newJsonObject(&newVault))");
        return 1;
    }
    JsonValue version_v = initJsonValue(JSON_DECIMAL);
    version_v.value.decimal = VERSION_CSHIELD;
    JsonValue apps_obj = initJsonValue(JSON_OBJECT);
    state = newJsonObject(&apps_obj);
    if(state == 1){
        LOG_ERROR("Something went wrong while creating a new Json object (newJsonObject(&apps_obj))");
        freeValue(&newVault);
        return 1;
    }

    state = addToObject(newVault.value.object,"version",version_v,0);
    if(state == 1){
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        freeValue(&apps_obj);
        freeValue(&newVault);
        return 1;
    }
    state = addToObject(newVault.value.object,"apps",apps_obj,1);
    freeValue(&apps_obj);    // addToObject en a fait une copie : l'original est à libérer
    if(state == 1){
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        freeValue(&newVault);
        return 1;
    }

    char* fullPath = NULL;
    state = getVaultPathFromName(&fullPath,vaultName);
    if(state == 1){
        LOG_ERROR("Error while getting the vault path (getVaultPathFromName)");
        freeValue(&newVault);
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
        freeValue(&newVault);
        if(alreadyExists){
            return 3;
        }
        return 1;
    }

    state = fprintfValue(json,newVault);
    freeValue(&newVault);
    if(state == 1){
        LOG_ERROR("Error while writing the json file");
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

int checkIntegrity(JsonValue* target,CShieldIntegrityRes* res){
    if(target == NULL || res == NULL){
        LOG_ERROR("Corrupted pointer (target == NULL || res == NULL)");
        return 1;
    }
    *res = (CShieldIntegrityRes){0};

    if(target->type != JSON_OBJECT){
        res->integrityErrorMsg = "The vault root is not an object";
        return 2;
    }

    JsonObject* root_obj = target->value.object;
    res->fieldConcerned = "version";
    size_t indexor = getIndexFromObjectWithKey(root_obj,"version");
    if(indexor == (size_t)-1){
        res->integrityErrorMsg = "Key not found";
        return 2;
    }
    if(root_obj->listeOfPair[indexor].value.type != JSON_DECIMAL){
        res->integrityErrorMsg = "The value is not a decimal";
        return 2;
    }
    if(root_obj->listeOfPair[indexor].value.value.decimal > VERSION_CSHIELD){       // plus ancien ou égal : accepté
        res->integrityErrorMsg = "The vault was written by a newer version of CShield";
        return 2;
    }

    res->fieldConcerned = "apps";
    indexor = getIndexFromObjectWithKey(root_obj,"apps");
    if(indexor == (size_t)-1){
        res->integrityErrorMsg = "Key not found";
        return 2;
    }
    if(root_obj->listeOfPair[indexor].value.type != JSON_OBJECT){
        res->integrityErrorMsg = "The value is not an object";
        return 2;
    }

    if(checkIntegrityApps(&root_obj->listeOfPair[indexor].value,res)){
        return 2;
    }

    *res = (CShieldIntegrityRes){0};
    return 0;
}

static int checkIntegrityApps(JsonValue* apps,CShieldIntegrityRes* res){
    for(size_t i=0;i<apps->value.object->nbOfElement;i++){
        if(apps->value.object->listeOfPair[i].value.type != JSON_OBJECT){
            res->integrityErrorMsg = "The app is not an object";
            res->appConcerned = apps->value.object->listeOfPair[i].key;
            res->idConcerned = NULL;
            res->fieldConcerned = NULL;
            return 1;
        }
        if(checkIntegrityIDs(&apps->value.object->listeOfPair[i].value,res)){
            return 1;
        }
    }
    return 0;
}

static int checkIntegrityIDs(JsonValue* IDs,CShieldIntegrityRes* res){
    for(size_t i=0;i<IDs->value.object->nbOfElement;i++){
        if(IDs->value.object->listeOfPair[i].value.type != JSON_OBJECT){
            res->integrityErrorMsg = "The ID is not an object";
            res->appConcerned = getKey(*IDs);
            res->idConcerned = IDs->value.object->listeOfPair[i].key;
            res->fieldConcerned = NULL;
            return 1;
        }
        if(checkIntegrityEntry(&IDs->value.object->listeOfPair[i].value,res)){
            return 1;
        }
    }
    return 0;
}

// entry est forcément un objet : checkIntegrityIDs l'a déjà vérifié
static int checkIntegrityEntry(JsonValue* entry,CShieldIntegrityRes* res){
    res->idConcerned = getKey(*entry);
    res->appConcerned = getKey(getParent(*entry));
    res->fieldConcerned = NULL;
    JsonObject* entry_obj = entry->value.object;

    // "link" date de la 0.5 : une entrée plus ancienne ne l'a pas
    size_t max = 6;
    size_t indexLink = getIndexFromObjectWithKey(entry_obj,"link");
    if(indexLink != (size_t)-1){
        max = 7;
    }
    if(entry_obj->nbOfElement > max){
        // Une entry a plus de valeurs que prévu (s'il en manque, la suite dit laquelle)
        res->integrityErrorMsg = "Too many values inside the entry";
        return 1;
    }

    char* tabOfStr[] = {"password","note","created_at","updated_at"};
    for(size_t i=0;i<4;i++){
        res->fieldConcerned = tabOfStr[i];
        size_t indexor = getIndexFromObjectWithKey(entry_obj,tabOfStr[i]);
        if(indexor == (size_t)-1){
            res->integrityErrorMsg = "Key not found";
            return 1;
        }
        if(entry_obj->listeOfPair[indexor].value.type != JSON_STRING){
            res->integrityErrorMsg = "The value is not a string";
            return 1;
        }
    }

    if(indexLink != (size_t)-1){
        res->fieldConcerned = "link";
        if(entry_obj->listeOfPair[indexLink].value.type != JSON_STRING){
            res->integrityErrorMsg = "The value is not a string";
            return 1;
        }
    }

    res->fieldConcerned = "tags";
    size_t indexTags = getIndexFromObjectWithKey(entry_obj,"tags");
    if(indexTags == (size_t)-1){
        res->integrityErrorMsg = "Key not found";
        return 1;
    }
    if(entry_obj->listeOfPair[indexTags].value.type != JSON_ARRAY){
        res->integrityErrorMsg = "The value is not an array";
        return 1;
    }
    if(checkIntegrityTags(entry_obj->listeOfPair[indexTags].value.value.array)){
        res->integrityErrorMsg = "One of the tags is not a string";
        return 1;
    }

    res->fieldConcerned = "password_history";
    size_t indexPassword_history = getIndexFromObjectWithKey(entry_obj,"password_history");
    if(indexPassword_history == (size_t)-1){
        res->integrityErrorMsg = "Key not found";
        return 1;
    }
    if(entry_obj->listeOfPair[indexPassword_history].value.type != JSON_ARRAY){
        res->integrityErrorMsg = "The value is not an array";
        return 1;
    }
    if(checkIntegrityPasswordHistory(entry_obj->listeOfPair[indexPassword_history].value.value.array)){
        res->integrityErrorMsg = "One of the old passwords is invalid";
        return 1;
    }

    return 0;
}

static int checkIntegrityTags(JsonArray* ary){
    for(size_t i=0;i<ary->nbOfElement;i++){
        if(ary->listeOfValue[i].type != JSON_STRING){
            return 1;
        }
    }
    return 0;
}

static int checkIntegrityPasswordHistory(JsonArray* ary){
    for(size_t i=0;i<ary->nbOfElement;i++){
        if(ary->listeOfValue[i].type != JSON_OBJECT){
            return 1;
        }
        JsonObject* pair_obj = ary->listeOfValue[i].value.object;
        if(pair_obj->nbOfElement != 2){
            return 1;
        }
        char* tabOfStr[] = {"password","changed_at"};
        for(size_t j=0;j<2;j++){
            size_t indexor = getIndexFromObjectWithKey(pair_obj,tabOfStr[j]);
            if(indexor == (size_t)-1){
                return 1;
            }
            if(pair_obj->listeOfPair[indexor].value.type != JSON_STRING){
                return 1;
            }
        }
    }

    return 0;
}
