#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>

#ifdef _WIN32
    #include <windows.h>
#endif

#include "bt_yyJSON_usage.h"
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
        if(state){
            free(parsedName);
            continue;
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
        return 1;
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
    //TODO
}

int checkIntegrity(JsonValue* target,CShieldIntegrityRes* res){
    //TODO
}

static int checkIntegrityApps(JsonValue* apps,CShieldIntegrityRes* res){
    //TODO
}

static int checkIntegrityIDs(JsonValue* IDs,CShieldIntegrityRes* res){
    //TODO
}

// entry est forcément un objet : checkIntegrityIDs l'a déjà vérifié
static int checkIntegrityEntry(JsonValue* entry,CShieldIntegrityRes* res){
    //TODO
}

static int checkIntegrityTags(JsonArray* ary){
    //TODO
}

static int checkIntegrityPasswordHistory(JsonArray* ary){
    //TODO
}
