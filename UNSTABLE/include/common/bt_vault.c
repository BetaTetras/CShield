#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>

#ifdef _WIN32
    #include <windows.h>
#endif

#include "cson.h"
#include "bt_vault.h"
#include "bt_conf.h"
#include "bt_string.h"
#include "bt_memory.h"
#include "bt_log.h"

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

int vaultAreadyCreated(const char* selectedName){
    char* vaultsPath = NULL;
    if(getVaultsPath(&vaultsPath)){
        LOG_ERROR("Error while getting the vaults path (getVaultsPath)");
        return -1;
    }

    DIR *d = opendir(vaultsPath);
    if(d == NULL){
        free(vaultsPath);
        LOG_ERROR("Impossible to open the vaults directory (opendir)");
        return -1;
    }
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
                free(vaultsPath);
                return -1;
            }
        #endif
        if(bt_strcmp(selectedName,parsedName) == 0){
            free(parsedName);
            closedir(d);
            free(vaultsPath);
            return 1;
        }
        free(parsedName);
    }

    closedir(d);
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

int getVaultPathFromName(char** destPath,const char* vaultName){
    if(destPath == NULL || vaultName == NULL){
        LOG_ERROR("One of the pointers was null (destPath == NULL or vaultName == NULL)");
        return 1;
    }

    // vaultName est en UTF-8 ; sous Windows, les noms de fichier sont en Windows-1252
    char* nameOnDisk = NULL;
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&nameOnDisk,vaultName)){
            LOG_ERROR("Vault name not convertible to Windows-1252 (bt_utf8ToCp1252)");
            return 1;
        }
    #else
        if(bt_strcpy(&nameOnDisk,vaultName)){
            LOG_ERROR("Error while copying a string (bt_strcpy)");
            return 1;
        }
    #endif

    char* vaultsPath = NULL;
    if(getVaultsPath(&vaultsPath)){
        LOG_ERROR("Error while getting the vaults path");
        free(nameOnDisk);
        return 1;
    }
    size_t vaultsPath_size = bt_strlen(vaultsPath);
    size_t final_size = vaultsPath_size + bt_strlen(nameOnDisk) + sizeof("/.cshield"); // sizeof inclut le '\0'
    char* ThaoLin = realloc(vaultsPath,final_size);
    if(ThaoLin == NULL){
        free(vaultsPath);
        free(nameOnDisk);
        LOG_ERROR("Error while allocating memory");
        return 1;
    }
    vaultsPath = ThaoLin;

    int state = snprintf(vaultsPath + vaultsPath_size,final_size - vaultsPath_size,"/%s.cshield",nameOnDisk);
    free(nameOnDisk);
    if(state < 0 || (size_t) state >= final_size - vaultsPath_size){
        free(vaultsPath);
        LOG_ERROR("Path truncated    ");
        return 1;
    }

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
        LOG_ERROR("Something went wrong while creating a new Json object (newJsonObject(&newVault))");
        return 1;
    }
    JsonValue version_v = initJsonValue(JSON_DECIMAL);
    version_v.value.decimal = version_d;
    JsonValue apps_obj = initJsonValue(JSON_OBJECT);
    state = newJsonObject(&apps_obj);
    if(state == 1){
        LOG_ERROR("Something went wrong while creating a new Json object (newJsonObject(&apps_obj))");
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
