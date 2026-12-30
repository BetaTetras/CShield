#include <errno.h>
#ifdef _WIN32
    #include <direct.h>      // _mkdir
#else
    #include <sys/stat.h>    // mkdir
    #include <unistd.h>      // rmdir
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>          // strerror
#include <time.h>
#include <dirent.h>

#include "bt_backup.h"
#include "bt_conf.h"
#include "bt_vault.h"
#include "bt_log.h"
#include "bt_string.h"
#include "bt_memory.h"
#include "../OpenSSL/bt_OpenSSL_usage.h"

static int isLastBackupSame(const char* backupsPath,const char* vaultPath);
static int isBackup(const char* fileName);
int eraseOldestBackup(const char* backupsPath,size_t nbOfBackups,char** listOfBackup);
int eraseOldBackups(const char* backupsPath,size_t nbOfBackups,char** listOfBackup,size_t targetBackupsSize);


int getBackupsPathFromVaultName(char** dest,const char* vaultName){
    *dest = NULL;
    char* backupPath = NULL;
    if(getVaultsPath(&backupPath)){
        LOG_ERROR("Something when wrong while fetching the vault dir (getVaultPath)");
        return 1;
    }
    if(bt_strcat(&backupPath,"/.backups/")){
        LOG_ERROR("Something when wrong while doing an concaténation (bt_strcat)");
        free(backupPath);
        return 1;
    }
    if(bt_strcat(&backupPath,vaultName)){
        LOG_ERROR("Something when wrong while doing an concaténation (bt_strcat)");
        free(backupPath);
        return 1;
    }

    // Sous Windows, le chemin est rendu en Windows-1252, comme getVaultPathFromName
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&backupPath,backupPath)){
            LOG_ERROR("Something when wrong while converting UTF-8 to Win 1252");
            free(backupPath);
            return 1;
        }
    #endif

    *dest = backupPath;
    return 0;
}

int createBackup(const char* vault){
    // 1. On vérifie si les backups sont activée dans la conf
    int backups = 0;
    if(getBackups(&backups)){
        LOG_ERROR("Something when wrong while fetching data from the conf");
        return 1;
    }
    if(backups == 0){
        return 0;
    }
    // 1. On crée le path
    char* backupPath = NULL;
    char* backupPathWin = NULL;
    if(getVaultsPath(&backupPath)){
        LOG_ERROR("Something when wrong while fetching the vault dir (getVaultPath)");
        return 1;
    }

    if(bt_strcat(&backupPath,"/.backups/")){
        LOG_ERROR("Something when wrong while doing an concaténation (bt_strcat)");
        free(backupPath);
        return 1;
    }

    // 2.1 On crée le dossier .backups s'il n'existe pas
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&backupPathWin,backupPath)){
            LOG_ERROR("Something when wrong while converting UTF-8 to Win 1252");
            free(backupPath);
            free(backupPathWin);
            return 1;
        }
        int state = _mkdir(backupPathWin);
    #else
        int state = mkdir(backupPath,0700);
    #endif
    if(state != 0 && errno != EEXIST){
        LOG_ERROR("Impossible to create a folder (mkdir)");
        free(backupPath);
        free(backupPathWin);
        return 1;
    }

    // 2.2 On crée le dossier de ce vault s'il n'existe pas
    if(bt_strcat(&backupPath,vault)){
        LOG_ERROR("Something when wrong while doing an concaténation (bt_strcat)");
        free(backupPath);
        free(backupPathWin);
        return 1;
    }

    #ifdef _WIN32
        if(bt_utf8ToCp1252(&backupPathWin,backupPath)){
            LOG_ERROR("Something when wrong while converting UTF-8 to Win 1252");
            free(backupPath);
            free(backupPathWin);
            return 1;
        }
        state = _mkdir(backupPathWin);
    #else
        state = mkdir(backupPath,0700);
    #endif
    if(state != 0 && errno != EEXIST){
        LOG_ERROR("Impossible to create a folder (mkdir)");
        free(backupPath);
        free(backupPathWin);
        return 1;
    }

    // 3. On crée le nom du fichier
    time_t now = time(NULL);                              // secondes depuis 1970
    struct tm* t = localtime(&now);                       // découpé en année, mois, jour...
    char backupName[19];                                  // "2026-12-28.cshield" + '\0'
    strftime(backupName,sizeof(backupName),"%Y-%m-%d.cshield",t);
    if(bt_strcat(&backupPath,"/") || bt_strcat(&backupPath,backupName)){
        LOG_ERROR("Something when wrong whiel doing an concatenation");
        free(backupPath);
        free(backupPathWin);
        return 1;
    }
    #ifdef _WIN32
        if(bt_utf8ToCp1252(&backupPathWin,backupPath)){
            LOG_ERROR("Something when wrong while converting UTF-8 to Win 1252");
            free(backupPath);
            free(backupPathWin);
            return 1;
        }
    #endif

    // 4.On vérifie si on a pas deja une save aujourd'hui
    #ifdef _WIN32
        int exists = isFileOpenable(backupPathWin);
    #else
        int exists = isFileOpenable(backupPath);
    #endif
    if(exists){
        free(backupPath);
        free(backupPathWin);
        return 0;
    }

    // 5. On vérifie si le dernier backup n'est pas le même que celui actuel
    char* vaultPath = NULL;
    if(getVaultPathFromName(&vaultPath,vault)){
        LOG_ERROR("Something when wrong while getting the path of the vault from is name");
        free(backupPath);
        free(backupPathWin);
        return 1;
    }
    char* backupFolderPath = NULL;
    if(getBackupsPathFromVaultName(&backupFolderPath,vault)){
        LOG_ERROR("Something when wrong while getting the path of backups of a vault");
        free(vaultPath);
        free(backupPath);
        free(backupPathWin);
        return 1;
    }
    state = isLastBackupSame(backupFolderPath,vaultPath);
    free(backupFolderPath);
    if(state){
        free(vaultPath);
        free(backupPath);
        free(backupPathWin);
        return 0;
    }

    // 6. On lit le vault
    uint8_t* vault_b = NULL;
    size_t vault_size = 0;

    if(readVault(&vault_b,&vault_size,vaultPath)){
        LOG_ERROR("Something when wrong while reading binaries from the vault");
        free(vaultPath);
        free(backupPath);
        free(backupPathWin);
        return 1;
    }
    free(vaultPath);

    // 7. On écrit la copie
    #ifdef _WIN32
        if(writeVault(vault_b,vault_size,backupPathWin)){
            LOG_ERROR("Something when wrong while writing inside a vault");
            free(backupPath);
            free(backupPathWin);
            free(vault_b);
            return 1;
        }
    #else
        if(writeVault(vault_b,vault_size,backupPath)){
            LOG_ERROR("Something when wrong while writing inside a vault");
            free(backupPath);
            free(backupPathWin);
            free(vault_b);
            return 1;
        }
    #endif

    // 8. On supprime les plus vieilles copies
    #ifdef _WIN32
        char* folder = backupPathWin;
    #else
        char* folder = backupPath;
    #endif
    folder[bt_strlen(folder) - 19] = '\0';      // enlève "/2026-12-30.cshield"

    char** liste = NULL;
    size_t nb = 0;
    int res = getAllBackupsFromVault(folder,&liste,NULL,&nb);
    if(res == 0){
        res = eraseOldBackups(folder,nb,liste,(size_t)backups);
        bt_deepFree(nb,(void**)liste);
    }

    free(vault_b);
    free(backupPath);
    free(backupPathWin);
    return res;
}

// 1 si la dernière sauvegarde est identique au vault, 0 sinon (aucune sauvegarde ou erreur : on fera la copie)
static int isLastBackupSame(const char* backupsPath,const char* vaultPath){
    char** listOfBackups = NULL;
    size_t nbOfBackups = 0;
    if(getAllBackupsFromVault(backupsPath,&listOfBackups,NULL,&nbOfBackups)){
        return 0;
    }
    if(nbOfBackups == 0){
        bt_deepFree(nbOfBackups,(void**)listOfBackups);
        return 0;
    }

    int same = 0;
    char* lastBackup = NULL;
    if(bt_strcpy(&lastBackup,backupsPath) || bt_strcat(&lastBackup,"/") || bt_strcat(&lastBackup,listOfBackups[0])){
        LOG_ERROR("Something when wrong while manipulating a string");
    }else if(compareVault(lastBackup,vaultPath) == 0){
        same = 1;
    }

    free(lastBackup);
    bt_deepFree(nbOfBackups,(void**)listOfBackups);
    return same;
}


int getAllBackupsFromVault(const char* backupsPath,char*** listOfBackup,size_t** sizes,size_t* nbOfBackups){
    if(sizes != NULL){
        *sizes = NULL;
    }

    DIR* d = opendir(backupsPath);
    if(d == NULL){
        if(errno == ENOENT){
            *listOfBackup = NULL;
            *nbOfBackups = 0;
            return 0;
        }
        LOG_ERROR(strerror(errno));
        return 1;
    }

    char** liste = calloc(1,sizeof(char*));
    *nbOfBackups = 0;
    struct dirent* e;
    while((e = readdir(d)) != NULL){
        if(bt_strcmp(e->d_name,".") == 0 || bt_strcmp(e->d_name,"..") == 0){
            continue;
        }
        if(!isBackup(e->d_name)){
            continue;
        }
        
        char** tmp = realloc(liste,(*nbOfBackups + 1) * sizeof(char*));
        if(tmp == NULL){
            LOG_ERROR("Something append while reading a file  (readdir while loop)");
            bt_deepFree((*nbOfBackups),(void**)liste);
            closedir(d);
            return 1;
        }
        liste = tmp;
        liste[*nbOfBackups] = NULL;
        if(bt_strcpy(&liste[*nbOfBackups],e->d_name)){
            LOG_ERROR("Something append while copying a string (bt_strcpy)");
            bt_deepFree((*nbOfBackups),(void**)liste);
            closedir(d);
            return 1;
        }
        (*nbOfBackups) ++;
    }
    closedir(d);

    // De la plus récente à la plus ancienne : "AAAA-MM-JJ" se compare comme du texte
    for(size_t i=0;i<*nbOfBackups;i++){
        for(size_t j=i+1;j<*nbOfBackups;j++){
            if(bt_strcmp(liste[j],liste[i]) > 0){
                char* tmp = liste[i];
                liste[i] = liste[j];
                liste[j] = tmp;
            }
        }
    }

    // Taille de chaque sauvegarde, seulement si elle est demandée
    if(sizes != NULL && *nbOfBackups > 0){
        *sizes = calloc(*nbOfBackups,sizeof(size_t));
        if(*sizes == NULL){
            LOG_ERROR("Something when wrong while allocating memory");
            bt_deepFree(*nbOfBackups,(void**)liste);
            return 1;
        }

        for(size_t i=0;i<*nbOfBackups;i++){
            char* path = NULL;
            if(bt_strcpy(&path,backupsPath) || bt_strcat(&path,"/") || bt_strcat(&path,liste[i])){
                LOG_ERROR("Something when wrong whine manipulate a string (bt_strcpy or bt_strcat)");
                free(path);
                free(*sizes);
                *sizes = NULL;
                bt_deepFree(*nbOfBackups,(void**)liste);
                return 1;
            }
            if(getSizeFromPath(path,&(*sizes)[i])){
                LOG_ERROR("Something when wrong while getting the size of a backup");
                free(path);
                free(*sizes);
                *sizes = NULL;
                bt_deepFree(*nbOfBackups,(void**)liste);
                return 1;
            }
            free(path);
        }
    }

    *listOfBackup = liste;
    return 0;
}

int eraseAllBackups(const char* vault){
    char* vaultBackupsPath = NULL;
    if(getBackupsPathFromVaultName(&vaultBackupsPath,vault)){
        LOG_ERROR("Something when wrong while getting the path of backups of a vault");
        return 1;
    }

    char** listOfBackups = NULL;
    size_t nbOfBackups = 0;
    if(getAllBackupsFromVault(vaultBackupsPath,&listOfBackups,NULL,&nbOfBackups)){
        LOG_ERROR("Something when wrong while getting all backups from a backup folder");
        free(vaultBackupsPath);
        return 1;
    }

    int res = 0;
    for(size_t i=0;i<nbOfBackups;i++){
        char* tmpPath = NULL;
        if(bt_strcpy(&tmpPath,vaultBackupsPath) || bt_strcat(&tmpPath,"/") || bt_strcat(&tmpPath,listOfBackups[i])){
            LOG_ERROR("Something when wrong whine manipulate a string (bt_strcpy or bt_strcat)");
            free(tmpPath);
            bt_deepFree(nbOfBackups,(void**)listOfBackups);
            free(vaultBackupsPath);
            return 1;
        }
        if(eraseVault(tmpPath) == 1){
            res = 1;            // on continue avec les autres sauvegardes
        }
        free(tmpPath);
    }

    // Le dossier n'est supprimé que s'il est vide : s'il contient d'autres fichiers, on le laisse
    #ifdef _WIN32
        _rmdir(vaultBackupsPath);
    #else
        rmdir(vaultBackupsPath);
    #endif

    bt_deepFree(nbOfBackups,(void**)listOfBackups);
    free(vaultBackupsPath);
    return res;
}

int renameBackups(const char* oldVault,const char* newVault){
    char* oldPath = NULL;
    char* newPath = NULL;
    if(getBackupsPathFromVaultName(&oldPath,oldVault) || getBackupsPathFromVaultName(&newPath,newVault)){
        LOG_ERROR("Something when wrong while getting the path of backups of a vault");
        free(oldPath);
        free(newPath);
        return 1;
    }

    // Un dossier vide au nouveau nom bloquerait rename sous Windows. S'il n'est pas vide, il n'est pas supprimé
    #ifdef _WIN32
        _rmdir(newPath);
    #else
        rmdir(newPath);
    #endif

    int res = 0;
    if(rename(oldPath,newPath) != 0 && errno != ENOENT){      // ENOENT : ce vault n'a jamais eu de sauvegarde
        LOG_ERROR(strerror(errno));
        res = 1;
    }

    free(oldPath);
    free(newPath);
    return res;
}

int changePasswordBackups(const char* vaultName,char* oldPassword,char* newPassword,int pbkdf2Iterations){
    char* backupsPath = NULL;
    if(getBackupsPathFromVaultName(&backupsPath,vaultName)){
        LOG_ERROR("Something when wrong while getting the path of backups of a vault");
        free(backupsPath);
        return 1;
    }

    char** listOfBackups = NULL;
    size_t nbOfBackup = 0;
    if(getAllBackupsFromVault(backupsPath,&listOfBackups,NULL,&nbOfBackup)){
        LOG_ERROR("Something when wrong while getting all backups from a backup folder");
        free(backupsPath);
        return 1;
    }

    int res = 0;
    for(size_t i=0;i<nbOfBackup;i++){
        char* pathOfVault = NULL;
        if(bt_strcpy(&pathOfVault,backupsPath) || bt_strcat(&pathOfVault,"/") || bt_strcat(&pathOfVault,listOfBackups[i])){
            LOG_ERROR("Something when wrong whine manipulate a string (bt_strcpy or bt_strcat)");
            free(pathOfVault);
            res = 1;
            continue;
        }

        uint8_t* enc_vault_b = NULL;        // chiffré avec l'ancien mot de passe
        size_t enc_vault_size = 0;
        uint8_t* dec_vault_b = NULL;        // en clair
        size_t dec_vault_size = 0;
        uint8_t* new_vault_b = NULL;        // chiffré avec le nouveau mot de passe
        size_t new_vault_size = 0;
        int state = 0;
        char reason[128];

        // Si une étape échoue, la sauvegarde n'est pas modifiée et on continue avec les autres
        if(readVault(&enc_vault_b,&enc_vault_size,pathOfVault)){
            LOG_ERROR("Something when wrong while reading an vault");
            res = 1;
        }else if((state = AES_GCM_Decrypt(&dec_vault_b,&dec_vault_size,enc_vault_b,enc_vault_size,oldPassword)) != AES_OK){
            snprintf(reason,sizeof(reason),"Something when wrong while decrypting a backup vault (AES code = %d)",state);
            LOG_ERROR(reason);
            res = 1;
        }else if((state = AES_GCM_Encrypt(&new_vault_b,&new_vault_size,dec_vault_b,dec_vault_size,newPassword,pbkdf2Iterations)) != AES_OK){
            snprintf(reason,sizeof(reason),"Something when wrong while encrypting a backup vault (AES code = %d)",state);
            LOG_ERROR(reason);
            res = 1;
        }else if(writeVault(new_vault_b,new_vault_size,pathOfVault)){
            LOG_ERROR("Something when wrong while writing an vault");
            res = 1;
        }

        uint8_tToZero(dec_vault_b,dec_vault_size);      // avant free : c'est le contenu en clair
        free(dec_vault_b);
        free(enc_vault_b);
        free(new_vault_b);
        free(pathOfVault);
    }

    bt_deepFree(nbOfBackup,(void**)listOfBackups);
    free(backupsPath);
    return res;
}

int restorBackup(const char* vaultName,const char* date,char* password){
    // 1. Chemin de la sauvegarde. isValidDate refuse aussi un "../"
    if(!isValidDate(date)){
        return 2;
    }
    char* backupPath = NULL;
    if(getBackupsPathFromVaultName(&backupPath,vaultName)){
        LOG_ERROR("Something when wrong while getting the path of backups of a vault");
        return 1;
    }
    if(bt_strcat(&backupPath,"/") || bt_strcat(&backupPath,date) || bt_strcat(&backupPath,".cshield")){
        LOG_ERROR("Something when wrong whine manipulate a string (bt_strcat)");
        free(backupPath);
        return 1;
    }
    if(!isFileOpenable(backupPath)){
        free(backupPath);
        return 2;
    }

    // 2. On lit la sauvegarde
    uint8_t* backup_b = NULL;
    size_t backup_size = 0;
    if(readVault(&backup_b,&backup_size,backupPath)){
        LOG_ERROR("Something when wrong while reading an vault");
        free(backupPath);
        return 1;
    }
    free(backupPath);

    // 3. On vérifie qu'elle s'ouvre AVANT de remplacer le vault
    uint8_t* dec_b = NULL;
    size_t dec_size = 0;
    int state = AES_GCM_Decrypt(&dec_b,&dec_size,backup_b,backup_size,password);
    uint8_tToZero(dec_b,dec_size);
    free(dec_b);
    if(state == AES_ERR_MDP){
        free(backup_b);
        return 3;
    }else if(state != AES_OK){
        char reason[128];
        snprintf(reason,sizeof(reason),"Something when wrong while decrypting a backup vault (AES code = %d)",state);
        LOG_ERROR(reason);
        free(backup_b);
        return 1;
    }

    // 4. On remplace le vault (writeVault garde l'ancien si l'écriture échoue)
    char* vaultPath = NULL;
    if(getVaultPathFromName(&vaultPath,vaultName)){
        LOG_ERROR("Something when wrong while getting the path from a vault");
        free(backup_b);
        return 1;
    }
    int res = 0;
    if(writeVault(backup_b,backup_size,vaultPath)){
        LOG_ERROR("Something when wrong while writing an vault");
        res = 1;
    }

    free(vaultPath);
    free(backup_b);
    return res;
}


int eraseOldBackups(const char* backupsPath,size_t nbOfBackups,char** listOfBackup,size_t targetBackupsSize){
    while(nbOfBackups > targetBackupsSize){
        if(eraseOldestBackup(backupsPath,nbOfBackups,listOfBackup)){
            LOG_ERROR("Something when wrong whine erasing the oldest ");
            return 1;
        }
        nbOfBackups --;
    }
    return 0;
}

int eraseOldestBackup(const char* backupsPath,size_t nbOfBackups,char** listOfBackup){
    size_t oldest = 0;
    for(size_t i = 1;i<nbOfBackups;i++){
        if(bt_strcmp(listOfBackup[oldest],listOfBackup[i]) > 0){
            oldest = i;
        }
    }

    char* pathOfOldest = NULL;
    if(bt_strcpy(&pathOfOldest,backupsPath) || bt_strcat(&pathOfOldest,"/") || bt_strcat(&pathOfOldest,listOfBackup[oldest])){
        LOG_ERROR("Something when wrong whine manipulate a string (bt_strcpy or bt_strcat)");
        free(pathOfOldest);
        return 1;
    }

    if(eraseVault(pathOfOldest) == 1){
        LOG_ERROR("Something when wrong whine erasing an vault (eraseVault)");
        free(pathOfOldest);
        return 1;
    }

    char* tmp = listOfBackup[oldest];
    listOfBackup[oldest] = listOfBackup[nbOfBackups-1];
    listOfBackup[nbOfBackups-1] = tmp;

    free(pathOfOldest);
    return 0;
}

static int isBackup(const char* fileName){
return bt_strlen(fileName) == 18 && bt_strcmp(fileName + 10,".cshield") == 0;
}