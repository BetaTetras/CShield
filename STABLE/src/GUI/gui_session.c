#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#ifdef _WIN32
    #include <direct.h>
#endif

#include "gui_session.h"
#include "bt_OpenSSL_usage.h"
#include "bt_api.h"
#include "bt_log.h"
#include "bt_utils.h"

struct CsSession{
    char* vault;            // nom du vault (copie, UTF-8)
    char* path;             // chemin du fichier, prêt pour fopen (Windows-1252 sous Windows)
    char* pwd;              // mot de passe maître
    JsonValue root;         // contenu déchiffré
    uint8_t* disk;          // dernier contenu chiffré lu ou écrit : pas secret, sert à voir si le fichier a changé
    size_t diskSize;
    char* snapshot;         // copie du JSON avant une modification en plusieurs étapes (NULL s'il n'y en a pas)
};

static void wipeAndFree(char* str){
    if(str != NULL){
        nukeString(str,bt_strlen(str));
        free(str);
    }
}

// Copie de src (NULL si l'allocation échoue)
static char* duplicate(const char* src){
    char* dest = NULL;
    if(bt_strcpy(&dest,src)){
        return NULL;
    }
    return dest;
}

/* ---------- Premier lancement ---------- */

// Crée base/name (0700). finalPath reçoit le chemin en UTF-8 (pour conf.json) si non NULL. 0 si OK (ou déjà là), 1 sinon.
static int createFolder(char** finalPath,const char* base,const char* name){
    // 1. On vérifie les entrées
    char* folder = NULL;
    // Si l'une des actions a échoué
    if(bt_strcpy(&folder,base) || bt_strcat(&folder,"/") || bt_strcat(&folder,name)){
        LOG_ERROR("Something went wrong while creating a path");
        free(folder);
        return 1;
    }
    // 2. On crée le fichier selon l'OS
    #ifdef _WIN32
        int state = _mkdir(folder);
    #else
        int state = mkdir(folder,0700);
    #endif
    // Si erreur : on laisse une trace
    if(state != 0 && errno != EEXIST){
        LOG_ERROR("Impossible to create a folder (mkdir)");
        free(folder);
        return 1;
    }
    // Si Win, alors on transforme le path de Win-1253 en UTF-8 par souci d'uniformité
    #ifdef _WIN32
        if(bt_cp1252ToUtf8(&folder,folder)){
            LOG_ERROR("Conversion of a path to UTF-8 failed (bt_cp1252ToUtf8)");
            free(folder);
            return 1;
        }
    #endif
    // 3. On free le path
    if(finalPath != NULL){
        *finalPath = folder;
    }else{
        free(folder);
    }
    return 0;
}

// Remplace la chaîne de la clé key (une chaîne vide au départ) par value, qui appartient ensuite à conf.
static int setConfString(JsonObject* conf,char* key,char* value){
    size_t index = getIndexFromObjectWithKey(conf,key);
    if(index == (size_t)-1 || conf->listeOfPair[index].value.type != JSON_STRING){
        return 1;
    }
    free(conf->listeOfPair[index].value.value.string);
    conf->listeOfPair[index].value.value.string = value;
    return 0;
}

// Fonction pour set up conf.json s'il n'est pas déjà présent
int cs_setupIfNeeded(void){
    // 1. On récupère le path de la conf
    char* confPath = NULL;
    if(getConfPath(&confPath)){
        LOG_ERROR("Impossible to get the path of conf.json");
        return 1;
    }
    // On vérifie qu'il existe bien -> s'il existe, alors on ne fait rien
    if(isFileOpenable(confPath)){
        free(confPath);
        return 0;
    }

    // 2. On récupère le dossier de l'exe (sans l'exe)
    char* dir = NULL;
    if(getCShieldDir(&dir)){
        LOG_ERROR("Impossible to get the folder of CShield");
        free(confPath);
        return 1;
    }
    // 3. On crée tous les folders (vaults, log et conf)
    char* vaultsPath = NULL;
    char* logPath = NULL;
    if(createFolder(&vaultsPath,dir,"vaults") || createFolder(&logPath,dir,"log") || createFolder(NULL,dir,".config")){
        free(dir);
        free(vaultsPath);
        free(logPath);
        free(confPath);
        return 1;
    }
    free(dir);
    if(bt_strcat(&logPath,"/action.log")){
        LOG_ERROR("Something went wrong during the concatenation of a string (log action)");
        free(vaultsPath);
        free(logPath);
        free(confPath);
        return 1;
    }

    // 4. On set up une conf
    // Même conf.json que setUp de cli.c
    char confJson[] = "{\"version\":" VERSION_CSHIELD_STR ",\"default_vault\":\"\",\"vaults_dir_path\":\"\",\"log_action\":false,\"log_action_path\":\"\",\"pbkdf2_iterations\":600000,\"fancy\":true,\"backups\":5,\"generator\":{\"length\":20,\"uppercase\":true,\"lowercase\":true,\"digits\":true,\"symbols\":true}}";
    JsonValue conf = initCson(confJson);
    if(conf.type != JSON_OBJECT){
        LOG_ERROR("Something went wrong during the initialisation of a JsonValue");
        if(conf.type != JSON_ERROR){
            freeValue(&conf);
        }
        free(vaultsPath);
        free(logPath);
        free(confPath);
        return 1;
    }
    // On ajoute "vaults_dir_path" dans la conf avec le path qu'on a créé
    if(setConfString(conf.value.object,"vaults_dir_path",vaultsPath)){
        free(vaultsPath);
        free(logPath);
        freeValue(&conf);
        free(confPath);
        return 1;
    }
    // On ajoute "log_action_path" dans la conf avec le path qu'on a créé
    if(setConfString(conf.value.object,"log_action_path",logPath)){
        // PAS DE FREE DE vaultsPath -> il appartient à conf maintenant
        free(logPath);
        freeValue(&conf);
        free(confPath);
        return 1;
    }

    // 5. On crée le fichier JSON de conf
    FILE* f = fopen(confPath,"wx");     // jamais par-dessus un conf.json existant
    if(f == NULL){
        LOG_ERROR("Impossible to create conf.json (fopen)");
        freeValue(&conf);
        free(confPath);
        return 1;
    }
    // On met le JSON dans le fichier
    int state = fprintfValue(f,conf);
    if(fclose(f) != 0 || state != 0){
        LOG_ERROR("Something went wrong while writing inside conf.json");
        remove(confPath);
        freeValue(&conf);
        free(confPath);
        return 1;
    }
    freeValue(&conf);
    free(confPath);
    return 0;
}

/* ---------- Session ---------- */

static CsStatus decryptStatus(int aesCode){
    switch(aesCode){
        case AES_OK:          return CS_OK;
        case AES_ERR_MDP:     return CS_ERR_BAD_PASSWORD;
        case AES_ERR_AUTH:
        case AES_ERR_FORMAT:
        case AES_ERR_TAILLE:  return CS_ERR_TAMPERED;
        case AES_ERR_VERSION: return CS_ERR_VERSION;
        default:{
            char reason[64];
            snprintf(reason,sizeof reason,"Decryption failed (AES_GCM_Decrypt returned %d)",aesCode);
            LOG_ERROR(reason);
            return CS_ERR_SYSTEM;
        }
    }
}

CsStatus cs_sessionOpen(const char* vault,const char* password,CsSession** out){
    // 1. On vérifie l'integritée des pointeur
    if(vault == NULL || password == NULL || out == NULL){
        LOG_ERROR("Corrupted pointer (vault, password or out == NULL)");
        return CS_ERR_SYSTEM;
    }
    // Si le mdp entrée est vide -> On return le code erreur CS_ERR_EMPTY_PASSWORD
    *out = NULL;
    if(password[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }

    // On vérifie si le vault existe
    //      -1 = Erreur sys
    //       0 = Le vault n'existe pas 
    int state = vaultAlreadyCreated(vault,NULL);
    if(state == -1){
        return CS_ERR_SYSTEM;
    }else if(state == 0){
        return CS_ERR_NOT_FOUND;
    }

    // 2. On crée la structure de session
    CsSession* s = calloc(1,sizeof(CsSession));
    if(s == NULL){
        LOG_ERROR("Memory allocation failed (calloc)");
        return CS_ERR_SYSTEM;
    }
    // On remplis la structure 
    newJsonNull(&s->root);          // On set a NULL le root du vault déchifrée
    s->vault = duplicate(vault);    // On copy le nom du vault
    s->pwd = duplicate(password);   // On copy le mdp du vault
    // Si il y'a une erreur dans la copy des valeur alors erreur Sys
    if(s->vault == NULL || s->pwd == NULL || getVaultPathFromName(&s->path,vault)){
        LOG_ERROR("Something went wrong while preparing the session");
        cs_sessionClose(s);
        return CS_ERR_SYSTEM;
    }

    // 3. On lit le vault
    state = readVault(&s->disk,&s->diskSize,s->path);
    if(state != 0){
        cs_sessionClose(s);
        if(state == 2){
            return CS_ERR_TOO_BIG;
        }
        return CS_ERR_SYSTEM;
    }

    // 4. On décrypte le vault
    uint8_t* decrypted = NULL;
    size_t decryptedSize = 0;
    CsStatus status = decryptStatus(AES_GCM_Decrypt(&decrypted,&decryptedSize,s->disk,s->diskSize,s->pwd));
    if(status != CS_OK){
        if(status == CS_ERR_BAD_PASSWORD){
            bt_logAction(ACTION_WRONG_PWD,vault,1);
        }
        cs_sessionClose(s);
        return status;
    }

    // 5. On mes les json décryptée dans root 
    // AES_GCM_Decrypt ajoute un '\0' (decryptedSize + 1 octets). initCson ne garde aucun pointeur dans le texte.
    s->root = initCson((char*)decrypted);
    uint8_tToZero(decrypted,decryptedSize + 1);
    free(decrypted);
    // Si il y'a une erreur on retourne CS_ERR_TAMPERED
    if(s->root.type == JSON_ERROR){
        newJsonNull(&s->root);      // message constant : rien à libérer
        cs_sessionClose(s);
        return CS_ERR_TAMPERED;
    }

    // On vérifie si la version du vault correspond a la version de CShield (Si Version vault > Version CShield alors CS_ERR_VERSION)
    state = isSupportedVersion(&s->root);
    if(state != 0){
        cs_sessionClose(s);
        if(state == API_NEWER_VAULT){
            return CS_ERR_VERSION;
        }
        return CS_ERR_TAMPERED;
    }

    // 6. On vérifie l'integritée du fichier décryptée 
    CShieldIntegrityRes res = {0};
    state = checkIntegrity(&s->root,&res);
    if(state != 0){
        if(state == 2){
            if(res.integrityErrorMsg != NULL){
                LOG_ERROR(res.integrityErrorMsg);
            }else{
                LOG_ERROR("Vault altered (checkIntegrity)");
            }
        }
        cs_sessionClose(s);
        if(state == 2){
            return CS_ERR_TAMPERED;
        }
        return CS_ERR_SYSTEM;
    }

    *out = s;
    return CS_OK;
}

JsonValue* cs_sessionRoot(CsSession* s){
    if(s == NULL){
        return NULL;
    }
    return &s->root;
}

const char* cs_sessionVault(const CsSession* s){
    if(s == NULL){
        return NULL;
    }
    return s->vault;
}

int cs_sessionCheckPassword(const CsSession* s,const char* password){
    if(s == NULL || s->pwd == NULL || password == NULL){
        return 0;
    }
    size_t a = bt_strlen(s->pwd);
    size_t b = bt_strlen(password);
    // Toujours le même nombre de tours (la longueur du mot de passe maître) : le temps ne dit pas où ça diffère
    unsigned char diff = (unsigned char)(a != b);
    for(size_t i=0;i<a;i++){
        unsigned char c = 0;
        if(i < b){
            c = (unsigned char)password[i];
        }
        diff |= (unsigned char)((unsigned char)s->pwd[i] ^ c);
    }
    return diff == 0;
}

// Le fichier est-il toujours celui que la session a lu ou écrit en dernier ?
static CsStatus checkDiskUnchanged(const CsSession* s){
    uint8_t* current = NULL;
    size_t currentSize = 0;
    int state = readVault(&current,&currentSize,s->path);
    if(state != 0){
        free(current);
        // Fichier supprimé ou renommé pendant la session : c'est un conflit, pas une erreur interne
        if(isFileOpenable(s->path)){
            return CS_ERR_SYSTEM;
        }
        return CS_ERR_CONFLICT;
    }
    int same = currentSize == s->diskSize && memcmp(current,s->disk,currentSize) == 0;
    free(current);      // chiffré : pas besoin de l'effacer
    if(same){
        return CS_OK;
    }
    return CS_ERR_CONFLICT;
}

CsStatus cs_sessionSave(CsSession* s,int pbkdf2Iterations){
    if(s == NULL){
        LOG_ERROR("Corrupted pointer (s == NULL)");
        return CS_ERR_SYSTEM;
    }
    CsStatus status = checkDiskUnchanged(s);
    if(status != CS_OK){
        return status;
    }
    if(setVaultVersion(&s->root)){
        return CS_ERR_SYSTEM;
    }

    char* json = NULL;
    if(sprintfValue(&json,s->root)){
        LOG_ERROR("An error occurred while converting a JsonValue to a string");
        return CS_ERR_SYSTEM;
    }
    size_t jsonSize = bt_strlen(json);
    uint8_t* encrypted = NULL;
    size_t encryptedSize = 0;
    int state = AES_GCM_Encrypt(&encrypted,&encryptedSize,(uint8_t*)json,jsonSize,s->pwd,pbkdf2Iterations);
    nukeString(json,jsonSize);
    free(json);
    if(state != AES_OK){
        LOG_ERROR("Encryption of the vault failed (AES_GCM_Encrypt)");
        free(encrypted);
        return CS_ERR_SYSTEM;
    }

    if(writeVault(encrypted,encryptedSize,s->path)){
        free(encrypted);
        return CS_ERR_SYSTEM;
    }
    free(s->disk);
    s->disk = encrypted;
    s->diskSize = encryptedSize;
    return CS_OK;
}

CsStatus cs_sessionChangePassword(CsSession* s,const char* newPassword,int pbkdf2Iterations,int* backupsFailed){
    if(backupsFailed != NULL){
        *backupsFailed = 0;
    }
    if(s == NULL || newPassword == NULL){
        LOG_ERROR("Corrupted pointer (s or newPassword == NULL)");
        return CS_ERR_SYSTEM;
    }
    if(newPassword[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }
    char* copy = duplicate(newPassword);
    if(copy == NULL){
        LOG_ERROR("Memory allocation failed (duplicate)");
        return CS_ERR_SYSTEM;
    }
    char* old = s->pwd;
    s->pwd = copy;
    CsStatus status = cs_sessionSave(s,pbkdf2Iterations);
    if(status != CS_OK){
        wipeAndFree(s->pwd);
        s->pwd = old;
        return status;
    }
    bt_logAction(ACTION_VAULT_PWD,s->vault,1);

    // Le vault est changé : ses sauvegardes suivent, il faut encore l'ancien mot de passe pour les ouvrir
    if(changePasswordBackups(s->vault,old,s->pwd,pbkdf2Iterations) && backupsFailed != NULL){
        *backupsFailed = 1;
    }
    wipeAndFree(old);
    return CS_OK;
}

CsStatus cs_sessionSnapshot(CsSession* s){
    if(s == NULL){
        LOG_ERROR("Corrupted pointer (s == NULL)");
        return CS_ERR_SYSTEM;
    }
    cs_sessionDropSnapshot(s);
    if(sprintfValue(&s->snapshot,s->root)){
        LOG_ERROR("An error occurred while converting a JsonValue to a string (snapshot)");
        s->snapshot = NULL;
        return CS_ERR_SYSTEM;
    }
    return CS_OK;
}

CsStatus cs_sessionRollback(CsSession* s){
    if(s == NULL || s->snapshot == NULL){
        LOG_ERROR("No snapshot to restore");
        return CS_ERR_SYSTEM;
    }
    JsonValue restored = initCson(s->snapshot);
    cs_sessionDropSnapshot(s);
    if(restored.type == JSON_ERROR){
        LOG_ERROR("Impossible to restore the snapshot (initCson)");
        return CS_ERR_SYSTEM;
    }
    freeValue(&s->root);
    s->root = restored;
    return CS_OK;
}

void cs_sessionDropSnapshot(CsSession* s){
    if(s != NULL){
        wipeAndFree(s->snapshot);
        s->snapshot = NULL;
    }
}

void cs_sessionClose(CsSession* s){
    if(s == NULL){
        return;
    }
    wipeAndFree(s->pwd);
    cs_sessionDropSnapshot(s);
    freeValue(&s->root);         // freeValue efface les chaînes avant de les libérer
    free(s->disk);
    free(s->vault);
    free(s->path);
    free(s);
}

/* ---------- Création ---------- */

CsStatus cs_vaultCreate(const char* name,const char* password,int pbkdf2Iterations){
    if(name == NULL || password == NULL){
        LOG_ERROR("Corrupted pointer (name or password == NULL)");
        return CS_ERR_SYSTEM;
    }
    if(password[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }
    if(!isValidVaultName(name)){
        return CS_ERR_INVALID_NAME;
    }
    int state = vaultAlreadyCreated(name,NULL);
    if(state == -1){
        return CS_ERR_SYSTEM;
    }else if(state == 1){
        return CS_ERR_EXISTS;
    }

    char* nameCopy = duplicate(name);
    char* pwdCopy = duplicate(password);
    char* path = NULL;
    if(nameCopy == NULL || pwdCopy == NULL){
        LOG_ERROR("Memory allocation failed (duplicate)");
        free(nameCopy);
        wipeAndFree(pwdCopy);
        return CS_ERR_SYSTEM;
    }

    CsStatus status = CS_OK;
    state = getVaultPathFromName(&path,name);   // le chemin d'abord
    if(state == 0){
        state = initNewBlankVault(nameCopy);
    }
    if(state == 2){
        status = CS_ERR_INVALID_NAME;
    }else if(state == 3){
        status = CS_ERR_EXISTS;
    }else if(state != 0){
        status = CS_ERR_SYSTEM;
    }else if(AES_GCM_Encrypt_File(path,pwdCopy,pbkdf2Iterations) != AES_OK){
        LOG_ERROR("Encryption of the new vault failed (AES_GCM_Encrypt_File)");
        remove(path);       // vault vide en clair : aucun secret dedans
        status = CS_ERR_SYSTEM;
    }else{
        bt_logAction(ACTION_VAULT_CREATED,name,0);
    }

    wipeAndFree(pwdCopy);
    free(nameCopy);
    free(path);
    return status;
}


/* ---------- Gestion des vaults (decrypt, encrypt, remove, rename, copy de cli.c) ---------- */

void cs_jsonProblemClear(CsJsonProblem* problem){
    if(problem == NULL){
        return;
    }
    free(problem->message);
    free(problem->app);
    free(problem->id);
    free(problem->field);
    *problem = (CsJsonProblem){0};
}

// Copie de src, ou NULL si src est NULL (ou si l'allocation échoue)
static char* duplicateOrNull(const char* src){
    if(src == NULL){
        return NULL;
    }
    return duplicate(src);
}

// Chemin "pour fopen" -> UTF-8 (affichage, journal). À libérer. NULL en cas d'erreur.
static char* displayPath(const char* path){
    char* dest = NULL;
    #ifdef _WIN32
        int state = bt_cp1252ToUtf8(&dest,path);
    #else
        int state = bt_strcpy(&dest,path);
    #endif
    if(state){
        free(dest);
        return NULL;
    }
    return dest;
}

// Lit et déchiffre le fichier du vault en mémoire, comme openVault de cli.c (mauvais mot de passe : '@' dans le journal).
// *path : chemin du vault (fopen). *plain : JSON en clair, plainSize + 1 octets. L'appelant efface *plain et libère les deux.
static CsStatus decryptVaultFile(const char* vault,const char* password,char** path,uint8_t** plain,size_t* plainSize){
    *path = NULL;
    *plain = NULL;
    *plainSize = 0;
    if(password == NULL || password[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }
    if(getVaultPathFromName(path,vault)){
        return CS_ERR_SYSTEM;
    }
    uint8_t* encrypted = NULL;
    size_t encryptedSize = 0;
    int state = readVault(&encrypted,&encryptedSize,*path);
    if(state != 0){
        free(*path);
        *path = NULL;
        if(state == 2){
            return CS_ERR_TOO_BIG;
        }
        return CS_ERR_SYSTEM;
    }
    char* pwd = duplicate(password);         // AES_GCM_Decrypt prend un char* : copie, effacée juste après
    if(pwd == NULL){
        LOG_ERROR("Memory allocation failed (duplicate)");
        free(encrypted);
        free(*path);
        *path = NULL;
        return CS_ERR_SYSTEM;
    }
    CsStatus status = decryptStatus(AES_GCM_Decrypt(plain,plainSize,encrypted,encryptedSize,pwd));
    wipeAndFree(pwd);
    free(encrypted);        // contenu chiffré : pas secret
    if(status != CS_OK){
        if(status == CS_ERR_BAD_PASSWORD){
            bt_logAction(ACTION_WRONG_PWD,vault,1);
        }
        free(*path);
        *path = NULL;
        *plain = NULL;
        *plainSize = 0;
        return status;
    }
    return CS_OK;
}

// Le vault existe-t-il ? CS_OK s'il existe, CS_ERR_NOT_FOUND sinon (nom invalide compris), CS_ERR_SYSTEM.
static CsStatus existingVault(const char* vault){
    if(vault == NULL || !isValidVaultName(vault)){
        return CS_ERR_NOT_FOUND;
    }
    int state = vaultAlreadyCreated(vault,NULL);
    if(state == -1){
        return CS_ERR_SYSTEM;
    }
    if(state == 1){
        return CS_OK;
    }
    return CS_ERR_NOT_FOUND;
}

// Le nom est-il libre pour un nouveau vault ? CS_OK, CS_ERR_INVALID_NAME, CS_ERR_EXISTS, CS_ERR_SYSTEM.
static CsStatus freeVaultName(const char* vault){
    if(vault == NULL || !isValidVaultName(vault)){
        return CS_ERR_INVALID_NAME;
    }
    int state = vaultAlreadyCreated(vault,NULL);
    if(state == -1){
        return CS_ERR_SYSTEM;
    }
    if(state == 1){
        return CS_ERR_EXISTS;
    }
    return CS_OK;
}

// 1 si vault est le vault par défaut, 0 sinon, -1 erreur
static int isDefaultVault(const char* vault){
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault)){
        return -1;
    }
    int isDefault = defaultVault != NULL && bt_strcmp(defaultVault,vault) == 0;
    free(defaultVault);
    return isDefault;
}

CsStatus cs_vaultExport(const char* vault,const char* password,char** jsonPath){
    if(jsonPath == NULL){
        LOG_ERROR("Corrupted pointer (jsonPath == NULL)");
        return CS_ERR_SYSTEM;
    }
    *jsonPath = NULL;
    CsStatus status = existingVault(vault);
    if(status != CS_OK){
        return status;
    }

    // Chemin du .json d'abord : s'il existe déjà, on s'arrête sans vérifier le mot de passe
    char* pathJson = NULL;
    if(getVaultPathFromName(&pathJson,vault)){
        return CS_ERR_SYSTEM;
    }
    pathJson[bt_strlen(pathJson) - 8] = '\0';                   // retire ".cshield" (8 caractères)
    if(bt_strcat(&pathJson,".json")){
        LOG_ERROR("Something went wrong during the concatenation of a string (.json)");    // bt_strcat n'écrit rien
        free(pathJson);
        return CS_ERR_SYSTEM;
    }
    *jsonPath = displayPath(pathJson);
    if(*jsonPath == NULL){
        LOG_ERROR("Impossible to convert the JSON path for display (displayPath)");
        free(pathJson);
        return CS_ERR_SYSTEM;
    }
    if(isFileOpenable(pathJson)){
        free(pathJson);
        return CS_ERR_EXISTS;
    }

    char* vaultPath = NULL;
    uint8_t* plain = NULL;
    size_t plainSize = 0;
    status = decryptVaultFile(vault,password,&vaultPath,&plain,&plainSize);
    free(vaultPath);
    if(status != CS_OK){
        free(pathJson);
        return status;
    }
    int state = writeVault(plain,plainSize,pathJson);
    uint8_tToZero(plain,plainSize + 1);
    free(plain);
    free(pathJson);
    if(state){
        return CS_ERR_SYSTEM;
    }
    bt_logVaultAction(ACTION_DECRYPT,vault,*jsonPath);
    return CS_OK;
}

// Chemin UTF-8 -> chemin pour fopen. CS_ERR_BAD_PATH si un caractère n'existe pas en Windows-1252.
static CsStatus diskPath(char** dest,const char* path){
    *dest = NULL;
    #ifdef _WIN32
        int state = bt_utf8ToCp1252(dest,path);
    #else
        int state = bt_strcpy(dest,path);
    #endif
    if(state){
        free(*dest);
        *dest = NULL;
        if(state == 2){
            return CS_ERR_BAD_PATH;
        }
        return CS_ERR_SYSTEM;
    }
    return CS_OK;
}

CsStatus cs_vaultImport(const char* jsonPath,const char* vault,const char* password,int replace,int pbkdf2Iterations,
                        int* replaced,CsJsonProblem* problem){
    if(replaced != NULL){
        *replaced = 0;
    }
    if(jsonPath == NULL || jsonPath[0] == '\0'){
        return CS_ERR_BAD_PATH;
    }
    if(vault == NULL || !isValidVaultName(vault)){
        return CS_ERR_INVALID_NAME;
    }
    int alreadyExisting = vaultAlreadyCreated(vault,NULL);
    if(alreadyExisting == -1){
        return CS_ERR_SYSTEM;
    }else if(alreadyExisting == 1 && !replace){
        return CS_ERR_EXISTS;
    }
    if(password == NULL || password[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }

    char* vaultPath = NULL;
    if(getVaultPathFromName(&vaultPath,vault)){
        return CS_ERR_SYSTEM;
    }
    char* jsonOnDisk = NULL;
    CsStatus status = diskPath(&jsonOnDisk,jsonPath);
    if(status != CS_OK){
        free(vaultPath);
        return status;
    }
    if(!isFileOpenable(jsonOnDisk)){
        free(jsonOnDisk);
        free(vaultPath);
        return CS_ERR_BAD_PATH;
    }

    // Le JSON doit avoir la structure d'un vault
    JsonValue json = initCsonFromFile(jsonOnDisk);
    CShieldIntegrityRes res = {0};
    int state = checkIntegrity(&json,&res);
    if(state == 2 && problem != NULL){      // res pointe dans json : copier avant freeValue
        problem->message = duplicateOrNull(res.integrityErrorMsg);
        problem->app = duplicateOrNull(res.appConcerned);
        problem->id = duplicateOrNull(res.idConcerned);
        problem->field = duplicateOrNull(res.fieldConcerned);
    }
    freeValue(&json);
    if(state){
        free(jsonOnDisk);
        free(vaultPath);
        if(state == 2){
            return CS_ERR_INVALID_JSON;
        }
        return CS_ERR_SYSTEM;
    }

    // Lecture du JSON, chiffrement, écriture du vault
    uint8_t* plain = NULL;
    size_t plainSize = 0;
    state = readVault(&plain,&plainSize,jsonOnDisk);
    free(jsonOnDisk);
    if(state != 0){
        free(vaultPath);
        if(state == 2){
            return CS_ERR_TOO_BIG;
        }
        return CS_ERR_SYSTEM;
    }
    uint8_t* encrypted = NULL;
    size_t encryptedSize = 0;
    char* pwd = duplicate(password);         // AES_GCM_Encrypt prend un char* : copie, effacée juste après
    if(pwd == NULL){
        state = AES_ERR_MEMOIRE;
    }else{
        state = AES_GCM_Encrypt(&encrypted,&encryptedSize,plain,plainSize,pwd,pbkdf2Iterations);
    }
    wipeAndFree(pwd);
    uint8_tToZero(plain,plainSize);
    free(plain);
    if(state != AES_OK){
        char reason[64];
        snprintf(reason,sizeof reason,"Encryption of the imported vault failed (AES_GCM_Encrypt returned %d)",state);
        LOG_ERROR(reason);
        free(encrypted);
        free(vaultPath);
        return CS_ERR_SYSTEM;
    }
    state = writeVault(encrypted,encryptedSize,vaultPath);
    free(encrypted);
    free(vaultPath);
    if(state){
        return CS_ERR_SYSTEM;
    }
    if(alreadyExisting == 1){
        bt_logVaultAction(ACTION_ENCRYPT_REPLACE,vault,jsonPath);
    }else{
        bt_logVaultAction(ACTION_ENCRYPT,vault,jsonPath);
    }
    if(replaced != NULL){
        *replaced = alreadyExisting == 1;
    }
    return CS_OK;
}

int cs_eraseJsonFile(const char* jsonPath){
    char* onDisk = NULL;
    if(jsonPath == NULL || diskPath(&onDisk,jsonPath) != CS_OK){
        return 1;
    }
    int state = eraseVault(onDisk);
    free(onDisk);
    return state;
}

CsStatus cs_vaultRemove(const char* vault,const char* password,const char* newDefault,int* notOverwritten,int* backupsFailed){
    if(notOverwritten != NULL){
        *notOverwritten = 0;
    }
    if(backupsFailed != NULL){
        *backupsFailed = 0;
    }
    CsStatus status = existingVault(vault);
    if(status != CS_OK){
        return status;
    }
    int isDefault = isDefaultVault(vault);
    if(isDefault == -1){
        return CS_ERR_SYSTEM;
    }

    // Mot de passe vérifié EN MÉMOIRE : rien n'est jamais écrit en clair sur le disque
    char* vaultPath = NULL;
    uint8_t* plain = NULL;
    size_t plainSize = 0;
    status = decryptVaultFile(vault,password,&vaultPath,&plain,&plainSize);
    if(plain != NULL){
        uint8_tToZero(plain,plainSize + 1);
        free(plain);
    }
    if(status != CS_OK){
        free(vaultPath);
        return status;
    }

    // Nouveau vault par défaut vérifié AVANT d'effacer, appliqué seulement APRÈS un effacement réussi
    const char* nextDefault = "";
    if(newDefault != NULL){
        nextDefault = newDefault;
    }
    if(isDefault && nextDefault[0] != '\0'){
        if(bt_strcmp(nextDefault,vault) == 0 || existingVault(nextDefault) != CS_OK){
            free(vaultPath);
            return CS_ERR_NOT_FOUND;
        }
    }

    int state = eraseVault(vaultPath);
    free(vaultPath);
    if(state == 1){
        return CS_ERR_SYSTEM;
    }
    if(state == 2 && notOverwritten != NULL){
        *notOverwritten = 1;
    }
    bt_logVaultAction(ACTION_REMOVE,vault,NULL);

    if(eraseAllBackups(vault) && backupsFailed != NULL){
        *backupsFailed = 1;
    }

    if(isDefault){
        char* copy = duplicate(nextDefault);
        if(copy == NULL){
            LOG_ERROR("Memory allocation failed (duplicate)");
        }
        if(copy == NULL){
            state = 1;
        }else{
            state = setDefaultVault(copy);
        }
        free(copy);
        if(state){
            return CS_ERR_SYSTEM;
        }
    }
    return CS_OK;
}

CsStatus cs_vaultRename(const char* oldName,const char* newName,int* backupsFailed){
    if(backupsFailed != NULL){
        *backupsFailed = 0;
    }
    CsStatus status = existingVault(oldName);
    if(status != CS_OK){
        return status;
    }
    status = freeVaultName(newName);
    if(status != CS_OK){
        return status;
    }
    int isDefault = isDefaultVault(oldName);
    if(isDefault == -1){
        return CS_ERR_SYSTEM;
    }
    if(renameVault(oldName,newName)){
        return CS_ERR_SYSTEM;
    }
    bt_logVaultAction(ACTION_RENAME,oldName,newName);

    if(renameBackups(oldName,newName) && backupsFailed != NULL){
        *backupsFailed = 1;
    }

    // Seulement maintenant que le fichier est renommé : sinon la conf pointerait vers un vault absent
    if(isDefault){
        char* copy = duplicate(newName);
        if(copy == NULL){
            LOG_ERROR("Memory allocation failed (duplicate)");
        }
        int state;
        if(copy == NULL){
            state = 1;
        }else{
            state = setDefaultVault(copy);
        }
        free(copy);
        if(state){
            return CS_ERR_SYSTEM;
        }
    }
    return CS_OK;
}

CsStatus cs_vaultCopy(const char* vault,const char* newName){
    CsStatus status = existingVault(vault);
    if(status != CS_OK){
        return status;
    }
    status = freeVaultName(newName);
    if(status != CS_OK){
        return status;
    }
    if(copyVault(vault,newName)){        // writeVault écrase : l'absence de newName vient d'être vérifiée
        return CS_ERR_SYSTEM;
    }
    bt_logVaultAction(ACTION_COPY,vault,newName);
    return CS_OK;
}

CsStatus cs_vaultRestore(const char* vault,const char* date,const char* password){
    if(vault == NULL || date == NULL || password == NULL){
        LOG_ERROR("Corrupted pointer (vault, date or password == NULL)");
        return CS_ERR_SYSTEM;
    }
    if(!isValidVaultName(vault)){
        return CS_ERR_INVALID_NAME;
    }
    if(password[0] == '\0'){
        return CS_ERR_EMPTY_PASSWORD;
    }

    char* pwd = duplicate(password);         // restorBackup prend un char* : copie, effacée juste après
    if(pwd == NULL){
        LOG_ERROR("Memory allocation failed (duplicate)");
        return CS_ERR_SYSTEM;
    }
    int state = restorBackup(vault,date,pwd);
    wipeAndFree(pwd);

    if(state == 2){
        return CS_ERR_NOT_FOUND;
    }
    if(state == 3){
        bt_logAction(ACTION_WRONG_PWD,vault,1);
        return CS_ERR_BAD_PASSWORD;
    }
    if(state != 0){
        return CS_ERR_SYSTEM;
    }
    return CS_OK;
}

/* ---------- Chemins de conf.json ---------- */

// Forme du chemin (isValidPath) : CS_OK, ou CS_ERR_BAD_PATH avec *problem
static CsStatus checkPathShape(const char* path,int* problem){
    int state = isValidPath(path);
    if(state == 1){
        LOG_ERROR("Corrupted pointer (path == NULL)");
        return CS_ERR_SYSTEM;
    }
    if(state != 0){
        if(problem != NULL){
            *problem = state;
        }
        return CS_ERR_BAD_PATH;
    }
    return CS_OK;
}

// Remplace un champ texte de conf.json (*field pointe dans conf) et réécrit le fichier
static CsStatus writeConfString(char** field,CShieldConf* conf,const char* value){
    char* copy = duplicate(value);
    if(copy == NULL){
        LOG_ERROR("Memory allocation failed (duplicate)");
        return CS_ERR_SYSTEM;
    }
    free(*field);
    *field = copy;
    if(setUpNewConf(*conf)){
        return CS_ERR_SYSTEM;
    }
    return CS_OK;
}

CsStatus cs_confSetVaultsFolder(const char* folder,int* problem,int* defaultMissing){
    if(defaultMissing != NULL){
        *defaultMissing = 0;
    }
    CsStatus status = checkPathShape(folder,problem);
    if(status != CS_OK){
        return status;
    }
    if(isValidFolder(folder)){
        if(problem != NULL){
            *problem = 6;
        }
        return CS_ERR_BAD_PATH;
    }
    CShieldConf conf;
    if(readConfStruct(&conf)){
        return CS_ERR_SYSTEM;
    }
    // Le vault par défaut est cherché dans le NOUVEAU dossier : simple avertissement s'il n'y est pas (comme la CLI)
    if(conf.default_vault != NULL && conf.default_vault[0] != '\0'){
        int state = vaultAlreadyCreated(conf.default_vault,folder);
        if(state == -1){
            bt_freeCShieldConf(&conf);
            return CS_ERR_SYSTEM;
        }
        if(state == 0 && defaultMissing != NULL){
            *defaultMissing = 1;
        }
    }
    status = writeConfString(&conf.vaults_dir_path,&conf,folder);
    bt_freeCShieldConf(&conf);
    return status;
}

CsStatus cs_confSetActionLogFile(const char* file,int* problem){
    CsStatus status = checkPathShape(file,problem);
    if(status != CS_OK){
        return status;
    }
    if(isValidFile(file)){
        if(problem != NULL){
            *problem = 6;
        }
        return CS_ERR_BAD_PATH;
    }
    CShieldConf conf;
    if(readConfStruct(&conf)){
        return CS_ERR_SYSTEM;
    }
    status = writeConfString(&conf.log_action_path,&conf,file);
    bt_freeCShieldConf(&conf);
    return status;
}
