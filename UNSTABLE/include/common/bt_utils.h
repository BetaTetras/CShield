#ifndef BT_UTILS_H
#define BT_UTILS_H

#include <stddef.h>
#include <stdint.h>

#include "../CSON/cson.h"

#define VERSION_CSHIELD 0.1

typedef struct{
    int lenght;
    int uppercase;
    int lowercase;
    int digits;
    int symbols;
}GenParameter;

typedef struct {
    char* app;
    char* id;
    char* pwd;
    char* note;
    char** tags;
    size_t nbOfTags;
    char* newAppName;
    char* newIDName;
    int newPassword;
    int tagsMethode;

    int show;
    char** searchedWords;
    size_t nbOfSearchedWord;
    char OpeLogTAGS;
    char OpeLogWORD;

    int history;

    GenParameter genParam;
}CShieldParams;

typedef struct{
    char* app;
    char* id;
    char* pwd;
    char* note;
    char** tags;
    size_t nbOfTags;
    char* created;
    char* updated;
    char* matchingSrc;
    char** password_history;
    char** password_history_dates;
    size_t nbOfOldPassword;
}CShieldEntry;

// Une app pour la liste des apps (bt_boxApps) : aucun secret, juste de quoi la décrire
typedef struct{
    char* app;
    char** ids;             // les ID de l'app, nbOfEntries éléments (NULL si l'app est vide)
    size_t nbOfEntries;
    char* updated;          // date de la dernière modification d'une entrée de l'app (NULL si l'app est vide)
}CShieldAppInfo;

// Fonctions de chaînes partagées par CSON, AES et le CLI.
// Les paramètres const ne sont que lus.

size_t bt_strlen(const char* str);                                   // 0 si str est NULL
int bt_strcmp(const char* str1, const char* str2);                    // <0, 0 ou >0 comme strcmp
int bt_strpbrk(const char* str,const char* list);                    // index du 1er caractère de str présent dans list, -1 sinon
int bt_strchr(char* str,char c);
int bt_strchrxt(const char* str,char c,int x);
int bt_strcpybxy(char** dest, const char* src, size_t x, size_t y);   // copie src[x..y] dans *dest
int bt_strcpy(char** dest, const char* src);                         // copie src dans *dest (malloc/realloc)
int bt_strcat(char** str1,const char* str2);
int bt_strii(char* str,char* part);
int bt_strtoi(const char* str,int* res);                              // 0 si OK, 1 si ce n'est pas un int valide (*res inchangé)

int isOneOfThemEqual(const char* str, size_t nbrOfElement, ...);  // 1 si str vaut l'une des chaînes suivantes
int vaultAreadyCreated(const char* selectedName);
int getConfPath(char** dest);
int getConf(JsonValue* destConf);
int parseVaultName(char** dest,const char* src);
int getCShieldDir(char** pathDest);
double getVersionCShield(void);
int getVaultsPath(char** dest);
int getErrorLogPath(char** dest);
int getActionLoggerPath(char** dest);
int getGenParam(GenParameter* p);                                     // remplit p depuis "generator" de conf.json : 0 si OK, 1 sinon
int getVaultPathFromName(char** destPath,const char* vaultName);
int getSizeFromPath(char* path,size_t* dest);
int getAllVaultNameAndSize(char*** dest,size_t** sizes,size_t* numberOfSize);
// Crée <dossier des vaults>/<nomVault>.cshield contenant un vault vide (JSON en clair : à chiffrer ensuite avec AES_GCM_Encrypt_File).
// Ne remplace jamais un vault existant. Renvoie 0 si créé, 1 en cas d'erreur interne,
// 2 si le nom est invalide (vide, commence par '.', contient / \ : * ? " < > |), 3 si ce vault existe déjà.
int initNewBlankVault(char* nomVault);
int bt_cp1252ToUtf8(char** dest,const char* src);
int convertARGV(char* argv[],size_t argc);
int getValidation(void);
int isFileOpenable(char* path);
int isActionLoggerActivated(void);
int readVault(uint8_t** dest,size_t* size,const char* path);
int writeVault(const uint8_t* src,const size_t size,const char* path);
void bt_multiFree(size_t numberToFree,...);
void bt_multiFreeValue(size_t numberToFree,...);
void bt_deepFree(size_t numberToFree,void** p);
void bt_freeCShieldEntry(CShieldEntry *entry);
void bt_freeCShieldAppInfo(CShieldAppInfo* info);
void nukeString(char* str,size_t size);
void uint8_tToZero(uint8_t* p_uint8_t,size_t size);   // définie dans AES.c (non déclarée dans AES.h upstream)

int bt_fgetss(char** dest);   // saisie masquée : 0 si OK, 1 en cas d'erreur, 2 si vide, 3 si annulée (Ctrl+C)
int bt_pwdGen(char** dest,GenParameter p);

#endif
