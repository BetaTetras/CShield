#ifndef BT_VAULT_H
#define BT_VAULT_H

#include <stddef.h>
#include <stdint.h>

#include "bt_yyJSON_usage.h"
#include "bt_types.h"

// Crée <dossier des vaults>/<vaultName>.cshield contenant un vault vide (JSON en clair : à chiffrer ensuite avec AES_GCM_Encrypt_File).
// Ne remplace jamais un vault existant. Renvoie 0 si créé, 1 en cas d'erreur interne,
// 2 si le nom est invalide (voir isValidVaultName), 3 si ce vault existe déjà.
int initNewBlankVault(char* vaultName);
// Forme d'un nom de vault (sans .cshield), pas son existence. 1 si valide, 0 si NULL, vide, commence par '.' ou '-',
// ou contient / \ : * ? " < > | (caractère de chemin, ou interdit dans un nom de fichier sous Windows).
int isValidVaultName(const char* name);
// Cherche le vault selectedName (sans .cshield) dans le dossier path (NULL = vaults_dir_path de conf.json), tous deux en UTF-8.
// 1 s'il existe, 0 sinon, -1 erreur (dossier inaccessible ou erreur système, écrite dans error.log).
int vaultAlreadyCreated(const char* selectedName,const char* path);
// vaultName en UTF-8. destPath est prêt pour fopen : en Windows-1252 sous Windows (bt_cp1252ToUtf8 avant de l'afficher).
int getVaultPathFromName(char** destPath,const char* vaultName);
int parseVaultName(char** dest,const char* src);
int readVault(uint8_t** dest,size_t* size,const char* path);
int writeVault(const uint8_t* src,const size_t size,const char* path);
// 0 si les deux fichiers sont identiques, 1 s'ils sont différents, -1 en cas d'erreur (écrite dans error.log).
// Compare les fichiers chiffrés : un vault réenregistré est différent, même si son contenu n'a pas changé.
int compareVault(const char* vaultPath1,const char* vaultPath2);
int getAllVaultNameAndSize(char*** dest,size_t** sizes,size_t* numberOfSize);
int getSizeFromPath(char* path,size_t* dest);
// Écrase le fichier par des zéros puis le supprime. 0 OK, 1 fichier toujours présent, 2 supprimé sans écrasement complet
int eraseVault(const char* path);
// Renomme le vault oldName en newName (noms sans .cshield). 0 OK, 1 erreur (écrite dans error.log).
// Sous Windows, refuse d'écraser un vault existant ; sous Linux rename écrase : vérifier avant avec vaultAlreadyCreated.
int renameVault(const char* oldName,const char* newName);
// Copie le vault srcVaultName en destVaultName (noms sans .cshield) : contenu chiffré tel quel, même mot de passe.
// 0 OK, 1 erreur (écrite dans error.log). writeVault écrase : vérifier avant que destVaultName n'existe pas.
int copyVault(const char* srcVaultName,const char* destVaultName);
int isFileOpenable(char* path);

// Vérifie qu'un JSON a bien la structure d'un vault. Renvoie 0 si OK, 1 en cas d'erreur interne, 2 si le JSON est invalide (res dit où et pourquoi).
// res pointe dans target : l'afficher AVANT freeValue, et ne rien libérer dedans.
int checkIntegrity(JsonValue* target,CShieldIntegrityRes* res);

#endif
