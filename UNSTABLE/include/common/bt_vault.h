#ifndef BT_VAULT_H
#define BT_VAULT_H

#include <stddef.h>
#include <stdint.h>

#include "cson.h"
#include "bt_types.h"

// Crée <dossier des vaults>/<nomVault>.cshield contenant un vault vide (JSON en clair : à chiffrer ensuite avec AES_GCM_Encrypt_File).
// Ne remplace jamais un vault existant. Renvoie 0 si créé, 1 en cas d'erreur interne,
// 2 si le nom est invalide (vide, commence par '.', contient / \ : * ? " < > |), 3 si ce vault existe déjà.
int initNewBlankVault(char* nomVault);
int vaultAreadyCreated(const char* selectedName);
int getVaultPathFromName(char** destPath,const char* vaultName);
int parseVaultName(char** dest,const char* src);
int readVault(uint8_t** dest,size_t* size,const char* path);
int writeVault(const uint8_t* src,const size_t size,const char* path);
int getAllVaultNameAndSize(char*** dest,size_t** sizes,size_t* numberOfSize);
int getSizeFromPath(char* path,size_t* dest);
// Écrase le fichier par des zéros puis le supprime. 0 OK, 1 fichier toujours présent, 2 supprimé sans écrasement complet
int eraseVault(const char* path);
// Renomme le vault oldName en newName (noms sans .cshield). 0 OK, 1 erreur (écrite dans error.log).
// Sous Windows, refuse d'écraser un vault existant ; sous Linux rename écrase : vérifier avant avec vaultAreadyCreated.
int renameVault(const char* oldName,const char* newName);
// Copie le vault srcVaultName en destVaultName (noms sans .cshield) : contenu chiffré tel quel, même mot de passe.
// 0 OK, 1 erreur (écrite dans error.log). writeVault écrase : vérifier avant que destVaultName n'existe pas.
int copyVault(const char* srcVaultName,const char* destVaultName);
int isFileOpenable(char* path);

// Vérifie qu'un JSON a bien la structure d'un vault. Renvoie 0 si OK, 1 en cas d'erreur interne, 2 si le JSON est invalide (res dit où et pourquoi).
// res pointe dans target : l'afficher AVANT freeValue, et ne rien libérer dedans.
int checkIntegrity(JsonValue* target,CShieldIntegrityRes* res);

#endif
