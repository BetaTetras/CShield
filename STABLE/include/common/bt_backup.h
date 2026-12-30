#ifndef BT_BACKUP_H
#define BT_BACKUP_H

#include <stddef.h>

// Sauvegardes d'un vault : des copies chiffrées, une par jour au plus, dans <dossier des vaults>/.backups/<vault>/AAAA-MM-JJ.cshield.
// Une copie s'ouvre avec le mot de passe du vault. Les noms de vault sont toujours en UTF-8, sans .cshield.
// Rien n'est affiché ici : la raison d'une erreur est écrite dans error.log, le message est à la charge de l'appelant (CLI ou GUI).

// Copie vault dans ses sauvegardes, puis efface les plus anciennes pour n'en garder que "backups" (conf.json).
// Ne fait rien si "backups" vaut 0 ou s'il y a déjà une copie aujourd'hui, ou si le vault n'a pas changé depuis la dernière.
// À appeler après une ouverture réussie, avant de modifier le vault.
// 0 si OK, 1 en cas d'erreur (écrite dans error.log).
int createBackup(const char* vault);

// Dossier des sauvegardes de vaultName, prêt pour le disque : Windows-1252 sous Windows. *dest est à libérer.
// 0 si OK (le dossier peut ne pas exister), 1 en cas d'erreur (écrite dans error.log).
int getBackupsPathFromVaultName(char** dest,const char* vaultName);

// Noms des sauvegardes d'un dossier ("2026-12-30.cshield"), de la plus récente à la plus ancienne. À libérer avec bt_deepFree.
// 0 si OK (dossier absent : *nbOfBackups = 0), 1 en cas d'erreur (écrite dans error.log).
// sizes : reçoit la taille de chaque sauvegarde en octets (à libérer avec free), ou NULL si on n'en a pas besoin.
int getAllBackupsFromVault(const char* backupsPath,char*** listOfBackup,size_t** sizes,size_t* nbOfBackups);

// Efface toutes les sauvegardes de vault, puis son dossier s'il est vide. Les autres fichiers sont gardés.
// 0 si OK (même s'il n'y en avait aucune), 1 si une sauvegarde n'a pas pu être effacée (raison dans error.log).
int eraseAllBackups(const char* vault);

// Renomme le dossier des sauvegardes quand le vault change de nom.
// 0 si OK (même s'il n'y en avait aucune), 1 en cas d'erreur : les sauvegardes restent à l'ancien nom (raison dans error.log).
int renameBackups(const char* oldVault,const char* newVault);

// Rechiffre toutes les sauvegardes de vault avec le nouveau mot de passe.
// 0 si OK (même s'il n'y en avait aucune), 1 si au moins une n'a pas pu l'être : elle garde l'ancien mot de passe (raison dans error.log).
int changePasswordBackups(const char* vaultName,char* oldPassword,char* newPassword,int pbkdf2Iterations);

// Remplace vault par sa sauvegarde du jour date ("2026-12-30"), après avoir vérifié qu'elle s'ouvre avec password. Le vault peut être absent.
// 0 si OK, 1 en cas d'erreur (raison dans error.log), 2 pas de sauvegarde à cette date, 3 mauvais mot de passe. Sauf 0, le vault n'est pas modifié.
int restorBackup(const char* vaultName,const char* date,char* password);

#endif
