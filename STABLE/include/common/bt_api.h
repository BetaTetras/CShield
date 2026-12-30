#ifndef BT_API_H
#define BT_API_H

#include <stdint.h>
#include <stddef.h>

#include "bt_yyJSON_usage.h"
#include "bt_utils.h"

// Fonctions qui manipulent le contenu d'un vault (JSON en mémoire).
// Elles ne lisent ni n'écrivent aucun fichier : sauvegarder le vault reste à l'appelant.
// Sauf mention contraire, elles renvoient 0 en cas de succès et 1 en cas d'erreur (détail dans error.log).

// Autres retours : ce ne sont pas des erreurs internes (rien dans error.log), l'appelant les signale à l'utilisateur.
// Une même valeur peut avoir deux noms : chaque fonction ci-dessous dit lesquels elle utilise.
#define API_NO_APP            2     // l'app n'existe pas
#define API_NO_ID             3     // l'id n'existe pas dans cette app
#define API_EMPTY_PWD         2     // addEntry, modPassword, fillUpWithEntry : mot de passe vide
#define API_ALREADY_EXISTS    3     // addEntry : l'app et l'id existent déjà
#define API_APP_REMOVED       4     // removeEntry : suppression faite ET app supprimée (plus aucun id)
#define API_APP_NAME_TAKEN    4     // modEntry : nouveau nom d'app déjà pris
#define API_ID_NAME_TAKEN     5     // modEntry : nouveau nom d'id déjà pris
#define API_NEW_PWD_EMPTY     6     // modEntry : nouveau mot de passe vide
#define API_TAG_ALREADY_HERE  7     // modEntry (TAGS_ADD) : un tag existe déjà
#define API_TAG_NOT_HERE      8     // modEntry (TAGS_REMOVE) : un tag n'existe pas
#define API_NEWER_VAULT       2     // isSupportedVersion : vault écrit par un CShield plus récent

// Ajoute entry dans vaultRoot (racine du vault, doit être un objet JSON_OBJECT).
// Crée l'app et/ou l'id s'ils n'existent pas. entry->app et entry->id sont obligatoires.
// Renvoie :
//   0 : entrée ajoutée
//   1 : erreur (paramètre invalide, vault écrit par un CShield plus récent, vault altéré, mémoire...)
//   2 API_EMPTY_PWD : mot de passe de l'entrée vide (entry->pwd non NULL mais "")
//   3 API_ALREADY_EXISTS : l'app et l'id existent déjà (rien n'est modifié)
int addEntry(JsonValue *vaultRoot, const CShieldParams* entry);

// Supprime de vaultRoot l'entrée entry->app / entry->id. Si entry->id est NULL, supprime TOUTE l'app.
// Si le dernier id d'une app est supprimé, l'app elle-même est supprimée aussi.
// *numberOfEntryRemoved reçoit le nombre d'entrées supprimées (0 si rien n'a été supprimé) ; il ne doit pas être NULL.
// Renvoie :
//   0 : suppression faite
//   1 : erreur (paramètre invalide, vault écrit par un CShield plus récent, vault altéré...)
//   2 API_NO_APP : l'app n'existe pas
//   3 API_NO_ID : l'id n'existe pas dans cette app
//   4 API_APP_REMOVED : suppression faite ET l'app a été supprimée parce qu'elle n'avait plus aucun id (*numberOfEntryRemoved vaut 1)
// 2 et 3 ne sont pas des erreurs internes (rien n'est écrit dans error.log) : l'appelant doit les signaler à l'utilisateur.
int removeEntry(JsonValue *vaultRoot,const CShieldParams* entry,int* numberOfEntryRemoved);

// Modifie dans vaultRoot l'entrée entry->app / entry->id. Une seule des trois actions est faite, par ordre de priorité :
//   - entry->newAppName non NULL : renomme l'app entry->app (entry->id et le reste sont ignorés)
//   - entry->newIDName non NULL  : renomme l'id entry->id dans l'app entry->app (le reste est ignoré)
//   - sinon, change le contenu de l'entrée : note (entry->note), lien (entry->link), mot de passe (entry->newPassword == 1 et entry->pwd non NULL ;
//     entry->pwd est effacé par modPassword), tags (entry->tags, selon entry->tagsMethod), et met à jour
//     "updated_at". Les champs NULL ne sont pas touchés.
//     entry->tagsMethod (utilisé seulement si entry->tags.items != NULL, toute autre valeur : les tags sont ignorés) :
//       TAGS_REPLACE : remplace tous les tags de l'entrée par entry->tags.items
//       TAGS_ADD     : ajoute entry->tags.items aux tags existants (un tag déjà présent, ou donné deux fois, donne le retour 7)
//       TAGS_REMOVE  : retire entry->tags.items des tags existants (un tag absent donne le retour 8)
// Les valeurs données sont copiées : l'appelant garde (et libère) les siennes. entry->id est obligatoire sauf pour renommer une app.
// Renvoie :
//   0 : modification faite
//   1 : erreur (paramètre invalide, vault écrit par un CShield plus récent, vault altéré, mémoire...)
//   2 API_NO_APP : l'app n'existe pas
//   3 API_NO_ID : l'id n'existe pas dans cette app
//   4 API_APP_NAME_TAKEN : renommage d'app impossible : le nouveau nom (entry->newAppName) est déjà pris par une autre app (rien n'est modifié)
//   5 API_ID_NAME_TAKEN : renommage d'id impossible : le nouveau nom (entry->newIDName) est déjà pris dans cette app (rien n'est modifié)
//   6 API_NEW_PWD_EMPTY : le nouveau mot de passe est vide (la note et le lien ont pu être modifiés avant : ne pas sauvegarder le vault)
//   7 API_TAG_ALREADY_HERE : TAGS_ADD : un tag existe déjà (la note, le lien, le mot de passe et une partie des tags ont pu être modifiés avant :
//       ne pas sauvegarder le vault). *indexBadTag = index de ce tag dans entry->tags.items
//   8 API_TAG_NOT_HERE : TAGS_REMOVE : un tag n'existe pas (même remarque que pour 7). *indexBadTag = index de ce tag dans entry->tags.items
// 2 à 8 ne sont pas des erreurs internes (rien n'est écrit dans error.log) : l'appelant doit les signaler à l'utilisateur.
// Sur tout retour différent de 0, ne pas écrire le vault.
int modEntry(JsonValue *vaultRoot,const CShieldParams* entry,size_t* indexBadTag);

// Remplace le mot de passe de data et déplace l'ancien dans "password_history" (avec la date).
// ATTENTION : efface newPassword (stringToZero) une fois copié, il ne doit pas être réutilisé.
// Renvoie 0 si le mot de passe est remplacé, 1 en cas d'erreur, 2 si newPassword est vide (rien n'est modifié).
int modPassword(JsonObject *data, char* newPassword);

int getEntry(JsonValue entrys,CShieldEntry *e,int show);
int getSingleEntry(JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p);
int getAllFromApp(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p);
int getMatchingTags(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p);
int getMatchingWord(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p);
int getCShieldAllAppsInfo(JsonValue* vaultRoot,CShieldAppInfo** apps,size_t* numberOfApps);
int getCShieldAppInfo(JsonValue* app,CShieldAppInfo* info);
int getCShieldPasswordHistory (JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p);

// Date et heure actuelles en UTC au format "2026-11-05T14:32:10Z".
// *dest reçoit une nouvelle chaîne (21 octets), à libérer avec free.
int getTime(char** dest);

// Version enregistrée dans le vault (clé "version", un décimal comme 0.1), ou -1 si elle est introuvable ou n'est pas un décimal.
double getVersionVault(JsonValue vaultRoot);

// Le vault vaultRoot peut-il être lu par ce CShield ? Renvoie :
//   0 : oui, sa version est inférieure ou égale à VERSION_CSHIELD
//   1 : version illisible ou vault altéré (raison dans error.log)
//   2 API_NEWER_VAULT : vault écrit par un CShield plus récent (rien dans error.log : à dire à l'utilisateur)
int isSupportedVersion(JsonValue* vaultRoot);

// Met VERSION_CSHIELD dans la clé "version" du vault, juste avant de le réécrire : un vault 0.1 modifié par la 0.2 devient 0.2.
// Renvoie 0 si OK, 1 si la clé est absente ou n'est pas un décimal.
int setVaultVersion(JsonValue* vaultRoot);

int isOneTagsMatching(char** listeOfTags,size_t nbOfTags,char** listeOfSearchedTags,size_t nbOfSearchedTags,char logicalOperator);
int isOneWordMatching(char** listeOfWord,size_t nbOfWord,CShieldEntry entry,char logicalOperator,char** whereItMatch);

// Remplit objDest avec une entrée vide : password, note, link, tags, password_history, created_at et updated_at.
int generateNewBlankEntry(JsonObject* objDest);

// Copie dans obj les champs de entry qui ne sont pas NULL (pwd, note, link, tags).
// obj doit venir de generateNewBlankEntry.
// Renvoie 0 si tout est copié, 1 en cas d'erreur, 2 si entry->pwd est vide (le mot de passe est traité en premier : rien n'est alors modifié).
int fillUpWithEntry(JsonObject* obj, const CShieldParams* entry);

#endif
