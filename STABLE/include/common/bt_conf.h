#ifndef BT_CONF_H
#define BT_CONF_H

#include "../yyJSON/bt_yyJSON_usage.h"
#include "bt_types.h"

// Chemins sous Windows : getCShieldDir, getConfPath et getErrorLogPath viennent de l'exe, en Windows-1252 (prêts pour fopen).
// getVaultsPath et getActionLoggerPath viennent de conf.json, en UTF-8 : à convertir avec bt_utf8ToCp1252 avant opendir/fopen.
int getCShieldDir(char** pathDest);
int getConfPath(char** dest);
int getConf(JsonValue* destConf);
// 0 si conf.json se lit (et le garde en mémoire pour les getters), 1 sinon (raison dans error.log)
int isConfReadable(void);
int getDefaultVault(char** dest);
int getVaultsPath(char** dest);
int getErrorLogPath(char** dest);
int getActionLoggerPath(char** dest);
int getPBKDF2Iterations(int* dest);
int getBackups(int* dest);
int isActionLoggerActivated(void);
int isValidPath(const char* path);                                   // forme du chemin (UTF-8), pas l'existence : 0 valide, 1 NULL, 2 trop long, 3 vide, 4 pas absolu, 5 caractère interdit
int isFancyActivated(void);                                           // "fancy" de conf.json : 1 affichage en boîtes, 0 affichage simple, -1 erreur (error.log)
int isValidFolder(const char* path);                                 // dossier qui existe et s'ouvre (opendir) : 0 si OK, 1 sinon
int isValidFile(const char* path);                                   // fichier ouvrable en ajout (le crée s'il n'existe pas) : 0 si OK, 1 sinon
// Toutes les valeurs de conf.json dans conf (chaînes allouées, en UTF-8, libérer avec bt_freeCShieldConf).
// pbkdf2_iterations hors de 0..INT_MAX : 0. Renvoie 0 si OK, 1 erreur (écrite dans error.log, conf déjà libéré).
int readConfStruct(CShieldConf* conf);
int getGenParam(GenParameter* p);                                     // remplit p depuis "generator" de conf.json : 0 si OK, 1 sinon
int setUpNewConf(CShieldConf newConf);
int writeConf(const JsonValue* newConf);                              // réécrit conf.json via un .tmp puis un rename : 0 si OK, 1 sinon (ancien fichier intact)
int setDefaultVault(char* newDefaultVault);                           // change "default_vault" dans conf.json ("" = aucun) : 0 si OK, 1 sinon
// Remplit conf avec les valeurs actuelles de conf.json, remplacées par les paramètres de argv (à partir de argv[2]).
// 0 OK (libérer avec bt_freeCShieldConf), 1 paramètre invalide (WRN affiché), 2 erreur système (afficher ERR_SYSTEM_MSG).
// Si 1 ou 2, conf est déjà libéré.
int fillUpConfFromARGV(CShieldConf* conf,char* argv[],int argc);

#endif
