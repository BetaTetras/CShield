#ifndef BT_CONF_H
#define BT_CONF_H

#include "../CSON/cson.h"
#include "bt_types.h"

int getCShieldDir(char** pathDest);
int getConfPath(char** dest);
int getConf(JsonValue* destConf);
int getDefaultVault(char** dest);
double getVersionCShield(void);
int getVaultsPath(char** dest);
int getErrorLogPath(char** dest);
int getActionLoggerPath(char** dest);
int isActionLoggerActivated(void);
int getGenParam(GenParameter* p);                                     // remplit p depuis "generator" de conf.json : 0 si OK, 1 sinon

int writeConf(const JsonValue* newConf);                              // réécrit conf.json via un .tmp puis un rename : 0 si OK, 1 sinon (ancien fichier intact)
int setDefaultVault(char* newDefaultVault);                           // change "default_vault" dans conf.json ("" = aucun) : 0 si OK, 1 sinon
void freeConfStruct(CShieldConf* conf);                               // libère les chaînes d'un CShieldConf et le remet à zéro (NULL accepté)

#endif
