// Sous Linux : fait déclarer gmtime_r malgré -std=c11 (doit rester avant les #include)
#ifndef _WIN32
    #define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdarg.h>
#include <dirent.h>
#include <time.h>

#include "bt_yyJSON_usage.h"

#include "bt_api.h"
#include "bt_utils.h"
#include "bt_log.h"

int addEntry(JsonValue *vaultRoot,const CShieldParams* entry){
    //TODO
}


int removeEntry(JsonValue *vaultRoot,const CShieldParams* entry,int* numberOfEntryRemoved){
    //TODO
}

int modEntry(JsonValue *vaultRoot,const CShieldParams* entry,size_t* indexBadTag){
    //TODO
}

int modPassword(JsonObject *obj,char* newPassword){
    //TODO
}

// Remplit les champs de e à partir de entries (la valeur JSON d'une entrée : password, note, tags, created_at, updated_at) :
// pwd (seulement si show == 1, sinon il reste NULL), note, tags + nbOfTags, created et updated sont des copies à libérer par l'appelant.
// e doit être à zéro avant l'appel, et app / id ne sont PAS remplis ici : l'appelant les copie après (sinon ils seraient libérés avec le reste en cas d'erreur).
// Renvoie 0 si tout est copié, 1 en cas d'erreur (paramètre invalide, vault altéré, mémoire...) : e est alors remis à zéro, il n'y a rien à libérer.
int getEntry(JsonValue entries,CShieldEntry *e,int show){
    //TODO
}

int getAllFromApp(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
    //TODO
}

int getSingleEntry(JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p){
    //TODO
}

int getMatchingTags(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
    //TODO
}

int getMatchingWord(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
    //TODO
}

int getCShieldAllAppsInfo(JsonValue* vaultRoot,CShieldAppInfo** apps,size_t* numberOfApps){
    //TODO
}

int getCShieldAppInfo(JsonValue* app,CShieldAppInfo* info){
    //TODO
}

int getCShieldPasswordHistory (JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p){
    //TODO
}

//////////////////////////////

int getTime(char** dest){
    if (dest == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL)");
        return 1;
    }
    *dest = calloc(21, sizeof(char));
    if (*dest == NULL){
        LOG_ERROR("Error while allocating memory (*dest = calloc)");
        return 1;
    }
    time_t now = time(NULL);
    struct tm t;
    #ifdef _WIN32
        if (gmtime_s(&t, &now) != 0) { free(*dest); *dest = NULL; LOG_ERROR("Impossible to convert the time (gmtime_s)"); return 1; }
    #else
        if (gmtime_r(&now, &t) == NULL) { free(*dest); *dest = NULL; LOG_ERROR("Impossible to convert the time (gmtime_r)"); return 1; }
    #endif
    strftime(*dest, 21, "%Y-%m-%dT%H:%M:%SZ", &t);
    return 0;
}

double getVersionVault(JsonValue vaultRoot){
    //TODO
}

int isSupportedVersion(JsonValue* vaultRoot){
    //TODO
}

int setVaultVersion(JsonValue* vaultRoot){
    //TODO
}

int isOneTagsMatching(char** listeOfTags,size_t nbOfTags,char** listeOfSearchedTags,size_t nbOfSearchedTags,char logicalOperator){
    if(logicalOperator == '|'){
        for(size_t i=0;i<nbOfTags;i++){
            for(size_t j=0;j<nbOfSearchedTags;j++){
                if(bt_strcmp(listeOfTags[i],listeOfSearchedTags[j]) == 0){
                    return 1;
                }
            }
        }
    }else if(logicalOperator == '&'){
        size_t nbOfFoundedTags = 0;
        for(size_t i=0;i<nbOfTags;i++){
            for(size_t j=0;j<nbOfSearchedTags;j++){
                if(bt_strcmp(listeOfTags[i],listeOfSearchedTags[j]) == 0){
                    nbOfFoundedTags++;
                }
            }
        }
        if(nbOfFoundedTags == nbOfSearchedTags){
            return 1;
        }
    }

    return 0;
}

int isOneWordMatching(char** listeOfWord,size_t nbOfWord,CShieldEntry entry,char logicalOperator,char** whereItMatch){
    if(whereItMatch == NULL){
        LOG_ERROR("Corrupted pointer (whereItMatch == NULL)");
        return -1;
    }

    // Un drapeau par champ où au moins un mot a été trouvé, et le nombre de mots trouvés quelque part
    int inApp = 0;
    int inId = 0;
    int inNote = 0;
    int inTags = 0;
    size_t numberOfFounded = 0;
    for(size_t i=0;i<nbOfWord;i++){
        int founded = 0;
        if(bt_strii(entry.app,listeOfWord[i]) == 1){
            inApp = 1;
            founded = 1;
        }
        if(bt_strii(entry.id,listeOfWord[i]) == 1){
            inId = 1;
            founded = 1;
        }
        if(bt_strii(entry.note,listeOfWord[i]) == 1){
            inNote = 1;
            founded = 1;
        }
        for(size_t j=0;j<entry.nbOfTags;j++){
            if(bt_strii(entry.tags[j],listeOfWord[i]) == 1){
                inTags = 1;
                founded = 1;
            }
        }
        numberOfFounded += (size_t)founded;
    }

    int isMatching = 0;
    if(logicalOperator == '|'){
        isMatching = (numberOfFounded > 0);
    }else if(logicalOperator == '&'){
        isMatching = (numberOfFounded > 0 && numberOfFounded == nbOfWord);
    }
    if(!isMatching){
        return 0;
    }

    // "app, id, note, tags" = 19 caractères au maximum
    char src_str[24] = "";
    size_t len = 0;
    const char* sep = "";       // devient ", " dès qu'un premier champ est écrit
    if(inApp){
        len += (size_t)snprintf(src_str + len,sizeof(src_str) - len,"%sapp",sep);
        sep = ", ";
    }
    if(inId){
        len += (size_t)snprintf(src_str + len,sizeof(src_str) - len,"%sid",sep);
        sep = ", ";
    }
    if(inNote){
        len += (size_t)snprintf(src_str + len,sizeof(src_str) - len,"%snote",sep);
        sep = ", ";
    }
    if(inTags){
        len += (size_t)snprintf(src_str + len,sizeof(src_str) - len,"%stags",sep);
    }
    if(bt_strcpy(whereItMatch,src_str)){
        LOG_ERROR("Copy of a string failed (bt_strcpy)");
        return -1;
    }

    return 1;
}

static char* emptyString(void);
int getTime(char** dest);
void bt_multiFreeValue(size_t numberToFree, ...);

int generateNewBlankEntry(JsonObject* objDest){
    //TODO
}

int fillUpWithEntry(JsonObject* obj,const CShieldParams* entry){
    //TODO
}

static char* emptyString(void){
    return calloc(1,sizeof(char));
}
