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
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(entry->app == NULL || entry->id == NULL){
        LOG_ERROR("App name or ID null");
        return 1;
    }
    int state = 0;
    size_t indexor = 0;
    // Vérification des version 
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    // L'application existe t'il ?
    JsonValue *apps_p = &vaultRoot->value.object->listeOfPair[indexor].value;
    size_t indexApp = getIndexFromObjectWithKey(vaultRoot->value.object->listeOfPair[indexor].value.value.object,entry->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas
        JsonValue newApp = initJsonValue(JSON_OBJECT);
        if(newJsonObject(&newApp)){
            LOG_ERROR("Creation of an object failed (newJsonObject)");
            freeValue(&newApp);
            return 1;
        }
        JsonValue newID = initJsonValue(JSON_OBJECT);
        if(newJsonObject(&newID)){
            LOG_ERROR("Creation of an object failed (newJsonObject)");
            freeValue(&newApp);
            return 1;
        }
        if(generateNewBlankEntry(newID.value.object)){
            freeValue(&newApp);
            freeValue(&newID);
            LOG_ERROR("Generation of a blank entry failed (generateNewBlankEntry)");
            return 1;
        }
        state = fillUpWithEntry(newID.value.object,entry);
        if(state == 1){
            freeValue(&newApp);
            freeValue(&newID);
            LOG_ERROR("Filling of an object from an entry failed (fillUpWithEntry)");
            return 1;
        }else if(state == API_EMPTY_PWD){
            freeValue(&newApp);
            freeValue(&newID);
            return API_EMPTY_PWD;
        }
        if(addToObject(newApp.value.object,entry->id,newID,0)){
            freeValue(&newApp);
            freeValue(&newID);
            LOG_ERROR("Adding a new value in an object failed (addToObject)");
            return 1;
        }
        if(addToObject(apps_p->value.object,entry->app,newApp,apps_p->value.object->nbOfElement)){
            freeValue(&newApp);
            freeValue(&newID);
            LOG_ERROR("Adding a new value in an object failed (addToObject)");
            return 1;
        }
        freeValue(&newApp);
        freeValue(&newID);
    }else{
        JsonValue *IDs_p = &apps_p->value.object->listeOfPair[indexApp].value;
        size_t indexID = getIndexFromObjectWithKey(IDs_p->value.object,entry->id);
        if(indexID == (size_t)-1){
            // L'ID n'existe pas
            JsonValue newID = initJsonValue(JSON_OBJECT);
            if(newJsonObject(&newID)){
                LOG_ERROR("Creation of an object failed (newJsonObject)");
                return 1;
            }
            if(generateNewBlankEntry(newID.value.object)){
                freeValue(&newID);
                LOG_ERROR("Generation of a blank entry failed (generateNewBlankEntry)");
                return 1;
            }
            state = fillUpWithEntry(newID.value.object,entry);
            if(state == 1){
                freeValue(&newID);
                LOG_ERROR("Filling of an object from an entry failed (fillUpWithEntry)");
                return 1;
            }else if(state == API_EMPTY_PWD){
                freeValue(&newID);
                return API_EMPTY_PWD;
            }
            if(addToObject(IDs_p->value.object,entry->id,newID,IDs_p->value.object->nbOfElement)){
                freeValue(&newID);
                LOG_ERROR("Adding a new value in an object failed (addToObject)");
                return 1;
            }
            freeValue(&newID);
        }else{  
            return API_ALREADY_EXISTS;
        }
    }

    return 0;
}


int removeEntry(JsonValue *vaultRoot,const CShieldParams* entry,int* numberOfEntryRemoved){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT || numberOfEntryRemoved == NULL){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL,numberOfEntryRemoved == NULL or not an object)");
        return 1;
    }
    if(entry->app == NULL){
        LOG_ERROR("App name null");
        return 1;
    }
    *numberOfEntryRemoved = 0;
    int state = 0;
    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    // L'application existe t'elle ?
    JsonValue *apps_p = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_p->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - Application value is not an object");
        return 1;
    }
    size_t indexApp = getIndexFromObjectWithKey(apps_p->value.object,entry->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas
        return API_NO_APP;
    }

    JsonValue *IDs_p = &apps_p->value.object->listeOfPair[indexApp].value;
    if(IDs_p->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - ID value is not an object");
        return 1;
    }
    if(entry->id == NULL){
        // On détruit TOUT l'app
        *numberOfEntryRemoved = (int)apps_p->value.object->listeOfPair[indexApp].value.value.object->nbOfElement;
        state = removeFromObject(apps_p->value.object,indexApp);
        if(state == 1){
            LOG_ERROR("Removing a value in an object failed (removeFromObject)");
            return 1;
        }
        return 0;
    }else{
        // On détruit un compte
        size_t indexID = getIndexFromObjectWithKey(IDs_p->value.object,entry->id);
        if(indexID == (size_t)-1){
            // L'ID n'existe pas
            return API_NO_ID;
        }
        *numberOfEntryRemoved = 1;
        state = removeFromObject(IDs_p->value.object,indexID);
        if(state == 1){
            LOG_ERROR("Removing a value in an object failed (removeFromObject)");
            return 1;
        }
        if(IDs_p->value.object->nbOfElement == 0){
            state = removeFromObject(apps_p->value.object,indexApp);
            if(state == 1){
                LOG_ERROR("Removing a value in an object failed (removeFromObject)");
                return 1;
            }
            // Le nom de l'app existe deja
            return API_APP_REMOVED;
        }
    }

    return 0;
}

int modEntry(JsonValue *vaultRoot,const CShieldParams* entry,size_t* indexBadTag){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(entry->newPassword == 1 && entry->pwd == NULL){
        LOG_ERROR("Corrupted pointer (entry->newPassword == 1 but entry->pwd == NULL)");
        return 1;
    }
    if(entry->app == NULL){
        LOG_ERROR("App name null");
        return 1;
    }
    if(indexBadTag == NULL){
        LOG_ERROR("Corrupted pointer (indexBadTag == NULL)");
        return 1;
    }

    int state = 0;
    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    // L'application existe t'elle ?
    JsonValue *apps_p = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_p->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    }
    size_t indexApp = getIndexFromObjectWithKey(apps_p->value.object,entry->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas
        return API_NO_APP;
    }
    if(entry->newAppName != NULL){
        if(getIndexFromObjectWithKey(apps_p->value.object,entry->newAppName) != (size_t)-1){
            // Nom d'app deja pris
            return API_APP_NAME_TAKEN;
        }
        JsonPair newPaire;
        newPaire.key = entry->newAppName;
        newPaire.value = apps_p->value.object->listeOfPair[indexApp].value;
        state = modifyObject(apps_p->value.object,newPaire,indexApp);
        if(state == 1){
            LOG_ERROR("Modifying a value in an object failed (modifyObject)");
            return 1;
        }
        return 0;
    }else{
        JsonValue *IDs_p = &apps_p->value.object->listeOfPair[indexApp].value;
        if(IDs_p->type != JSON_OBJECT){
            LOG_ERROR("JSON of the vault altered - ID value is not an object");
            return 1;
        }
        if(entry->id == NULL){
            LOG_ERROR("ID name null");
            return 1;
        }
        size_t indexID = getIndexFromObjectWithKey(IDs_p->value.object,entry->id);
        if(indexID == (size_t)-1){
            // L'ID n'existe pas
            return API_NO_ID;
        }
        if(entry->newIDName != NULL){
            if(getIndexFromObjectWithKey(IDs_p->value.object,entry->newIDName) != (size_t)-1){
                // Le nouvelle ID existe deja
                return API_ID_NAME_TAKEN;
            }
            JsonPair newPaire;
            newPaire.key = entry->newIDName;
            newPaire.value = IDs_p->value.object->listeOfPair[indexID].value;
            state = modifyObject(IDs_p->value.object,newPaire,indexID);
            if(state == 1){
                LOG_ERROR("Modifying a value in an object failed (modifyObject)");
                return 1;
            }
            return 0;
        }else{
            JsonObject* selectedObject = IDs_p->value.object->listeOfPair[indexID].value.value.object;
            if(entry->note != NULL){
                size_t indexNote = getIndexFromObjectWithKey(selectedObject,"note");
                if(indexNote == (size_t)-1){
                    LOG_ERROR("JSON of the vault altered - key 'note' not found");
                    return 1;
                }

                JsonValue note_v;
                if(newJsonString(&note_v,entry->note)){
                    LOG_ERROR("newJsonValue failed (newJsonString(&note_v,entry->note))");
                    return 1;
                }
                freeValue(&selectedObject->listeOfPair[indexNote].value);
                selectedObject->listeOfPair[indexNote].value = note_v;
            }
            if(entry->link != NULL){
                JsonValue link_v;
                if(newJsonString(&link_v,entry->link)){
                    LOG_ERROR("newJsonValue failed (newJsonString(&link_v,entry->link))");
                    return 1;
                }
                size_t indexLink = getIndexFromObjectWithKey(selectedObject,"link");
                if(indexLink == (size_t)-1){
                    // Entrée d'avant la 0.5 : elle n'a pas encore de lien, on l'ajoute à la fin
                    state = addToObject(selectedObject,"link",link_v,selectedObject->nbOfElement);
                    freeValue(&link_v);
                    if(state == 1){
                        LOG_ERROR("Adding a new value in an object failed (addToObject)");
                        return 1;
                    }
                }else{
                    freeValue(&selectedObject->listeOfPair[indexLink].value);
                    selectedObject->listeOfPair[indexLink].value = link_v;
                }
            }
            if(entry->newPassword == 1){
                state = modPassword(selectedObject,entry->pwd);
                if(state == 1){
                    return 1;
                }else if(state == API_EMPTY_PWD){
                    // Nouveau mot de passe vide
                    return API_NEW_PWD_EMPTY;
                }
            }
            if(entry->tags.items != NULL){
                size_t indexTags = getIndexFromObjectWithKey(selectedObject,"tags");
                if(indexTags == (size_t)-1){
                    LOG_ERROR("JSON of the vault altered - key 'tags' not found");
                    return 1;
                }

                if(entry->tagsMethod == TAGS_REPLACE){
                    JsonValue newTags = initJsonValue(JSON_ARRAY);
                    if(newJsonArray(&newTags)){
                        LOG_ERROR("Creation of an array failed (newJsonArray)");
                        return 1;
                    }
                    for(size_t i=0;i<entry->tags.count;i++){
                        JsonValue tag;
                        if(newJsonString(&tag,entry->tags.items[i])){
                            LOG_ERROR("newJsonValue failed (newJsonString(&tag,entry->tags.items[i]))");
                            freeValue(&newTags);
                            return 1;
                        }
                        state = addToArray(newTags.value.array,tag,i);
                        freeValue(&tag);
                        if(state == 1){
                            LOG_ERROR("Adding a new value in an array failed (addToArray)");
                            freeValue(&newTags);
                            return 1;
                        }
                    }
                    // Affectation du nouvelle array -> On écrase l'ancien !!! 
                    freeValue(&selectedObject->listeOfPair[indexTags].value);
                    selectedObject->listeOfPair[indexTags].value.value.array = newTags.value.array;
                }else if(entry->tagsMethod == TAGS_ADD){
                    size_t numberOfTags = selectedObject->listeOfPair[indexTags].value.value.array->nbOfElement;
                    for(size_t i = numberOfTags;i<numberOfTags+entry->tags.count;i++){
                        JsonValue newtag;
                        if(newJsonString(&newtag,entry->tags.items[i-numberOfTags])){
                            LOG_ERROR("newJsonValue failed (newJsonString(&newtag,entry->tags.items[i-numberOfTags]))");
                            return 1;
                        }
                        if(getIndexFromArray(selectedObject->listeOfPair[indexTags].value.value.array,newtag) != (size_t)-1){
                            // Le tag existe deja
                            freeValue(&newtag);
                            *indexBadTag = i-numberOfTags;
                            return API_TAG_ALREADY_HERE;
                        }
                        state = addToArray(selectedObject->listeOfPair[indexTags].value.value.array,newtag,i);
                        freeValue(&newtag);
                        if(state == 1){
                            LOG_ERROR("Adding a new value in an array failed (addToArray)");
                            return 1;
                        }
                    }
                }else if(entry->tagsMethod == TAGS_REMOVE){
                    for(size_t i = 0;i<entry->tags.count;i++){
                        JsonValue targetTag;
                        if(newJsonString(&targetTag,entry->tags.items[i])){
                            LOG_ERROR("newJsonValue failed (newJsonString(&targetTag,entry->tags.items[i]))");
                            return 1;
                        }
                        size_t indexToErase = getIndexFromArray(selectedObject->listeOfPair[indexTags].value.value.array,targetTag);
                        freeValue(&targetTag);
                        if(indexToErase == (size_t)-1){
                            // Le tag n'existe pas
                            *indexBadTag = i;
                            return API_TAG_NOT_HERE;
                        }
                        state = removeFromArray(selectedObject->listeOfPair[indexTags].value.value.array,indexToErase);
                        if(state == 1){
                            LOG_ERROR("Removing a value in an array failed (removeFromArray)");
                            return 1;
                        }
                    }
                }
            }
            size_t indexUpdated_at = getIndexFromObjectWithKey(selectedObject,"updated_at");
            if(indexUpdated_at == (size_t)-1){
                LOG_ERROR("JSON of the vault altered - key 'updated_at' not found");
                return 1;
            }
            char* updated_at_str = NULL;
            if(getTime(&updated_at_str)){
                LOG_ERROR("Impossible to fetch current time (getTime)");
                return 1;
            }
            freeValue(&selectedObject->listeOfPair[indexUpdated_at].value);
            selectedObject->listeOfPair[indexUpdated_at].value.value.string = updated_at_str;
        }
    }

    return 0;
}

int modPassword(JsonObject *obj,char* newPassword){
    int state = 0;
    if(bt_strlen(newPassword) == 0){
        return API_EMPTY_PWD;
    }
    size_t indexPassword = getIndexFromObjectWithKey(obj,"password");
    if(indexPassword == (size_t)-1){
        LOG_ERROR("JSON altered or corrupted, key 'password' not found");
        return 1;
    }
    size_t indexHistory = getIndexFromObjectWithKey(obj,"password_history");
    if(indexHistory == (size_t)-1){
        LOG_ERROR("JSON altered or corrupted, key 'password_history' not found");
        return 1;
    }

    if(bt_strlen(obj->listeOfPair[indexPassword].value.value.string) > 0){
        JsonArray* arrayHistory_p = obj->listeOfPair[indexHistory].value.value.array;

        JsonValue oldPassword_v = initJsonValue(JSON_OBJECT);
        if(newJsonObject(&oldPassword_v)){
            LOG_ERROR("Creation of an object failed (newJsonObject)");
            return 1;
        }
        char* password = NULL;
        // get the old password
        state = bt_strcpy(&password,obj->listeOfPair[indexPassword].value.value.string);
        if(state == 1){
            LOG_ERROR("Copy of a string failed (bt_strcpy)");
            freeValue(&oldPassword_v);
            return 1;
        }
        JsonValue password_v = initJsonValue(JSON_STRING);
        password_v.value.string = password;
        // get the time
        char* date = NULL;
        state = getTime(&date);
        if(state == 1){
            freeValue(&password_v);
            freeValue(&oldPassword_v);
            LOG_ERROR("Impossible to fetch current time (getTime)");
            return 1;
        }

        JsonValue date_v = initJsonValue(JSON_STRING);
        date_v.value.string = date;

        state = addToObject(oldPassword_v.value.object,"password",password_v,0);
        freeValue(&password_v);
        if(state == 1){
            freeValue(&date_v);
            freeValue(&oldPassword_v);
            LOG_ERROR("Adding a new value in an object failed (addToObject)");
            return 1;
        }
        state = addToObject(oldPassword_v.value.object,"changed_at",date_v,1);
        freeValue(&date_v);
        if(state == 1){
            freeValue(&oldPassword_v);
            LOG_ERROR("Adding a new value in an object failed (addToObject)");
            return 1;
        }

        size_t numberOfElementHistory  = obj->listeOfPair[indexHistory].value.value.array->nbOfElement;
        state = addToArray(arrayHistory_p,oldPassword_v,numberOfElementHistory);
        freeValue(&oldPassword_v);
        if(state == 1){
            LOG_ERROR("Adding a new value in an array failed (addToArray)");
            return 1;
        }
    }
    JsonValue newPassword_v;
    if(newJsonString(&newPassword_v,newPassword)){
        LOG_ERROR("newJsonValue failed (newJsonString(&newPassword_v,newPassword))");
        return 1;
    }
    freeValue(&obj->listeOfPair[indexPassword].value);
    obj->listeOfPair[indexPassword].value = newPassword_v;
    stringToZero(newPassword,bt_strlen(newPassword)+1);

    return 0;
}

// Remplit les champs de e à partir de entries (la valeur JSON d'une entrée : password, note, link, tags, created_at, updated_at) :
// pwd (seulement si show == 1, sinon il reste NULL), note, link (NULL s'il n'y en a pas), tags + nbOfTags, created et updated sont des copies à libérer par l'appelant.
// e doit être à zéro avant l'appel, et app / id ne sont PAS remplis ici : l'appelant les copie après (sinon ils seraient libérés avec le reste en cas d'erreur).
// Renvoie 0 si tout est copié, 1 en cas d'erreur (paramètre invalide, vault altéré, mémoire...) : e est alors remis à zéro, il n'y a rien à libérer.
int getEntry(JsonValue entries,CShieldEntry *e,int show){
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(entries.type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - entry value is not an object");
        return 1;
    }

    if(show == 1){
        size_t indexPassword = getIndexFromObjectWithKey(entries.value.object,"password");
        if(indexPassword == (size_t)-1){
            LOG_ERROR("JSON of the vault altered - 'password' is not found in entry object");
            nukeString(e->pwd,bt_strlen(e->pwd));
            bt_deepFree(e->nbOfTags,(void**)e->tags);
            bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
            *e = (CShieldEntry){0};
            return 1;
        }
        if(unescapeString(&e->pwd,entries.value.object->listeOfPair[indexPassword].value.value.string)){
            LOG_ERROR("Decoding of a string failed (unescapeString)");
            nukeString(e->pwd,bt_strlen(e->pwd));
            bt_deepFree(e->nbOfTags,(void**)e->tags);
            bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
            *e = (CShieldEntry){0};
            return 1;
        }
    }
    size_t indexNote = getIndexFromObjectWithKey(entries.value.object,"note");
    if(indexNote == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - 'note' is not found in entry object");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    if(unescapeString(&e->note,entries.value.object->listeOfPair[indexNote].value.value.string)){
        LOG_ERROR("Decoding of a string failed (unescapeString)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    // Une entrée d'avant la 0.5 n'a pas de lien : e->link reste NULL, ce n'est pas une erreur
    size_t indexLink = getIndexFromObjectWithKey(entries.value.object,"link");
    if(indexLink != (size_t)-1){
        if(unescapeString(&e->link,entries.value.object->listeOfPair[indexLink].value.value.string)){
            LOG_ERROR("Decoding of a string failed (unescapeString)");
            nukeString(e->pwd,bt_strlen(e->pwd));
            bt_deepFree(e->nbOfTags,(void**)e->tags);
            bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
            *e = (CShieldEntry){0};
            return 1;
        }
    }
    size_t indexTags = getIndexFromObjectWithKey(entries.value.object,"tags");
    if(indexTags == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - 'tags' is not found in entry object");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    size_t nbOfTags = entries.value.object->listeOfPair[indexTags].value.value.array->nbOfElement;
    e->nbOfTags = nbOfTags;
    e->tags = calloc(e->nbOfTags,sizeof(char*));
    if(e->tags == NULL && nbOfTags > 0){
        LOG_ERROR("Error while allocating memory (e->tags = calloc)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    for(size_t i=0;i<nbOfTags;i++){
        if(unescapeString(&e->tags[i],entries.value.object->listeOfPair[indexTags].value.value.array->listeOfValue[i].value.string)){
            LOG_ERROR("Decoding of a string failed (unescapeString)");
            nukeString(e->pwd,bt_strlen(e->pwd));
            bt_deepFree(e->nbOfTags,(void**)e->tags);
            bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
            *e = (CShieldEntry){0};
            return 1;
        }
    }
    size_t indexCreated_at = getIndexFromObjectWithKey(entries.value.object,"created_at");
    if(indexCreated_at == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - 'created_at' is not found in entry object");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    if(bt_strcpy(&e->created,entries.value.object->listeOfPair[indexCreated_at].value.value.string)){
        LOG_ERROR("Copy of a string failed (bt_strcpy)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    size_t indexUpdated_at = getIndexFromObjectWithKey(entries.value.object,"updated_at");
    if(indexUpdated_at == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - 'updated_at' is not found in entry object");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    if(bt_strcpy(&e->updated,entries.value.object->listeOfPair[indexUpdated_at].value.value.string)){
        LOG_ERROR("Copy of a string failed (bt_strcpy)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }

    return 0;
}

int getAllFromApp(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(p->app == NULL){
        LOG_ERROR("App name not provided (e->app == NULL)");
        return 1;
    }
    if(numberOfEntry == NULL){
        LOG_ERROR("Corrupted pointer (numberOfEntry == NULL)");
        return 1;
    }

    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_v = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    }

    // L'app existe ?
    size_t indexApp = getIndexFromObjectWithKey(apps_v->value.object,p->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas 
        return API_NO_APP;
    }
    JsonValue* entry_v = &apps_v->value.object->listeOfPair[indexApp].value;
    if(entry_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - entry value is not an object");
        return 1;
    }

    *numberOfEntry = entry_v->value.object->nbOfElement;
    *e = calloc(*numberOfEntry,sizeof(CShieldEntry));
    if(*e == NULL){
        *numberOfEntry = 0;
        LOG_ERROR("Error while allocating memory (*e = calloc(numberOfEntry,sizeof(CShieldEntry)))");
        return 1;
    }
    for(size_t i=0;i<*numberOfEntry;i++){
        (*e)[i] = (CShieldEntry){0};
        int state = getEntry(entry_v->value.object->listeOfPair[i].value,&(*e)[i],p->show);
        if(state == 1){
            for(size_t j=0;j<=i;j++){
                nukeString((*e)[j].pwd,bt_strlen((*e)[j].pwd));
                bt_deepFree((*e)[j].nbOfTags,(void**)(*e)[j].tags);
                bt_multiFree(7,(*e)[j].app,(*e)[j].id,(*e)[j].pwd,(*e)[j].note,(*e)[j].link,(*e)[j].created,(*e)[j].updated);
            }
            free(*e);
            *e = NULL;
            *numberOfEntry = 0;
            return 1;
        }

        if(bt_strcpy(&(*e)[i].app,p->app)){
            for(size_t j=0;j<=i;j++){
                nukeString((*e)[j].pwd,bt_strlen((*e)[j].pwd));
                bt_deepFree((*e)[j].nbOfTags,(void**)(*e)[j].tags);
                bt_multiFree(7,(*e)[j].app,(*e)[j].id,(*e)[j].pwd,(*e)[j].note,(*e)[j].link,(*e)[j].created,(*e)[j].updated);
            }
            free(*e);
            *e = NULL;
            *numberOfEntry = 0;
            return 1;
        }
        if(unescapeString(&(*e)[i].id,entry_v->value.object->listeOfPair[i].key)){
            for(size_t j=0;j<=i;j++){
                nukeString((*e)[j].pwd,bt_strlen((*e)[j].pwd));
                bt_deepFree((*e)[j].nbOfTags,(void**)(*e)[j].tags);
                bt_multiFree(7,(*e)[j].app,(*e)[j].id,(*e)[j].pwd,(*e)[j].note,(*e)[j].link,(*e)[j].created,(*e)[j].updated);
            }
            free(*e);
            *e = NULL;
            *numberOfEntry = 0;
            return 1;
        }
    }

    return 0;
}

int getSingleEntry(JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(p->app == NULL){
        LOG_ERROR("App name not provided (e->app == NULL)");
        return 1;
    }
    if(p->id == NULL){
        LOG_ERROR("ID not provided (e->id == NULL)");
        return 1;
    }

    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    *e = (CShieldEntry){0};
    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_v = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    }
    // L'app existe ?
    size_t indexApp = getIndexFromObjectWithKey(apps_v->value.object,p->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas 
        return API_NO_APP;
    }
    JsonValue* entry_v = &apps_v->value.object->listeOfPair[indexApp].value;
    if(entry_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - entry value is not an object");
        return 1;
    }
    // L'ID existe ?
    size_t indexID = getIndexFromObjectWithKey(entry_v->value.object,p->id);
    if(indexID == (size_t)-1){
        // L'ID n'existe pas 
        return API_NO_ID;
    }
    // On a les index pour recup l'entrie
    if(getEntry(entry_v->value.object->listeOfPair[indexID].value,e,p->show)){
        LOG_ERROR("Filling of an entry failed (getEntry)");
        return 1;
    }
    if(bt_strcpy(&e->app,p->app)){
        LOG_ERROR("Copy of a string failed (bt_strcpy)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }
    if(bt_strcpy(&e->id,p->id)){
        LOG_ERROR("Copy of a string failed (bt_strcpy)");
        nukeString(e->pwd,bt_strlen(e->pwd));
        bt_deepFree(e->nbOfTags,(void**)e->tags);
        bt_multiFree(7,e->app,e->id,e->pwd,e->note,e->link,e->created,e->updated);
        *e = (CShieldEntry){0};
        return 1;
    }

    return 0;
}

int getMatchingTags(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(numberOfEntry == NULL){
        LOG_ERROR("Corrupted pointer (numberOfEntry == NULL)");
        return 1;
    }
    if(p->tags.items == NULL){
        LOG_ERROR("Corrupted pointer (p->tags.items == NULL)");
        return 1;
    }
    if(p->tags.count == 0){
        LOG_ERROR("No tags provided");
        return 1;
    }

    *numberOfEntry = 0;
    *e = NULL;
    size_t indexor = 0;
    int state = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_v = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    }  

    
    for(size_t i=0;i<apps_v->value.object->nbOfElement;i++){
        JsonValue* IDs_p = &apps_v->value.object->listeOfPair[i].value;
        if(IDs_p->type != JSON_OBJECT){
            LOG_ERROR("JSON of the vault altered - IDs level value is not an object");
            for(size_t k=0;k<*numberOfEntry;k++){
                bt_freeCShieldEntry(&(*e)[k]);
            }
            free(*e);
            *e = NULL;
            *numberOfEntry = 0;
            return 1;
        }
        char* appName_p = apps_v->value.object->listeOfPair[i].key;
        for(size_t j=0;j<IDs_p->value.object->nbOfElement;j++){
            JsonValue* Entries_p = &IDs_p->value.object->listeOfPair[j].value;
            if(Entries_p->type != JSON_OBJECT){
                LOG_ERROR("JSON of the vault altered - Entries level value is not an object");
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            char* idName_p = IDs_p->value.object->listeOfPair[j].key;
            CShieldEntry buffer_e = {0};
            state = getEntry(*Entries_p,&buffer_e,p->show);
            if(state == 1){
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            state = isOneTagsMatching(buffer_e.tags,buffer_e.nbOfTags,p->tags.items,p->tags.count,p->tags.op);
            if(state == 1){
                if(unescapeString(&buffer_e.app,appName_p) == 1){
                    LOG_ERROR("Decoding of a string failed (unescapeString)");
                    bt_freeCShieldEntry(&buffer_e);
                    for(size_t k=0;k<*numberOfEntry;k++){
                        bt_freeCShieldEntry(&(*e)[k]);
                    }
                    free(*e);
                    *e = NULL;
                    *numberOfEntry = 0;
                    return 1;
                }

                if(unescapeString(&buffer_e.id,idName_p) == 1){
                    LOG_ERROR("Decoding of a string failed (unescapeString)");
                    bt_freeCShieldEntry(&buffer_e);
                    for(size_t k=0;k<*numberOfEntry;k++){
                        bt_freeCShieldEntry(&(*e)[k]);
                    }
                    free(*e);
                    *e = NULL;
                    *numberOfEntry = 0;
                    return 1;
                }
                CShieldEntry* buffer = realloc(*e,(*numberOfEntry + 1) * sizeof(CShieldEntry));
                if(buffer == NULL){
                    LOG_ERROR("Error while allocating memory (buffer = realloc(*e,(*numberOfEntry + 1) * sizeof(CShieldEntry)))");
                    bt_freeCShieldEntry(&buffer_e);
                    for(size_t k=0;k<*numberOfEntry;k++){
                        bt_freeCShieldEntry(&(*e)[k]);
                    }
                    free(*e);
                    *e = NULL;
                    *numberOfEntry = 0;
                    return 1;
                }
                
                *e = buffer;
                (*e)[*numberOfEntry] = buffer_e;
                (*numberOfEntry)++;
            }else{
                bt_freeCShieldEntry(&buffer_e);
            }
        }
    }
    return 0;
}

int getMatchingWord(JsonValue* vaultRoot,CShieldEntry** e,size_t* numberOfEntry,const CShieldParams* p){
        if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(numberOfEntry == NULL){
        LOG_ERROR("Corrupted pointer (numberOfEntry == NULL)");
        return 1;
    }
    if(p->searchedWords.items == NULL){
        LOG_ERROR("Corrupted pointer (p->searchedWords.items == NULL)");
        return 1;
    }
    if(p->searchedWords.count == 0){
        LOG_ERROR("No word provided");
        return 1;
    }
    *numberOfEntry = 0;
    *e = NULL;
    size_t indexor = 0;
    int state = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_v = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    } 

    for(size_t i=0;i<apps_v->value.object->nbOfElement;i++){
        JsonValue* IDs_p = &apps_v->value.object->listeOfPair[i].value;
        if(IDs_p->type != JSON_OBJECT){
            LOG_ERROR("JSON of the vault altered - IDs level value is not an object");
            for(size_t k=0;k<*numberOfEntry;k++){
                bt_freeCShieldEntry(&(*e)[k]);
            }
            free(*e);
            *e = NULL;
            *numberOfEntry = 0;
            return 1;
        }
        char* appName_p = apps_v->value.object->listeOfPair[i].key;
        for(size_t j=0;j<IDs_p->value.object->nbOfElement;j++){
            JsonValue* Entries_p = &IDs_p->value.object->listeOfPair[j].value;
            if(Entries_p->type != JSON_OBJECT){
                LOG_ERROR("JSON of the vault altered - Entries level value is not an object");
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            char* idName_p = IDs_p->value.object->listeOfPair[j].key;
            CShieldEntry buffer_e = {0};
            state = getEntry(*Entries_p,&buffer_e,p->show);
            if(state == 1){
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            if(unescapeString(&buffer_e.app,appName_p) == 1){
                LOG_ERROR("Decoding of a string failed (unescapeString)");
                bt_freeCShieldEntry(&buffer_e);
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }

            if(unescapeString(&buffer_e.id,idName_p) == 1){
                LOG_ERROR("Decoding of a string failed (unescapeString)");
                bt_freeCShieldEntry(&buffer_e);
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            state = isOneWordMatching(p->searchedWords.items,p->searchedWords.count,buffer_e,p->searchedWords.op,&buffer_e.matchingSrc);
            if(state == -1){
                bt_freeCShieldEntry(&buffer_e);
                for(size_t k=0;k<*numberOfEntry;k++){
                    bt_freeCShieldEntry(&(*e)[k]);
                }
                free(*e);
                *e = NULL;
                *numberOfEntry = 0;
                return 1;
            }
            if(state == 1){
                CShieldEntry* buffer = realloc(*e,(*numberOfEntry + 1) * sizeof(CShieldEntry));
                if(buffer == NULL){
                    LOG_ERROR("Error while allocating memory (buffer = realloc(*e,(*numberOfEntry + 1) * sizeof(CShieldEntry)))");
                    bt_freeCShieldEntry(&buffer_e);
                    for(size_t k=0;k<*numberOfEntry;k++){
                        bt_freeCShieldEntry(&(*e)[k]);
                    }
                    free(*e);
                    *e = NULL;
                    *numberOfEntry = 0;
                    return 1;
                }
                
                *e = buffer;
                (*e)[*numberOfEntry] = buffer_e;
                (*numberOfEntry)++;
            }else{
                bt_freeCShieldEntry(&buffer_e);
            }
        }
    }

    return 0;
}

int getCShieldAllAppsInfo(JsonValue* vaultRoot,CShieldAppInfo** apps,size_t* numberOfApps){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(apps == NULL || numberOfApps == NULL){
        LOG_ERROR("Corrupted pointer (apps == NULL || numberOfApps == NULL)");
        return 1;
    }

    *apps = NULL; *numberOfApps = 0;
    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_p = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_p->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - apps value is not an object");
        return 1;
    }
    if(apps_p->value.object->nbOfElement == 0){
        *apps = NULL; 
        *numberOfApps = 0;
        return 0;
    }

    CShieldAppInfo* tmp_CSI = calloc(apps_p->value.object->nbOfElement,sizeof(CShieldAppInfo));
    if(tmp_CSI == NULL){
        LOG_ERROR("Error while allocating memory (tmp_CSI = calloc(apps_p->value.object->nbOfElement,sizeof(CShieldAppInfo*)))");
        return 1;
    }
    *apps = tmp_CSI;
    
    int state;
    for(size_t i=0;i<apps_p->value.object->nbOfElement;i++){
        if(unescapeString(&(*apps)[i].app,apps_p->value.object->listeOfPair[i].key)){
            LOG_ERROR("Decoding of a string failed (unescapeString)");
            for(size_t j=0;j<i;j++){
                free((*apps)[j].app);
                bt_deepFree((*apps)[j].nbOfEntries,(void**)(*apps)[j].ids);
                free((*apps)[j].updated);
            }
            free(*apps);
            *apps = NULL;
            *numberOfApps = 0;
            return 1;
        }
        state = getCShieldAppInfo(&apps_p->value.object->listeOfPair[i].value,&(*apps)[i]);
        if(state){
            for(size_t j=0;j<i;j++){
                free((*apps)[j].app);
                bt_deepFree((*apps)[j].nbOfEntries,(void**)(*apps)[j].ids);
                free((*apps)[j].updated);
            }
            free((*apps)[i].app);
            free(*apps);
            *apps = NULL;
            *numberOfApps = 0;
            return 1;
        }
    }

    *numberOfApps = apps_p->value.object->nbOfElement;
    return 0;
}

int getCShieldAppInfo(JsonValue* app,CShieldAppInfo* info){
    if(app == NULL || info == NULL){
        LOG_ERROR("Corrupted pointer (app == NULL || info == NULL)");
        return 1;
    }

    if(app->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - app value is not an object");
        return 1;
    }

    info->ids = NULL; info->updated = NULL;
    info->nbOfEntries = app->value.object->nbOfElement;
    char* closestDate = NULL;
    for(size_t i=0;i<app->value.object->nbOfElement;i++){
        char** tmp = realloc(info->ids,(i+1)*sizeof(char*));
        if(tmp == NULL){
            LOG_ERROR("Error while allocating memory (tmp = realloc(info->ids,i+1*sizeof(char*)))");
            bt_deepFree(i,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }
        info->ids = tmp;
        info->ids[i] = NULL;
        if(unescapeString(&info->ids[i],app->value.object->listeOfPair[i].key)){
            
            bt_deepFree(i+1,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }
        if(app->value.object->listeOfPair[i].value.type != JSON_OBJECT){
            LOG_ERROR("JSON of the vault altered - entries value is not an object");
            bt_deepFree(i+1,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }

        size_t indexUpdate = getIndexFromObjectWithKey(app->value.object->listeOfPair[i].value.value.object,"updated_at");
        if(indexUpdate == (size_t)-1){
            LOG_ERROR("JSON of the vault altered - key 'updated_at' not found");
            bt_deepFree(i+1,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }
        if(app->value.object->listeOfPair[i].value.value.object->listeOfPair[indexUpdate].value.type != JSON_STRING){
            LOG_ERROR("JSON of the vault altered - key 'updated_at' is not a string");
            bt_deepFree(i+1,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }
        if(bt_strcmp(app->value.object->listeOfPair[i].value.value.object->listeOfPair[indexUpdate].value.value.string,closestDate) > 0){
            closestDate = app->value.object->listeOfPair[i].value.value.object->listeOfPair[indexUpdate].value.value.string;
        }
    }
    if(closestDate != NULL){
        if(bt_strcpy(&info->updated, closestDate)){
            LOG_ERROR("Copy of a string failed (bt_strcpy)");
            bt_deepFree(info->nbOfEntries,(void**)info->ids);
            info->ids = NULL;
            info->nbOfEntries = 0;
            return 1;
        }
    }

    return 0;
}

int getCShieldPasswordHistory (JsonValue* vaultRoot,CShieldEntry* e,const CShieldParams* p){
        if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    if(e == NULL){
        LOG_ERROR("Corrupted pointer (e == NULL)");
        return 1;
    }
    if(p->app == NULL){
        LOG_ERROR("App name not provided (e->app == NULL)");
        return 1;
    }
    if(p->id == NULL){
        LOG_ERROR("ID not provided (e->id == NULL)");
        return 1;
    }

    size_t indexor = 0;
    if(isSupportedVersion(vaultRoot)){
        return 1;
    }

    *e = (CShieldEntry){0};
    indexor = getIndexFromObjectWithKey(vaultRoot->value.object,"apps");
    if(indexor == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'apps' not found");
        return 1;
    }
    JsonValue* apps_v = &vaultRoot->value.object->listeOfPair[indexor].value;
    if(apps_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - 'apps' value is not an object");
        return 1;
    }
    // L'app existe ?
    size_t indexApp = getIndexFromObjectWithKey(apps_v->value.object,p->app);
    if(indexApp == (size_t)-1){
        // L'app n'existe pas 
        return API_NO_APP;
    }
    JsonValue* IDs_v = &apps_v->value.object->listeOfPair[indexApp].value;
    if(IDs_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - entry value is not an object");
        return 1;
    }
    // L'ID existe ?
    size_t indexID = getIndexFromObjectWithKey(IDs_v->value.object,p->id);
    if(indexID == (size_t)-1){
        // L'ID n'existe pas 
        return API_NO_ID;
    }
    JsonValue* entry_v = &IDs_v->value.object->listeOfPair[indexID].value;
    if(entry_v->type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - entry value is not an object");
        return 1;
    }
    // On choppe l'ID de password_history;
    size_t indexHistory = getIndexFromObjectWithKey(entry_v->value.object,"password_history");
    if(indexHistory == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'password_history' not found");
        return 1;
    }
    JsonValue* password_history_v = &entry_v->value.object->listeOfPair[indexHistory].value;
    if(password_history_v->type != JSON_ARRAY){
        LOG_ERROR("JSON of the vault altered - 'password_history' value is not an array");
        return 1;
    }
    if(getEntry(*entry_v,e,1)){ 
        return 1;
    }
    if(bt_strcpy(&e->app,p->app) || bt_strcpy(&e->id,p->id)){
        bt_freeCShieldEntry(e);
        return 1;
    }
    if(password_history_v->value.array->nbOfElement == 0){
        return 0;
    }

    // On récupère chaque valeur 
    char** tmp_history = calloc(password_history_v->value.array->nbOfElement,sizeof(char*));
    if(tmp_history == NULL){
        LOG_ERROR("Error while allocating memory (tmp_history = calloc)");
        bt_freeCShieldEntry(e);
        return 1;
    }
    char** tmp_history_date = calloc(password_history_v->value.array->nbOfElement,sizeof(char*));
    if(tmp_history_date == NULL){
        LOG_ERROR("Error while allocating memory (tmp_history_date = calloc)");
        free(tmp_history);
        bt_freeCShieldEntry(e);
        return 1;
    }
    e->password_history = tmp_history;
    e->password_history_dates = tmp_history_date;
    e->nbOfOldPassword = password_history_v->value.array->nbOfElement;
    int index = 0;
    for(int i=(int)(e->nbOfOldPassword)-1;i>=0;i--){
        JsonValue* value_v = &password_history_v->value.array->listeOfValue[i];
        if(value_v->type != JSON_OBJECT){
            LOG_ERROR("JSON of the vault altered - 'password' value inside 'password_history' is not an object");
            bt_freeCShieldEntry(e);
            return 1;
        }
        size_t indexOldPassword = getIndexFromObjectWithKey(value_v->value.object,"password");
        if(indexOldPassword == (size_t)-1){
            LOG_ERROR("JSON of the vault altered - key 'password' inside 'password_history' not found");
            bt_freeCShieldEntry(e);
            return 1;
        }
        size_t indexOldPasswordDate = getIndexFromObjectWithKey(value_v->value.object,"changed_at");
        if(indexOldPasswordDate == (size_t)-1){
            LOG_ERROR("JSON of the vault altered - key 'password' inside 'password_history' not found");
            bt_freeCShieldEntry(e);
            return 1;
        }

        if(unescapeString(&e->password_history[index],value_v->value.object->listeOfPair[indexOldPassword].value.value.string)){
            LOG_ERROR("Decoding of a string failed (unescapeString)");
            bt_freeCShieldEntry(e);
            return 1;
        }
        if(bt_strcpy(&e->password_history_dates[index],value_v->value.object->listeOfPair[indexOldPasswordDate].value.value.string)){
            LOG_ERROR("Copy of a string failed (bt_strcpy)");
            bt_freeCShieldEntry(e);
            return 1;
        }
        index ++;
    }

    return 0;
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
    if(vaultRoot.type != JSON_OBJECT){
        LOG_ERROR("JSON of the vault altered - root is not an object");
        return -1;
    }
    size_t indexVersion = getIndexFromObjectWithKey(vaultRoot.value.object,"version");
    if(indexVersion == (size_t) -1){
        LOG_ERROR("JSON of the vault altered - key 'version' not found");
        return -1;
    }
    if(vaultRoot.value.object->listeOfPair[indexVersion].value.type != JSON_DECIMAL){
        LOG_ERROR("JSON of the vault altered - value of 'version' is not a decimal");
        return -1;
    }
    return vaultRoot.value.object->listeOfPair[indexVersion].value.value.decimal;
}

int isSupportedVersion(JsonValue* vaultRoot){
    if(vaultRoot == NULL){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL)");
        return 1;
    }
    double versionVault = getVersionVault(*vaultRoot);
    if(versionVault == -1){
        LOG_ERROR("Impossible to fetch the version of the vault");
        return 1;
    }else if(versionVault > VERSION_CSHIELD){
        return API_NEWER_VAULT;     // pas une erreur interne : l'appelant le dit à l'utilisateur
    }

    return 0;
}

int setVaultVersion(JsonValue* vaultRoot){
    if(vaultRoot == NULL || vaultRoot->type != JSON_OBJECT){
        LOG_ERROR("Corrupted pointer (vaultRoot == NULL or not an object)");
        return 1;
    }
    size_t indexVersion = getIndexFromObjectWithKey(vaultRoot->value.object,"version");
    if(indexVersion == (size_t)-1){
        LOG_ERROR("JSON of the vault altered - key 'version' not found");
        return 1;
    }
    JsonValue* version = &vaultRoot->value.object->listeOfPair[indexVersion].value;
    if(version->type != JSON_DECIMAL){
        LOG_ERROR("JSON of the vault altered - value of 'version' is not a decimal");
        return 1;
    }
    version->value.decimal = VERSION_CSHIELD;     // un décimal : rien à allouer, on écrit directement
    return 0;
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
        for(size_t j=0;j<nbOfSearchedTags;j++){
            int found = 0;
            for(size_t i=0;i<nbOfTags;i++){
                if(bt_strcmp(listeOfTags[i],listeOfSearchedTags[j]) == 0){
                    found = 1;
                }
            }
            if(!found){
                return 0;       // un tag cherché manque
            }
        }
        return 1;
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
    int inLink = 0;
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
        if(bt_strii(entry.link,listeOfWord[i]) == 1){
            inLink = 1;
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

    // "app, id, note, link, tags" = 25 caractères au maximum
    char src_str[32] = "";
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
    if(inLink){
        len += (size_t)snprintf(src_str + len,sizeof(src_str) - len,"%slink",sep);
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
    if(objDest == NULL){
        LOG_ERROR("Corrupted pointer (objDest == NULL)");
        return 1;
    }

    JsonValue password_v = initJsonValue(JSON_STRING);
    JsonValue note_v = initJsonValue(JSON_STRING);
    JsonValue link_v = initJsonValue(JSON_STRING);
    JsonValue tags_v = initJsonValue(JSON_ARRAY);
    if(newJsonArray(&tags_v)){
        LOG_ERROR("Creation of an array failed (newJsonArray)");
        return 1;
    }
    JsonValue password_history_v = initJsonValue(JSON_ARRAY);
    if(newJsonArray(&password_history_v)){
        LOG_ERROR("Creation of an array failed (newJsonArray)");
        freeValue(&tags_v);
        return 1;
    }
    JsonValue created_at_v = initJsonValue(JSON_STRING);
    JsonValue updated_at_v = initJsonValue(JSON_STRING);

    password_v.value.string = emptyString();
    note_v.value.string = emptyString();
    link_v.value.string = emptyString();
    if(password_v.value.string == NULL || note_v.value.string == NULL || link_v.value.string == NULL){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Error while allocating memory (emptyString)");
        return 1;
    }

    char* creationTime = NULL;
    if(getTime(&creationTime)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Impossible to fetch current time (getTime)");
        return 1;
    }
    created_at_v.value.string = creationTime;

    char* updateTime = NULL;
    if(getTime(&updateTime)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Impossible to fetch current time (getTime)");
        return 1;
    }
    updated_at_v.value.string = updateTime;


    if(addToObject(objDest,"password",password_v,0)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"note",note_v,1)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"link",link_v,2)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"tags",tags_v,3)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"password_history",password_history_v,4)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"created_at",created_at_v,5)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    if(addToObject(objDest,"updated_at",updated_at_v,6)){
        bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
        LOG_ERROR("Adding a new value in an object failed (addToObject)");
        return 1;
    }
    bt_multiFreeValue(7,&password_v,&note_v,&link_v,&tags_v,&password_history_v,&created_at_v,&updated_at_v);
    return 0;
}

int fillUpWithEntry(JsonObject* obj,const CShieldParams* entry){
    if(obj == NULL){
        LOG_ERROR("Corrupted pointer (obj == NULL)");
        return 1;
    }

    int state = 0;
    if(entry->pwd != NULL){
        state = modPassword(obj,entry->pwd);
        if(state == 1){
            LOG_ERROR("Modification of password failed (modPassword)");
            return 1;
        }else if(state == API_EMPTY_PWD){
            LOG_ERROR("Empty password recorded");
            return API_EMPTY_PWD;
        }
    }

    if(entry->note != NULL){
        size_t indexNote = getIndexFromObjectWithKey(obj,"note");
        if(indexNote == (size_t)-1){
            LOG_ERROR("JSON altered or corrupted, key 'note' not found");
            return 1;
        }
        JsonValue note_v;
        if(newJsonString(&note_v,entry->note)){
            LOG_ERROR("newJsonValue failed (newJsonString(&note_v,entry->note))");
            return 1;
        }
        freeValue(&obj->listeOfPair[indexNote].value);
        obj->listeOfPair[indexNote].value = note_v;
    }

    if(entry->link != NULL){
        size_t indexLink = getIndexFromObjectWithKey(obj,"link");
        if(indexLink == (size_t)-1){
            LOG_ERROR("JSON altered or corrupted, key 'link' not found");
            return 1;
        }
        JsonValue link_v;
        if(newJsonString(&link_v,entry->link)){
            LOG_ERROR("newJsonValue failed (newJsonString(&link_v,entry->link))");
            return 1;
        }
        freeValue(&obj->listeOfPair[indexLink].value);
        obj->listeOfPair[indexLink].value = link_v;
    }

    if(entry->tags.items != NULL){
        size_t indexTags = getIndexFromObjectWithKey(obj,"tags");
        if(indexTags == (size_t)-1){
            LOG_ERROR("JSON altered or corrupted, key 'tags' not found");
            return 1;
        }

        JsonValue newArray = initJsonValue(JSON_ARRAY);
        if(newJsonArray(&newArray)){
            LOG_ERROR("Creation of an array failed (newJsonArray)");
            return 1;
        }
        for(size_t i=0;i< entry->tags.count;i++){
            JsonValue tag_v;
            if(newJsonString(&tag_v,entry->tags.items[i])){
                LOG_ERROR("newJsonValue failed (newJsonString(&tag_v,entry->tags.items[i]))");
                freeValue(&newArray);
                return 1;
            }
            state = addToArray(newArray.value.array,tag_v,i);
            freeValue(&tag_v);
            if(state){
                freeValue(&newArray);
                LOG_ERROR("Adding a new value in an array failed (addToArray)");
                return 1;
            }
        }
        freeValue(&obj->listeOfPair[indexTags].value);
        obj->listeOfPair[indexTags].value = newArray;
    }
    return 0;
}

static char* emptyString(void){
    return calloc(1,sizeof(char));
}
