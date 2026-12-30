#include <stdlib.h>
#include <stdarg.h>

#include "bt_yyJSON_usage.h"
#include "bt_memory.h"
#include "bt_string.h"

void bt_multiFree(size_t numberToFree,...){
    va_list liste;
    va_start(liste, numberToFree);
    for(size_t i=0;i<numberToFree;i++){
        free(va_arg(liste,void*));
    }
    va_end(liste);
}

void bt_multiFreeValue(size_t numberToFree,...){
    va_list liste;
    va_start(liste, numberToFree);
    for(size_t i=0;i<numberToFree;i++){
        freeValue(&*va_arg(liste,JsonValue*));
    }
    va_end(liste);
}

void bt_deepFree(size_t numberToFree,void** p){
    if(p == NULL){
        return;
    }
    for(size_t i=0;i<numberToFree;i++){
        free(p[i]);
    }
    free(p);
}

void bt_freeCShieldEntry(CShieldEntry *entry){
    nukeString(entry->pwd,bt_strlen(entry->pwd));
    bt_multiFree(8,entry->app,entry->id,entry->pwd,entry->note,entry->link,entry->created,entry->updated,entry->matchingSrc);
    bt_deepFree(entry->nbOfTags,(void**)entry->tags);

    if(entry->password_history != NULL){
        for(size_t i=0;i<entry->nbOfOldPassword;i++){
            nukeString(entry->password_history[i],bt_strlen(entry->password_history[i]));
        }
    }
    bt_deepFree(entry->nbOfOldPassword,(void**)entry->password_history);
    bt_deepFree(entry->nbOfOldPassword,(void**)entry->password_history_dates);

    *entry = (CShieldEntry){0};
}

void bt_freeCShieldAppInfo(CShieldAppInfo* info){
    bt_multiFree(2,info->app,info->updated);
    bt_deepFree(info->nbOfEntries,(void**)info->ids);

    *info = (CShieldAppInfo){0};
}

void bt_freeCShieldConf(CShieldConf* conf){
    if(conf == NULL){
        return;
    }
    bt_multiFree(3,conf->default_vault,conf->log_action_path,conf->vaults_dir_path);
    *conf = (CShieldConf){0};
}

void bt_freeCShieldTermList(CShieldTermList* list){
    if(list == NULL){
        return;
    }
    bt_deepFree(list->count,(void**)list->items);
    list->items = NULL;
    list->count = 0;
}

void bt_freeCShieldParams(CShieldParams* p){
    if(p == NULL){
        return;
    }
    nukeString(p->pwd,bt_strlen(p->pwd));
    free(p->pwd);
    p->pwd = NULL;
    free(p->vault);
    p->vault = NULL;
    bt_freeCShieldTermList(&p->tags);
    bt_freeCShieldTermList(&p->searchedWords);
}

void nukeString(char* str,size_t size){
    volatile char* p = str;
    for(size_t i=0;i<size;i++){
        p[i] = 0x00;
    }
}
