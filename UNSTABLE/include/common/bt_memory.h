#ifndef BT_MEMORY_H
#define BT_MEMORY_H

#include <stddef.h>
#include <stdint.h>
#include "bt_types.h"

void nukeString(char* str,size_t size);
void uint8_tToZero(uint8_t* p_uint8_t,size_t size);   // définie dans AES.c (non déclarée dans AES.h upstream)
void bt_deepFree(size_t numberToFree,void** p);
void bt_multiFree(size_t numberToFree,...);
void bt_multiFreeValue(size_t numberToFree,...);
void bt_freeCShieldEntry(CShieldEntry *entry);
void bt_freeCShieldAppInfo(CShieldAppInfo* info);
void bt_freeCShieldConf(CShieldConf* conf);
void bt_freeCShieldTermList(CShieldTermList* list);   // libère items, remet items à NULL et count à 0
void bt_freeCShieldParams(CShieldParams* p);          // efface (nukeString) puis libère pwd, libère vault, tags et searchedWords

#endif
