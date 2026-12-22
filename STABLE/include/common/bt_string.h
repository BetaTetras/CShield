#ifndef BT_STRING_H
#define BT_STRING_H

#include <stddef.h>

// Fonctions de chaînes. Les paramètres const ne sont que lus.
size_t bt_strlen(const char* str);                                   // 0 si str est NULL
int bt_strcmp(const char* str1, const char* str2);                    // <0, 0 ou >0 comme strcmp
int bt_strpbrk(const char* str,const char* list);                    // index du 1er caractère de str présent dans list, -1 sinon
int bt_strchr(char* str,char c);
int bt_strchrxt(const char* str,char c,int x);
int bt_strcpybxy(char** dest, const char* src, size_t x, size_t y);   // copie src[x..y] dans *dest
int bt_strcpy(char** dest, const char* src);                         // copie src dans *dest (malloc/realloc)
int bt_strcat(char** str1,const char* str2);
int bt_strrc(char* str,char target,char replacementChar);
int bt_strii(char* str,char* part);
int bt_strtoi(const char* str,int* res);                              // 0 si OK, 1 si ce n'est pas un int valide (*res inchangé)
int isOneOfThemEqual(const char* str, size_t nbrOfElement, ...);  // 1 si str vaut l'une des chaînes suivantes
int bt_cp1252ToUtf8(char** dest,const char* src);
int bt_utf8ToCp1252(char** dest,const char* src);                    // 0 OK, 1 erreur, 2 caractère non représentable
int convertARGV(char* argv[],size_t argc);
int bt_strcoot(char c,char* listeOfChar);

#endif
