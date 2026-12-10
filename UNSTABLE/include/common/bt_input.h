#ifndef BT_INPUT_H
#define BT_INPUT_H

#include <stddef.h>

int bt_fgetss(char** dest);   // saisie masquée : 0 si OK, 1 en cas d'erreur, 2 si vide, 3 si annulée (Ctrl+C)
int getValidation(void);
int fgets_safe(char* str);

#endif
