#ifndef BT_INPUT_H
#define BT_INPUT_H

#include <stddef.h>

int bt_fgetss(char** dest);   // saisie masquée : 0 si OK, 1 en cas d'erreur, 2 si vide, 3 si annulée (Ctrl+C)
// Lit Y ou N (majuscule ou minuscule) : 1 oui, 0 non, 2 réponse invalide. Entrée seule renvoie defaultAnswer (1 ou 0).
int getValidation(int defaultAnswer);
int fgets_safe(char* str);

#endif
