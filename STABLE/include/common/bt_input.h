#ifndef BT_INPUT_H
#define BT_INPUT_H

// Lit Y ou N (majuscule ou minuscule) : 1 oui, 0 non, 2 réponse invalide. Entrée seule renvoie defaultAnswer (1 ou 0).
int getValidation(int defaultAnswer);
int fgets_safe(char* str);

#endif
