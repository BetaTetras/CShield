#ifndef BT_PASSWORD_H
#define BT_PASSWORD_H

// Mots de passe : saisie masquée et calcul de leur force.

#define PWD_WEAK 500
#define PWD_MEDIUM 750
#define PWD_STRONG 1000
//      PWD_EXTREME >= 1000

// Saisie masquée : 0 si OK, 1 en cas d'erreur, 2 si vide, 3 si annulée (Ctrl+C).
// showScore 1 : la force du mot de passe s'affiche sous la saisie, à chaque touche (réserver 3 lignes avant la question,
// voir askNewPassword dans cli.c). 0 : saisie simple. Sans effet si l'entrée n'est pas un terminal.
int bt_fgetss(char** dest,int showScore);

int passwordScore(char* password);  // niveau : 0 faible, 1 moyen, 2 fort, 3 extrême
void printScore(int codeScore);     // affiche les barres du niveau renvoyé par passwordScore (-1 : tout en gris)

#endif
