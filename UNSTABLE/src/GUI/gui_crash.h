#ifndef GUI_CRASH_H
#define GUI_CRASH_H

/* Traces de plantage du GUI dans log/error.log, au format de LOG_ERROR :
   elles se lisent avec "cshield log --type error" et dans l'onglet Errors du journal.
     - plantage (accès mémoire invalide, abort, division par zéro, instruction illégale...) :
       la cause, les dernières étapes du GUI et la pile d'appels (module+décalage)
     - messages ERROR, CRITICAL et WARNING de GLib, GTK et libadwaita : sous Windows le GUI n'a pas de console,
       sans ça ils sont perdus (ils précèdent souvent un plantage)
   Ce qui ne peut pas être tracé : la fin forcée par Windows ("fail fast", ex. tas corrompu détecté par Windows). */

#ifdef __GNUC__
    #define CS_PRINTF_FORMAT __attribute__((format(printf,1,2)))
#else
    #define CS_PRINTF_FORMAT
#endif

void cs_crashInstall(void);                             // tout au début de main, avant GTK
void cs_crashStep(const char* format,...) CS_PRINTF_FORMAT; // retient une étape : les 6 dernières accompagnent un plantage
int cs_crashLastRunCrashed(void);                       // 1 si le lancement précédent a planté (la marque est effacée)
void cs_crashTestIfAsked(void);                         // CSHIELD_CRASH_TEST=segv|abort|critical : provoque le cas (test)

#endif
