#ifndef GUI_CLIPBOARD_H
#define GUI_CLIPBOARD_H

// Copie un secret (mot de passe) et l'efface du presse-papiers après clearAfterSeconds,
// seulement si personne n'a copié autre chose entre-temps.
// Sous Windows, le secret est aussi exclu de l'historique (Win+V) et de la synchronisation cloud.
void cs_clipboardCopySecret(const char* text,unsigned int clearAfterSeconds);

// Copie un texte qui n'est pas secret (identifiant) : pas d'effacement automatique.
void cs_clipboardCopyPlain(const char* text);

// Efface le presse-papiers s'il contient encore le dernier secret copié par CShield (verrouillage, fermeture).
void cs_clipboardClearSecret(void);

/* gui_clipboard_win32.c (Windows seulement, sans GTK) */
#ifdef _WIN32
// Met text (UTF-8) dans le presse-papiers, exclu de l'historique et du cloud. *sequence reçoit le numéro de version
// du presse-papiers juste après l'écriture. 0 si OK, 1 sinon.
int cs_win32ClipboardSet(const char* text,unsigned long* sequence,int isSecret);
// Vide le presse-papiers si son numéro de version est toujours sequence. 0 si vidé ou déjà changé, 1 en cas d'erreur.
int cs_win32ClipboardClearIf(unsigned long sequence);
#endif

#endif
