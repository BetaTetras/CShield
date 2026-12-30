#ifndef GUI_H
#define GUI_H

// GUI de CShield (GTK 4 + libadwaita). Une seule fenêtre : son état est dans la variable globale G.
//
// Fichiers :
//   gui_main.c       démarrage, fenêtre, pages "vaults" et "unlock", travaux en arrière-plan, verrouillage
//   gui_vault_view.c les trois colonnes (apps / identifiants / fiche) et la recherche
//   gui_dialogs.c    fenêtres de dialogue : entrée, nouveau vault, mot de passe maître, préférences, à propos
//   gui_settings.c   réglages propres au GUI (.config/gui.ini)
//   gui_clipboard.c  copie dans le presse-papiers et effacement automatique
//   gui_session.c    ouverture / sauvegarde / fermeture d'un vault, sans GTK

#include <gtk/gtk.h>
#include <adwaita.h>

#include "gui_session.h"
#include "gui_settings.h"
#include "bt_types.h"

typedef struct{
    AdwApplication* app;
    GtkWindow* window;
    AdwToastOverlay* toasts;
    GtkStack* pages;                // "vaults", "unlock", "main"
    CsGuiSettings settings;

    // Page "vaults"
    GtkStack* vaultsStack;          // "list" ou "empty"
    GtkListBox* vaultList;

    // Page "unlock"
    char* vaultName;                // vault choisi (UTF-8)
    GtkLabel* unlockTitle;
    GtkWidget* unlockEntry;         // AdwPasswordEntryRow
    GtkLabel* unlockError;
    GtkWidget* unlockButton;
    GtkStack* unlockButtonStack;    // "label" ou "spinner"

    // Vault ouvert
    CsSession* session;
    int pbkdf2Iterations;
    gboolean busy;                  // un travail tourne en arrière-plan : le cœur n'est pas appelé en même temps
    gboolean quitAfterJob;
    AdwDialog* openDialog;          // dialogue ouvert, fermé au verrouillage

    // Page "main" : trois colonnes
    GtkWidget* mainContent;
    AdwWindowTitle* vaultTitle;
    GtkSearchEntry* search;
    GtkLabel* appsHeading;
    GtkStack* appsStack;            // "list" ou "empty"
    GtkListBox* appsList;
    AdwWindowTitle* idsTitle;
    GtkStack* idsStack;             // "list" ou "empty"
    GtkListBox* idsList;
    GtkStack* detailStack;          // "empty" ou "detail"
    AdwStatusPage* detailEmpty;
    GtkWidget* detailScroll;
    GtkWidget* editButton;
    GtkWidget* deleteButton;
    GtkWidget* busySpinner;

    char* selApp;
    char* selId;
    gboolean rebuilding;            // listes en cours de remplissage : ignorer les changements de sélection

    // Fiche affichée
    GtkLabel* pwdLabel;
    GtkWidget* revealButton;
    gboolean revealed;

    // Recherche : entrées trouvées (sans mot de passe)
    CShieldEntry* results;
    size_t nbOfResults;

    // Verrouillage automatique
    gint64 lastActivity;
    guint autolockSource;
}CsGui;

extern CsGui G;

/* gui_main.c */
typedef void (*CsJobDone)(CsStatus status,gpointer data);
typedef CsStatus (*CsWork)(gpointer data);              // tourne dans un thread : n'appelle jamais GTK
void cs_runWork(CsWork work,CsJobDone done,gpointer data);    // travail long (PBKDF2) en arrière-plan, done ensuite
void cs_runSave(CsJobDone done,gpointer data);          // sauvegarde le vault en arrière-plan
// newPassword : pris en charge (effacé puis libéré). *backupsFailed : 1 si une sauvegarde garde l'ancien mot de passe
void cs_runChangePassword(char* newPassword,int* backupsFailed,CsJobDone done,gpointer data);
void cs_runCreateVault(const char* name,char* password,CsJobDone done,gpointer data);  // password : pris en charge
void cs_toast(const char* message);
AdwToast* cs_toastNew(const char* message);              // notification en texte brut (pas de balisage)
const char* cs_statusMessage(CsStatus status);
char* cs_formatSize(guint64 bytes);                      // "1.2 kB" (g_free)
void cs_showVaults(void);
void cs_refreshVaultList(void);
void cs_showUnlock(const char* vault);
void cs_lock(gboolean showToast);
void cs_refreshIterations(void);
void cs_setOpenDialog(AdwDialog* dialog);
void cs_restoreFocus(void);                           // remet le focus clavier sur la page si personne ne l'a
void cs_applyStyle(void);
void cs_applyTextSize(void);                          // police de base × G.settings.textScale
void cs_wipeAndFree(char* secret);

/* gui_vault_view.c */
GtkWidget* cs_buildMainPage(void);
void cs_viewReset(void);                                 // vide tout (verrouillage)
void cs_viewRefresh(const char* app,const char* id);    // relit le vault et sélectionne app / id (NULL : garde la sélection)
void cs_viewFocusSearch(void);
void cs_viewFocusDefault(void);                       // ligne sélectionnée, sinon la recherche
void cs_viewCopySelectedPassword(void);
// "2026-12-14T09:00:00Z" -> "Dec 14, 2026" (g_free). Sans "Z" à la fin, c'est déjà l'heure d'ici : le jour ne change pas
char* cs_formatDate(const char* iso,gboolean withYear);
char* cs_passwordMarkup(const char* pwd);                // mot de passe coloré (chiffres, symboles) : effacer puis libérer
void cs_toastCopied(const char* what);                   // "<what> copied, cleared in N s" + bouton "Clear Now"

/* gui_dialogs.c */
void cs_dialogEntry(const char* app,const char* id);    // id NULL : nouvelle entrée (app pré-rempli si non NULL)
void cs_dialogDelete(const char* app,const char* id);
void cs_dialogNewVault(void);
void cs_dialogChangePassword(void);
void cs_dialogPreferences(void);
void cs_dialogAbout(void);
// Briques des formulaires, partagées avec gui_manage.c
void cs_presentDialog(AdwDialog* dialog);              // garde le dialogue dans G.openDialog jusqu'à sa fermeture
char* cs_strippedText(GtkWidget* editable);            // texte sans les espaces autour (g_free)
GtkWidget* cs_addErrorGroup(GtkWidget* page);          // étiquette d'erreur en haut de la page, masquée si vide
void cs_setError(GtkWidget* label,const char* message);
AdwDialog* cs_formDialog(const char* title,const char* actionLabel,GtkWidget** actionButton,GtkWidget* content);
GtkWidget* cs_passwordRow(const char* title);          // Entrée = bouton d'action
GtkWidget* cs_strengthRow(GtkWidget* pwdRow);           // force du mot de passe : à ajouter juste après pwdRow
GtkWidget* cs_entryRow(const char* title);

/* gui_manage.c : tout ce que la CLI sait faire en plus */
void cs_dialogRenameVault(const char* vault);           // cshield rename
void cs_dialogCopyVault(const char* vault);             // cshield copy
void cs_dialogBackups(const char* vault);               // cshield backups
void cs_dialogRestoreBackup(const char* vault,const char* date);   // cshield restore (date : "2026-12-30")
void cs_dialogExportVault(const char* vault);           // cshield decrypt
void cs_dialogImportVault(void);                        // cshield encrypt [-e] [-r]
void cs_dialogRemoveVault(const char* vault);           // cshield remove
void cs_setDefaultVaultFromGui(const char* vault);      // cshield config --default_vault
void cs_dialogDeleteApp(const char* app);               // cshield dlt --app <app>
void cs_dialogGenerator(void);                          // cshield gen
void cs_dialogLog(void);                                // cshield log
void cs_dialogLogErrors(void);                          // le même, ouvert sur les erreurs (après un plantage)

#endif
