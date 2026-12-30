#ifndef GUI_SESSION_H
#define GUI_SESSION_H

#include <stddef.h>

#include "bt_yyJSON_usage.h"

// Couche entre le GUI et le cœur de CShield : ouvrir, sauvegarder et fermer un vault, sans rien afficher ni rien demander
// au clavier. C'est l'équivalent de openVault / parseVault / saveVault / closeVault de cli.c, mais pour un vault qui reste
// ouvert pendant toute la session (le GUI ne redemande pas le mot de passe maître à chaque action).
// Aucune fonction ici n'utilise GTK : ce fichier se teste seul (tests/test.c).

typedef enum{
    CS_OK = 0,
    CS_ERR_SYSTEM,          // erreur interne (détail dans error.log)
    CS_ERR_BAD_PASSWORD,    // mauvais mot de passe maître (bt_logAction '@' déjà fait)
    CS_ERR_EMPTY_PASSWORD,
    CS_ERR_NOT_FOUND,       // le vault n'existe pas
    CS_ERR_TOO_BIG,         // vault >= 64 Mo
    CS_ERR_TAMPERED,        // fichier modifié ou abîmé (tag GCM faux, format, JSON ou structure invalide)
    CS_ERR_VERSION,         // chiffré par une autre version de CShield, ou vault d'un CShield plus récent
    CS_ERR_INVALID_NAME,    // nom de vault invalide (voir isValidVaultName)
    CS_ERR_EXISTS,          // un vault porte déjà ce nom
    CS_ERR_CONFLICT,        // le fichier du vault a changé sur le disque depuis l'ouverture (CLI, autre fenêtre...)
    CS_ERR_INVALID_JSON,    // le JSON importé n'a pas la structure d'un vault (détail dans CsJsonProblem)
    CS_ERR_BAD_PATH         // chemin refusé : caractères non pris en charge, fichier introuvable, dossier inaccessible...
}CsStatus;

typedef struct CsSession CsSession;

// Premier lancement : crée vaults/, log/, .config/ et conf.json à côté de l'exécutable (comme setUp de cli.c).
// Ne fait rien si conf.json existe déjà. 0 si OK, 1 sinon (raison dans error.log).
int cs_setupIfNeeded(void);

// Lit et déchiffre le vault, vérifie sa version et sa structure. *out reçoit la session (à fermer avec cs_sessionClose).
// Le mot de passe est copié : l'appelant efface et libère le sien.
CsStatus cs_sessionOpen(const char* vault,const char* password,CsSession** out);

// Racine JSON du vault ouvert : à passer aux fonctions de bt_api.h. Toujours valide tant que la session est ouverte.
JsonValue* cs_sessionRoot(CsSession* s);
const char* cs_sessionVault(const CsSession* s);

// 1 si password est le mot de passe maître de la session, 0 sinon (comparaison en temps constant).
int cs_sessionCheckPassword(const CsSession* s,const char* password);

// Réécrit le vault : version -> JSON -> chiffrement -> fichier. Refuse (CS_ERR_CONFLICT) si le fichier a changé sur le disque
// depuis la dernière lecture ou écriture de cette session : rien n'est écrasé.
CsStatus cs_sessionSave(CsSession* s,int pbkdf2Iterations);

// Change le mot de passe maître et réécrit le vault, puis ses sauvegardes. En cas d'échec, l'ancien mot de passe reste en place.
// *backupsFailed (si non NULL) : 1 si au moins une sauvegarde garde l'ancien mot de passe (le vault, lui, est bien changé).
CsStatus cs_sessionChangePassword(CsSession* s,const char* newPassword,int pbkdf2Iterations,int* backupsFailed);

// Point de retour avant une modification en plusieurs étapes (modEntry fait une seule action par appel) :
// cs_sessionSnapshot garde une copie du vault en mémoire, cs_sessionRollback la remet en place, cs_sessionDropSnapshot l'efface.
// Sert quand modEntry renvoie 6, 7 ou 8 ("ne pas sauvegarder") : le vault est déjà en partie modifié.
CsStatus cs_sessionSnapshot(CsSession* s);
CsStatus cs_sessionRollback(CsSession* s);
void cs_sessionDropSnapshot(CsSession* s);

// Efface (mot de passe, JSON en clair) et libère tout. s peut être NULL.
void cs_sessionClose(CsSession* s);

// Crée un vault vide chiffré avec password (comme cmdInit de cli.c).
CsStatus cs_vaultCreate(const char* name,const char* password,int pbkdf2Iterations);

/* ---------- Gestion des vaults : decrypt, encrypt, remove, rename et copy de cli.c ----------
   Mêmes vérifications, même ordre, mêmes lignes dans le journal des actions. Aucune ne demande de confirmation :
   c'est au GUI de le faire avant. Les noms et les chemins sont en UTF-8. */

// Pourquoi un JSON importé n'est pas un vault (copies de CShieldIntegrityRes, NULL si sans objet). cs_jsonProblemClear libère.
typedef struct{
    char* message;
    char* app;
    char* id;
    char* field;
}CsJsonProblem;
void cs_jsonProblemClear(CsJsonProblem* problem);

// decrypt : écrit le vault en clair dans <dossier des vaults>/<vault>.json. *jsonPath reçoit ce chemin (à libérer), même
// quand le fichier existe déjà (CS_ERR_EXISTS : rien n'est écrit, le mot de passe n'est pas vérifié).
CsStatus cs_vaultExport(const char* vault,const char* password,char** jsonPath);

// encrypt : crée le vault depuis un fichier JSON. replace : écrase un vault du même nom (sinon CS_ERR_EXISTS).
// *replaced (si non NULL) : 1 si un vault a été remplacé. problem (si non NULL) : rempli quand CS_ERR_INVALID_JSON.
CsStatus cs_vaultImport(const char* jsonPath,const char* vault,const char* password,int replace,int pbkdf2Iterations,
                        int* replaced,CsJsonProblem* problem);

// encrypt -e : écrase le fichier JSON en clair puis le supprime. 0 OK, 1 toujours là, 2 supprimé sans écrasement complet.
int cs_eraseJsonFile(const char* jsonPath);

// remove : vérifie le mot de passe (en mémoire), écrase puis supprime le vault et ses sauvegardes. S'il était le vault par défaut,
// newDefault devient le nouveau ("" ou NULL : plus de vault par défaut) ; ignoré sinon.
// *notOverwritten (si non NULL) : 1 si le fichier a été supprimé sans écrasement complet.
// *backupsFailed (si non NULL) : 1 si au moins une sauvegarde n'a pas pu être effacée.
CsStatus cs_vaultRemove(const char* vault,const char* password,const char* newDefault,int* notOverwritten,int* backupsFailed);

// rename : renomme le fichier et ses sauvegardes, puis default_vault s'il pointait dessus.
// *backupsFailed (si non NULL) : 1 si les sauvegardes sont restées à l'ancien nom.
CsStatus cs_vaultRename(const char* oldName,const char* newName,int* backupsFailed);

// copy : copie le fichier chiffré tel quel (la copie s'ouvre avec le même mot de passe).
CsStatus cs_vaultCopy(const char* vault,const char* newName);

// restore : remplace le vault par sa sauvegarde du jour date ("2026-12-30"), qui doit s'ouvrir avec password.
// CS_ERR_NOT_FOUND : pas de sauvegarde ce jour-là. Sauf CS_OK, le vault n'est pas modifié.
CsStatus cs_vaultRestore(const char* vault,const char* date,const char* password);

/* ---------- Chemins de conf.json (cshield config --vaults_dir_path / --log_action_path) ---------- */

// *problem (si CS_ERR_BAD_PATH) : 2 trop long, 3 vide, 4 pas absolu, 5 caractère interdit (isValidPath),
// 6 dossier inaccessible ou fichier impossible à ouvrir en écriture.
// cs_confSetVaultsFolder : *defaultMissing (si non NULL) vaut 1 quand le vault par défaut n'est pas dans le nouveau dossier.
// Les vaults ne sont pas déplacés (comme la CLI).
CsStatus cs_confSetVaultsFolder(const char* folder,int* problem,int* defaultMissing);
CsStatus cs_confSetActionLogFile(const char* file,int* problem);

#endif
