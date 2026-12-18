#ifndef BT_LOG_H
#define BT_LOG_H

#include "bt_types.h"

// Écrit une ligne dans log/error.log (dossier de l'exécutable). Ne jamais y mettre de secret (pwd, id, note).
void bt_logError(const char* file, int line, const char* func, const char* reason);

// Sans ';' final : file, line et func sont ceux de l'endroit où la macro est utilisée.
#define LOG_ERROR(reason) bt_logError(__FILE__, __LINE__, __func__, reason)

// Actions passées à bt_logAction (le caractère est aussi le symbole écrit dans le journal : [+], [-]...)
#define ACTION_ADD             '+'     // entrée ajoutée
#define ACTION_DELETE          '-'     // entrée(s) supprimée(s)
#define ACTION_MODIFY          '*'     // entrée modifiée
#define ACTION_VAULT_PWD       '!'     // mot de passe du vault changé
#define ACTION_WRONG_PWD       '@'     // mauvais mot de passe
#define ACTION_VAULT_CREATED   'v'     // vault créé

// Actions passées à bt_logVaultAction (entre crochets : le symbole écrit dans le journal)
#define ACTION_DECRYPT         'd'     // [>] decrypt
#define ACTION_ENCRYPT         'e'     // [<] encrypt, vault créé
#define ACTION_ENCRYPT_REPLACE 'E'     // [<] encrypt --replace, vault remplacé
#define ACTION_REMOVE          'x'     // [x] remove
#define ACTION_RENAME          'r'     // [~] rename
#define ACTION_COPY            'c'     // [=] copy

// Écrit une ligne dans le fichier log_action_path de conf.json, seulement si log_action vaut true (sinon ne fait rien).
// method : '+' ajout, '-' suppression, '*' modification, '!' mot de passe du vault changé, '@' mauvais mot de passe, 'v' vault créé (écrit [v]).
// numberOfModif n'est utilisé que pour '-' (nombre d'entrées supprimées). Ne jamais y mettre de secret (pwd, app, id, note).
void bt_logAction(char method,const char* vault,int numberOfModif);

// Même fichier, pour les actions sur un vault entier. target : fichier JSON ou nouveau nom (ignoré pour 'x', NULL affiche '?').
// method : 'd' decrypt [>], 'e' encrypt (vault créé) [<], 'E' encrypt --replace (vault remplacé) [<],
//           'x' remove [x], 'r' rename [~], 'c' copy [=]. Ne jamais y mettre de secret.
void bt_logVaultAction(char method,const char* vault,const char* target);

// Découpe une ligne du journal des actions : [+] - 2026-12-12 15:27:19 - "vault" - action (avec son '\n' final).
// 0 OK, 1 erreur système, 2 ligne abîmée (à ignorer). date, vault et action sont à libérer dans tous les cas (NULL si pas remplis).
int parseActionLogLine(CShieldLogAction* action,char* line);

// Découpe une ligne du journal des erreurs : [2026-12-01 10:15:22] - Error : file.c:224 func() - reason (avec son '\n' final).
// 0 OK, 1 erreur système, 2 ligne abîmée (à ignorer). date, where et reason sont à libérer dans tous les cas (NULL si pas remplis).
int parseErrorLogLine(CShieldLogError* error,char* line);

// Toutes les actions de log_action_path, de la plus ancienne à la plus récente (même si log_action vaut false). Les lignes abîmées sont sautées.
// 0 OK, 1 erreur système, 2 le fichier n'existe pas ou ne s'ouvre pas. Si 1 ou 2 : *actions NULL et *nbrOfAction 0.
// À libérer : date, vault et action de chaque case, puis *actions.
int getAllActionLog(CShieldLogAction** actions,size_t* nbrOfAction);

// Toutes les erreurs de log/error.log (à côté de l'exécutable), de la plus ancienne à la plus récente. Les lignes abîmées sont sautées.
// 0 OK, 1 erreur système, 2 le fichier n'existe pas ou ne s'ouvre pas (aucune erreur encore écrite). Si 1 ou 2 : *errors NULL et *nbrOfError 0.
// À libérer : date, where et reason de chaque case, puis *errors.
int getAllErrorLog(CShieldLogError** errors,size_t* nbrOfError);

// Remplit filter depuis argv (à partir de argv[2]), options dans n'importe quel ordre. 0 OK, 1 paramètre invalide (WRN affiché).
// Avec --type error, --vault et --action donnent un WRN mais renvoient quand même 0. Rien à libérer (vaults pointe dans argv).
// Options absentes : error et length à -1, vaults et since à NULL, actions à "".
int fillUpFilterLogFromARGV(CShieldLogFilter* filter,char* argv[],int argc);

// Garde les actions de old qui passent tous les filtres : un des vaults de filter.vaults, un des symboles de filter.actions,
// date >= filter.since (le jour compris). Puis filter.length coupe aux plus récentes (-1 : pas de limite).
// *new : du plus récent au plus ancien, chaînes partagées avec old. À libérer : *new seulement (pas ses chaînes).
// old peut être NULL si old_size vaut 0. 0 OK (*new NULL si rien ne passe), 1 erreur système (*new NULL, *new_size 0).
int applyFilterActionLog(CShieldLogFilter filter,CShieldLogAction* old,size_t old_size,CShieldLogAction** new,size_t* new_size);

// Comme applyFilterActionLog, pour le log d'erreur : seuls since et length sont utilisés (vaults et actions ignorés).
// *new : du plus récent au plus ancien, chaînes partagées avec old. À libérer : *new seulement (pas ses chaînes).
// Mêmes valeurs de retour que applyFilterActionLog.
int applyFilterErrorLog(CShieldLogFilter filter,CShieldLogError* old,size_t old_size,CShieldLogError** new,size_t* new_size);

int isValidDate(const char* date);     // 1 si "AAAA-MM-JJ", 0 sinon

#endif

