#ifndef BT_LOG_H
#define BT_LOG_H

// Écrit une ligne dans log/error.log (dossier de l'exécutable). Ne jamais y mettre de secret (pwd, id, note).
void bt_logError(const char* file, int line, const char* func, const char* reason);

// Sans ';' final : file, line et func sont ceux de l'endroit où la macro est utilisée.
#define LOG_ERROR(reason) bt_logError(__FILE__, __LINE__, __func__, reason)

// Écrit une ligne dans le fichier log_action_path de conf.json, seulement si log_action vaut true (sinon ne fait rien).
// methode : '+' ajout, '-' suppression, '*' modification, '!' mot de passe du vault changé, '@' mauvais mot de passe, 'v' vault créé (écrit [+]).
// numberOfModif n'est utilisé que pour '-' (nombre d'entrées supprimées). Ne jamais y mettre de secret (pwd, app, id, note).
void bt_logAction(char methode,char* vault,int numberOfModif);

// Même fichier, pour les actions sur un vault entier. target : fichier JSON ou nouveau nom (ignoré pour 'x', NULL affiche '?').
// methode : 'd' decrypt [>], 'e' encrypt (vault créé) [<], 'E' encrypt --replace (vault remplacé) [<],
//           'x' remove [x], 'r' rename [~], 'c' copy [=]. Ne jamais y mettre de secret.
void bt_logVaultAction(char methode,const char* vault,const char* target);

#endif
