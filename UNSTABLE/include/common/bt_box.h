#ifndef BT_BOX_H
#define BT_BOX_H

#include <stddef.h>

#include "bt_types.h"

// Boîtes d'affichage de shw : cadre gris clair, couleurs ANSI 24 bits, tout en UTF-8.
// Les quatre fonctions renvoient 0 si tout va bien, 1 si un paramètre est invalide (écrit dans error.log).
//
// Règles communes :
//   - show vaut 1 pour afficher les mots de passe en clair, 0 pour les masquer (••••••••).
//   - La largeur suit le terminal (sinon la variable COLUMNS, sinon 80). Un texte trop long est coupé avec « … »,
//     sauf un mot de passe affiché (show = 1) qui n'est jamais coupé : il passe à la ligne dans la fiche, et dans les
//     tableaux les autres colonnes sont réduites en premier.
//   - Si un tableau ne tient toujours pas et que show vaut 0, la colonne Password est retirée.
//   - La colonne Link n'est là que si une entrée a un lien ; elle est retirée en dernier si le tableau est encore trop large.
//   - Les retours à la ligne, tabulations et autres caractères de contrôle d'un champ s'affichent comme des espaces
//     (ils ne peuvent ni casser le cadre ni envoyer de séquence d'échappement au terminal).
//   - Les champs lus sont ceux de CShieldEntry : app, id, pwd (seulement si show = 1), link, note, tags, updated, created et
//     matchingSrc (boîte Word). Ils ne sont jamais modifiés ni copiés.
//   - Les dates sont lues en UTC (comme dans le vault) et affichées en heure locale.
//   - Limite connue : les caractères larges (CJK, emoji) comptent pour une colonne alors qu'ils en occupent deux.

// Fiche d'une entrée (shw --app --id) : lignes Password, Link, Tags, Note, Created, Updated. Dégradé chaud de ligne en ligne,
// libellé plus clair que sa valeur. Lien, tags et note passent à la ligne.
int bt_boxSingleEntry(const CShieldEntry* entry,int show);

// Toutes les entrées d'une app (shw --app) : colonnes ID, Password, Link, Tags, Updated. Dégradé froid de colonne en colonne,
// une ligne sur deux légèrement plus sombre. Le titre est le nom de l'app de la première entrée.
// Avec nbOfEntries = 0, écrit un simple message (pas de boîte).
int bt_boxMultiEntry(const CShieldEntry* entries,size_t nbOfEntries,int show);

// Résultat de shw --tags : colonnes App, ID, Password, Link, Tags, Updated. Dégradé vert menthe vers citron de colonne en
// colonne, comme le tableau multi. tags / nbOfTags sont les tags cherchés, logicalOperator vaut '&' (tous) ou '|'
// (au moins un) : ils servent seulement au titre « Tags: a AND b - 3 entries ».
int bt_boxTagsMatching(const CShieldEntry* entries,size_t nbOfEntries,int show,char** tags,size_t nbOfTags,char logicalOperator);

// Résultat de shw --search : colonnes App, ID, Password, Link, Tags, Updated, Match. Dégradé violet vers magenta de colonne
// en colonne ; Match affiche entry.matchingSrc (par exemple « id, note »), « - » s'il est vide. words / nbOfWords
// sont les mots cherchés, logicalOperator vaut '&' ou '|' (titre « Search: a OR b - 2 entries »).
int bt_boxWordMatching(const CShieldEntry* entries,size_t nbOfEntries,int show,char** words,size_t nbOfWords,char logicalOperator);

// Liste des vaults (CShield vaults) : colonnes Vault, Size (alignée à droite, en B / KB / MB / GB) et Compare, une barre
// proportionnelle au plus gros vault (barre pleine = le plus gros, précise au 1/8 de case, au moins 1/8 pour tout vault non vide).
// Dégradé corail vers or de colonne en colonne, une ligne sur deux légèrement plus sombre. Le titre donne le nombre de
// vaults et leur poids total. names[i] est le nom affiché (sans « .cshield ») et sizes[i] sa taille en octets.
// Si le terminal est trop étroit, la colonne Compare est retirée. Avec nbOfVaults = 0, écrit un simple message (pas de boîte).
// Renvoie 0 si tout va bien, 1 si names ou sizes est NULL alors que nbOfVaults > 0 (écrit dans error.log).
int bt_boxVaults(char** names,const size_t* sizes,size_t nbOfVaults);

// Sauvegardes d'un vault (cshield backups) : colonnes Date, Age (« today », « 1 day », « 12 days ») et Size (alignée à droite).
// names[i] est le nom du fichier (« 2026-12-30.cshield », seule la date est affichée), sizes[i] sa taille en octets. L'ordre est gardé.
// Avec nbOfBackups = 0, écrit un simple message (pas de boîte).
// Renvoie 0 si tout va bien, 1 si vault est NULL, ou si names ou sizes est NULL alors que nbOfBackups > 0 (écrit dans error.log).
int bt_boxBackups(const char* vault,char** names,const size_t* sizes,size_t nbOfBackups);

// Liste des apps (shw sans filtre) : colonnes App, Entries (alignée à droite), IDs et Updated. Dégradé émeraude vers vert
// d'eau de colonne en colonne, une ligne sur deux légèrement plus sombre. Les IDs sont séparés par « , » et coupés avec « … ».
// Une app vide (nbOfEntries = 0) affiche 0, « - » et « - ». Si le terminal est trop étroit, la colonne IDs est retirée.
// Le titre donne le nombre d'apps et d'entrées. Aucun secret : pas de paramètre show.
// Avec nbOfApps = 0, écrit un simple message (pas de boîte). Renvoie 0 si tout va bien, 1 si apps est NULL alors que
// nbOfApps > 0 (écrit dans error.log).
int bt_boxApps(const CShieldAppInfo* apps,size_t nbOfApps);

// Journal des actions (cshield log) : colonnes symbole (couleur selon l'action), Date, Vault et Action en texte neutre
// (date en gris, Vault et Action en gris clair), une ligne sur deux plus sombre. Si le terminal est trop étroit, Vault et Action continuent à la ligne
// dans leur case (rien n'est coupé).
// actions dans l'ordre d'affichage (applyFilterActionLog : le plus récent en premier). total : nombre d'actions avant
// filtre, pour le titre « 4 of 57 actions ». Sans fancy : une ligne par action, sans cadre ni couleur.
// Avec nbOfActions = 0, écrit un simple message. Renvoie 0 si tout va bien, 1 si actions est NULL alors que nbOfActions > 0.
int bt_boxActionLog(const CShieldLogAction* actions,size_t nbOfActions,size_t total);

// Journal des erreurs (cshield log --type error) : colonnes Date, Where (sans le dossier) et Reason, dégradé rouge vers
// saumon. Where et Reason continuent à la ligne dans leur case si le terminal est trop étroit.
// Mêmes règles que bt_boxActionLog (ordre, total, sans fancy, message si vide, valeur de retour).
int bt_boxErrorLog(const CShieldLogError* errors,size_t nbOfErrors,size_t total);

// Historique des mots de passe d'une entrée (shw --app --id --history) : colonnes Set on, Used for, Length et Password.
// Une seule entrée : le tableau a nbOfOldPassword + 1 lignes. La première est le mot de passe actuel (entry->pwd, marqué ●,
// « current »), les suivantes sont entry->password_history, de plus en plus anciens : « Used for » est l'écart en jours avec le
// mot de passe qui l'a remplacé. « Set on » vient de entry->password_history_dates (voir CShieldEntry), et de entry->created pour
// le plus ancien. Dates au format "2026-11-10T09:41:55Z" ou "2026-11-10 09:41:55". Champs lus : app, id (titre app › id),
// pwd, created, password_history, password_history_dates et nbOfOldPassword. Le dégradé est vertical, du bleu ciel (récent) à l'ardoise
// (ancien). Avec show = 0, les mots de passe sont masqués (Length reste visible : pwd et password_history doivent donc être
// remplis même avec show = 0) et la colonne Password disparaît si le terminal est trop étroit ; avec show = 1 ils ne sont
// jamais coupés (la boîte peut alors dépasser le terminal). Sans mot de passe actuel ni ancien, écrit un simple message.
// Renvoie 0 si tout va bien, 1 si entry est NULL ou si password_history / password_history_dates est NULL alors que nbOfOldPassword > 0
// (écrit dans error.log).
int bt_boxPwdHistory(const CShieldEntry* entry,int show);

#endif
