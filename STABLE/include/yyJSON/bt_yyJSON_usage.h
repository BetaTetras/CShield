#ifndef BT_YYJSON_USAGE_H
#define BT_YYJSON_USAGE_H

// Les fonctions de CSON utilisées par CShield, réécrites avec yyjson (mêmes noms et mêmes types).
// Convention : les fonctions qui renvoient un int renvoient 0 si tout va bien, 1 en cas d'erreur.

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

//////////////////////////////////////////// types ////////////////////////////////////////////

// Liste de type que peux prendre un JSON (et le champ de value à lire pour chacun)
typedef enum {
    JSON_NULL,          // null           (rien à lire)
    JSON_BOOL,          // true / false   -> value.integer (1 ou 0)
    JSON_NUMBER,        // entier         -> value.integer (long long)
    JSON_STRING,        // "texte"        -> value.string  (gardé tel quel, échappements compris)
    JSON_ARRAY,         // [ ... ]        -> value.array
    JSON_OBJECT,        // { ... }        -> value.object
    JSON_DECIMAL,       // décimal        -> value.decimal (double)
    JSON_EXPONENTIAL,   // nombre gardé en texte (exposant, ou trop précis pour un double) -> value.string
    JSON_ERROR          // erreur         -> value.string  (message constant, à ne jamais libérer)
} JsonType;

// Pré-déclaration
typedef struct JsonArray JsonArray;
typedef struct JsonObject JsonObject;

// Représentation d'une valeur JSON qui peut étre l'une de ces valeur -> Paire valeur type
typedef struct JsonValue{
    union {
        long long int integer; // ou Binaire
        double decimal; // JSON ne fais pas la diff entre integer et decimal mais la je suis C
        char* string;
        JsonArray* array;   // On file des pointeur pour des soucis de place,
        JsonObject* object; // vue qu'un pointeur c'est toujour 8 octet
    } value;
    JsonType type;
}JsonValue;

typedef struct JsonPair{
    char* key;
    JsonValue value;
}JsonPair;

typedef struct JsonArray{
    size_t nbOfElement;
    size_t capacity;            // interne : nombre de cases réservées dans listeOfValue
    JsonValue * listeOfValue;

    JsonValue parent;
    char* key;
}JsonArray;

typedef struct JsonObject{
    size_t nbOfElement;
    size_t capacity;            // interne : nombre de cases réservées dans listeOfPair
    JsonPair * listeOfPair;

    JsonValue parent;
    char* key;

    char** listeOfSortedKey;
}JsonObject;

//////////////////////////////////////////// lecture ////////////////////////////////////////////

// Lit et valide le fichier JSON `path`. Renvoie la valeur racine (à libérer avec freeValue),
// ou un JSON_ERROR dont value.string explique la cause (un message détaillé est aussi écrit sur stderr).
JsonValue initCsonFromFile(char* path);

// Pareil, mais depuis un texte JSON déjà en mémoire (par exemple un coffre déchiffré).
// Attention : `json` est MODIFIÉ (les espaces hors des strings sont retirés), il doit donc être modifiable :
// un tableau ou un bloc alloué, pas un texte écrit entre guillemets (initCson("{...}") plante).
// initCson ne libère pas `json` et ne l'efface pas : c'est à l'appelant de le faire (stringToZero puis free).
JsonValue initCson(char* json);

// Valeur vide du type demandé, sans allocation. Pour un tableau ou un objet, utiliser plutôt newJsonArray / newJsonObject.
JsonValue initJsonValue(JsonType type);

//////////////////////////////////////////// création ////////////////////////////////////////////
// En cas d'erreur, *dest devient un JSON_ERROR avec un message (sauf si dest est NULL).

int newJsonObject(JsonValue* dest);                    // objet vide {}
int newJsonArray(JsonValue* dest);                     // tableau vide []
int newJsonString(JsonValue* dest, char* str);         // copie de str, échappée au format JSON (" devient \") : relire avec unescapeString
int newJsonNull(JsonValue* dest);
int newJsonBool(JsonValue* dest, int _bool);           // 0 ou 1 uniquement
int newJsonNumber(JsonValue* dest, long long int _int);
int newJsonDecimal(JsonValue* dest, double _dec);      // NaN et infini refusés

//////////////////////////////////////////// modification ////////////////////////////////////////////
// Les valeurs données sont COPIÉES : l'appelant garde (et libère) les siennes.
// Les clés données à addToObject / modifyObject sont échappées comme dans newJsonString.

int addToObject(JsonObject* obj, char* key, JsonValue value, size_t index);  // insère à index (0..nbOfElement), clé déjà présente refusée
int addToArray(JsonArray* ary, JsonValue value, size_t index);               // insère à index (0..nbOfElement)
int removeFromObject(JsonObject* obj, size_t index);                           // supprime et libère la paire à index
int removeFromArray(JsonArray* ary, size_t index);                             // supprime et libère la valeur à index
int modifyObject(JsonObject* obj, JsonPair paire, size_t index);             // remplace la paire à index (clé déjà présente ailleurs refusée)

//////////////////////////////////////////// accès ////////////////////////////////////////////

// Index de la clé `key` (texte normal, échappé comme dans addToObject), ou (size_t)-1 si elle n'existe pas.
size_t getIndexFromObjectWithKey(JsonObject* obj, char* key);

// Index de la première valeur du tableau égale à `target` (même type et même contenu), ou (size_t)-1 si aucune.
// `target` n'est ni copiée ni libérée : si elle vient d'un newJson...(), la libérer soi-même après.
size_t getIndexFromArray(JsonArray* ary, JsonValue target);

// Objet ou tableau qui contient `child`, ou un JSON_NULL s'il n'y en a pas (racine, ou valeur pas encore ajoutée).
// Seuls les objets et les tableaux connaissent leur parent : pour une string, un nombre... c'est toujours JSON_NULL.
// Ce n'est pas une copie : modifier le résultat modifie le vrai parent, et il ne faut pas le libérer.
JsonValue getParent(JsonValue child);

// Clé de `child` dans son objet parent, ou NULL s'il n'en a pas (racine, parent tableau, ou valeur pas encore ajoutée).
// Comme getParent, seulement pour les objets et les tableaux : pour une string, un nombre... c'est toujours NULL.
// Clé stockée (forme JSON, à décoder avec unescapeString) : ne pas la modifier ni la libérer.
// Elle n'est plus valable une fois `child` supprimé ou remplacé.
char* getKey(JsonValue child);

// Décode une string stockée (forme JSON : \" \\ \n \u0041...) vers le texte réel, par exemple un mot de passe.
// *dest doit valoir NULL : il reçoit une nouvelle chaîne, à effacer avec stringToZero puis libérer avec free.
// Les \uXXXX sont décodés en UTF-8 (é, €, et les emojis écrits en paire \ud83d\ude00).
// Renvoie 1 si src est NULL ou mal formée, si elle contient \u0000, ou une moitié de paire seule (\uD800..\uDFFF).
int unescapeString(char** dest, char* src);

//////////////////////////////////////////// écriture ////////////////////////////////////////////

int fprintfValue(FILE* file, JsonValue value);  // écrit dans file. Renvoie 1 si l'écriture a échoué (disque plein...)
// Texte sensible : faire setvbuf(file, NULL, _IONBF, 0) juste après fopen, sinon stdio en garde une copie
// dans un tampon que fclose libère sans l'effacer.

// Même texte que fprintfValue, mais dans un bloc mémoire (pour chiffrer un coffre sans l'écrire en clair sur le disque).
// *dest doit valoir NULL : il reçoit un nouveau texte, alloué en une seule fois à la taille exacte (aucune copie laissée
// en mémoire). À effacer avec stringToZero puis libérer avec free. Renvoie 1 si dest est NULL, *dest pas NULL, ou mémoire pleine.
int sprintfValue(char** dest, JsonValue value);

//////////////////////////////////////////// libération ////////////////////////////////////////////

void freeValue(JsonValue* value);   // libère tout ce que contient la valeur (récursivement)
// Efface (met à 0) les strings, les clés et les nombres avant de les libérer.

// Met à 0 les `size` premiers octets de str, sans que le compilateur puisse supprimer l'effacement.
// À appeler avant free() sur un texte sensible, par exemple le mot de passe rendu par unescapeString.
void stringToZero(char* str, size_t size);

#ifdef __cplusplus
}
#endif

#endif
