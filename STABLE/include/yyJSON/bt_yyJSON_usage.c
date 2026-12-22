#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "bt_yyJSON_usage.h"
#include "bt_string.h"

#include "yyjson.h"

#define DEBUG_VALUE 0

#define JSON_MAX_DEPTH 512

// Place réservée devant chaque bloc donné à yyjson, pour y noter sa taille (16 : garde l'alignement de malloc)
#define YY_HEADER 16

// Interne : "static" rend ces fonctions invisibles en dehors de ce fichier.
static int cpyValue(JsonValue* dest,JsonValue* src);
static int cpyObject(JsonObject* dest,JsonObject* src);
static int cpyArray(JsonArray* dest,JsonArray* src);
static void freeObject(JsonObject *obj);
static void freeArray(JsonArray *ary);
static int isEqualValue(JsonValue value1,JsonValue value2);
static int isEqualObject(JsonObject* object1,JsonObject* object2);
static int isEqualArray(JsonArray* array1,JsonArray* array2);
static size_t findKey(JsonObject* obj, char* storedKey, size_t* sortedPos);
static void setParent(JsonValue child,JsonValue parent,char* key);
static int bt_qsort(char** list,size_t size);
static int bt_dichotomie(char** list, size_t size, char* key, size_t* pos,int* found);
static void swap(char** str1,char** str2);
static void* bt_realloc(void *oldMemory ,size_t oldSize,size_t newSize);
static void debug(char* str);
static int loadJson(char** dest,FILE* file);
static long getSize(FILE* file);
static void* yyMalloc(void* ctx,size_t size);
static void* yyRealloc(void* ctx,void* ptr,size_t oldSize,size_t size);
static void yyFree(void* ctx,void* ptr);

// Mémoire de yyjson : comme malloc / realloc / free, mais effacée avant d'être rendue (elle contient le coffre en clair)
static const yyjson_alc yyAlc = {yyMalloc,yyRealloc,yyFree,NULL};

//////////////////////////////////////////// conversion ////////////////////////////////////////////

static int yyToValue(JsonValue* dest,yyjson_val* src,int depth){
    if(depth > JSON_MAX_DEPTH){
        return 1;
    }

    // 1. Les types simples
    if(yyjson_is_null(src)){
        return newJsonNull(dest);
    }
    if(yyjson_is_bool(src)){
        return newJsonBool(dest,yyjson_get_bool(src));
    }
    if(yyjson_is_int(src)){
        return newJsonNumber(dest,yyjson_get_sint(src));
    }
    if(yyjson_is_real(src)){
        return newJsonDecimal(dest,yyjson_get_real(src));
    }
    if(yyjson_is_str(src)){
        if(strlen(yyjson_get_str(src)) != yyjson_get_len(src)){     // \u0000 : la chaîne serait coupée
            return 1;
        }
        return newJsonString(dest,(char*)yyjson_get_str(src));
    }

        size_t i, max;
    yyjson_val *key, *val;

    // 2. Tableau : on convertit chaque élément puis on l'ajoute
    if(yyjson_is_arr(src)){
        if(newJsonArray(dest)){
            return 1;
        }
        yyjson_arr_foreach(src,i,max,val){
            JsonValue enfant;
            if(yyToValue(&enfant,val,depth + 1)){
                freeValue(dest);
                return 1;
            }
            int state = addToArray(dest->value.array,enfant,i);
            freeValue(&enfant);         // addToArray en a fait une copie
            if(state){
                freeValue(dest);
                return 1;
            }
        }
        return 0;
    }

    // 3. Objet : pareil que le tableau, avec une clé en plus
    if(yyjson_is_obj(src)){
        if(newJsonObject(dest)){
            return 1;
        }
        yyjson_obj_foreach(src,i,max,key,val){
            if(strlen(yyjson_get_str(key)) != yyjson_get_len(key)){
                freeValue(dest);
                return 1;
            }
            JsonValue enfant;
            if(yyToValue(&enfant,val,depth + 1)){
                freeValue(dest);
                return 1;
            }
            int state = addToObject(dest->value.object,(char*)yyjson_get_str(key),enfant,i);
            freeValue(&enfant);
            if(state){
                freeValue(dest);
                return 1;
            }
        }
        return 0;
    }

    return 1;       // type inconnu
}

//////////////////////////////////////////// lecture (yyjson) ////////////////////////////////////////////

JsonValue initCsonFromFile(char* path){
    JsonValue json = initJsonValue(JSON_ERROR);
    int state;

    if(path == NULL){
        json.value.string = "path is NULL";
        return json;
    }

    FILE* file = fopen(path, "rb");
    if(file == NULL){
        json.value.string = "cannot open file";
        return json;
    }
    // Sans tampon : sinon fread passe par un bloc interne de stdio, que fclose libère sans l'effacer
    // (tout le coffre y resterait en clair). À faire avant toute lecture du fichier.
    setvbuf(file, NULL, _IONBF, 0);

    char* json_str = NULL;
    state = loadJson(&json_str, file);
    if(state == 1) {
        json.value.string = "cannot load file";
        fclose(file);
        free(json_str);
        return json;
    }else if(state == 2){
        json.value.string = "NUL byte in file";
        fclose(file);
        free(json_str);
        return json;
    }
    fclose(file);
    
    size_t fileSize = bt_strlen(json_str);

    json = initCson(json_str);

    stringToZero(json_str, fileSize);
    free(json_str);
    return json;
}

JsonValue initCson(char* json){
    JsonValue v = initJsonValue(JSON_ERROR);
    if(json == NULL){
        v.value.string = "json is NULL";
        return v;
    }

    // 1. Texte -> yyjson
    yyjson_doc* doc = yyjson_read_opts(json,bt_strlen(json),YYJSON_READ_ALLOW_BOM,&yyAlc,NULL);
    if(doc == NULL){
        v.value.string = "invalid JSON";
        return v;
    }

    // 2. yyjson -> JsonValue
    if(yyToValue(&v,yyjson_doc_get_root(doc),0)){
        v = initJsonValue(JSON_ERROR);
        v.value.string = "conversion failed (duplicate key, too deep or out of memory)";
    }

    // 3. On libère yyjson
    yyjson_doc_free(doc);
    return v;
}

// Copie une JsonValue dans doc. Renvoie la valeur yyjson, ou NULL si erreur (doc libère tout)
static yyjson_mut_val* valueToYy(yyjson_mut_doc* doc,JsonValue src){
    // 1. Les types simples
    if(src.type == JSON_NULL){
        return yyjson_mut_null(doc);
    }
    if(src.type == JSON_BOOL){
        return yyjson_mut_bool(doc,src.value.integer != 0);
    }
    if(src.type == JSON_NUMBER){
        return yyjson_mut_sint(doc,src.value.integer);
    }
    if(src.type == JSON_DECIMAL){
        return yyjson_mut_real(doc,src.value.decimal);
    }
    if(src.type == JSON_STRING){
        return yyjson_mut_strcpy(doc,src.value.string);
    }

    // 2. Tableau
    if(src.type == JSON_ARRAY){
        yyjson_mut_val* tab = yyjson_mut_arr(doc);
        for(size_t i=0;i<src.value.array->nbOfElement;i++){
            yyjson_mut_val* enfant = valueToYy(doc,src.value.array->listeOfValue[i]);
            if(!yyjson_mut_arr_append(tab,enfant)){
                return NULL;
            }
        }
        return tab;
    }

    // 3. Objet
    if(src.type == JSON_OBJECT){
        yyjson_mut_val* obj = yyjson_mut_obj(doc);
        for(size_t i=0;i<src.value.object->nbOfElement;i++){
            yyjson_mut_val* cle = yyjson_mut_strcpy(doc,src.value.object->listeOfPair[i].key);
            yyjson_mut_val* enfant = valueToYy(doc,src.value.object->listeOfPair[i].value);
            if(!yyjson_mut_obj_add(obj,cle,enfant)){
                return NULL;
            }
        }
        return obj;
    }

    return NULL;    // JSON_ERROR ou type inconnu
}

//////////////////////////////////////////// écriture (yyjson) ////////////////////////////////////////////

int fprintfValue(FILE* file, JsonValue value){
    if(file == NULL){
        return 1;
    }
    char* texte = NULL;
    if(sprintfValue(&texte,value)){
        return 1;
    }
    size_t taille = bt_strlen(texte);
    size_t ecrit = fwrite(texte,1,taille,file);
    stringToZero(texte,taille);
    free(texte);
    return ecrit != taille;
}

int sprintfValue(char** dest, JsonValue value){
    if(dest == NULL || *dest != NULL){
        return 1;
    }

    // 1. JsonValue -> yyjson
    yyjson_mut_doc* doc = yyjson_mut_doc_new(&yyAlc);
    if(doc == NULL){
        return 1;
    }
    yyjson_mut_val* root = valueToYy(doc,value);
    if(root == NULL){
        yyjson_mut_doc_free(doc);
        return 1;
    }
    yyjson_mut_doc_set_root(doc,root);

    // 2. yyjson -> texte
    size_t taille = 0;
    char* texte = yyjson_mut_write_opts(doc,YYJSON_WRITE_PRETTY,&yyAlc,&taille,NULL);
    yyjson_mut_doc_free(doc);
    if(texte == NULL){
        return 1;
    }

    // 3. Copie dans un bloc normal : l'appelant le libère avec free, alors que texte doit passer par yyFree
    *dest = malloc(taille + 1);
    if(*dest != NULL){
        memcpy(*dest,texte,taille + 1);     // + 1 : le '\0'
    }
    yyFree(NULL,texte);
    return *dest == NULL;
}

//////////////////////////////////////////// création ////////////////////////////////////////////

JsonValue initJsonValue(JsonType type){
    JsonValue v = {0};
    v.type = type;
    return v;
}

int newJsonObject(JsonValue* dest){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    *dest = initJsonValue(JSON_OBJECT);
    dest->value.object =(JsonObject*)malloc(sizeof(JsonObject));
    if(dest->value.object == NULL){
        fprintf(stderr, "Error : allocation failed while creating an object\n");
        dest->type = JSON_ERROR;
        dest->value.string = "out of memory";
        return 1;
    }
    dest->value.object->nbOfElement = 0;
    dest->value.object->listeOfPair = NULL;
    dest->value.object->capacity = 0;
    dest->value.object->listeOfSortedKey = NULL;
    dest->value.object->parent = initJsonValue(JSON_NULL);
    dest->value.object->key = NULL;

    return 0;
}

int newJsonArray(JsonValue* dest){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    *dest = initJsonValue(JSON_ARRAY);
    dest->value.array = (JsonArray*)malloc(sizeof(JsonArray));
    if(dest->value.array == NULL){
        fprintf(stderr, "Error : allocation failed while creating an array\n");
        dest->type = JSON_ERROR;
        dest->value.string = "out of memory";
        return 1;
    }
    dest->value.array->nbOfElement = 0;
    dest->value.array->listeOfValue = NULL;
    dest->value.array->capacity = 0;
    dest->value.array->parent = initJsonValue(JSON_NULL);
    dest->value.array->key = NULL;

    return 0;
}

int newJsonString(JsonValue* dest,char* str){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    
    *dest = initJsonValue(JSON_STRING);
    dest->value.string = NULL;
    int state;
    
    state = bt_strcpy(&dest->value.string,str);
    if(state){
        fprintf(stderr, "Error : cannot create the string (str is NULL or out of memory)\n");
        dest->type = JSON_ERROR;
        dest->value.string = "out of memory";
        return 1;
    }
    
    return 0;
}

int newJsonNull(JsonValue* dest){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    
    *dest = initJsonValue(JSON_NULL);
    dest->value.integer = 0;
    
    return 0;
}

int newJsonBool(JsonValue* dest,int _bool){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    if(_bool > 1 || _bool < 0){
        fprintf(stderr, "Error : a boolean must be 0 or 1 (got %d)\n", _bool);
        *dest = initJsonValue(JSON_ERROR);
        dest->value.string = "an error occurred in the initialisation of a boolean value (!0 or 1)"; 
        return 1;
    }
    
    *dest = initJsonValue(JSON_BOOL);
    dest->value.integer = _bool;
    
    return 0;
}

int newJsonNumber(JsonValue* dest,long long int _int){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }
    
    *dest = initJsonValue(JSON_NUMBER);
    dest->value.integer = _int;
    
    return 0;
}

int newJsonDecimal(JsonValue* dest,double _dec){
    if(dest == NULL){
        fprintf(stderr, "Error : cannot create the value (dest is NULL)\n");
        return 1;
    }

    if(_dec - _dec != 0.0){
        fprintf(stderr, "Error : NaN or infinity is not allowed in JSON\n");
        *dest = initJsonValue(JSON_ERROR);
        dest->value.string = "NaN or infinity is not allowed";
        return 1;
    }
    
    *dest = initJsonValue(JSON_DECIMAL);
    dest->value.decimal = _dec;
    
    return 0;
}

//////////////////////////////////////////// modification ////////////////////////////////////////////

int addToObject(JsonObject* obj, char* key, JsonValue value,size_t index){
    if(obj == NULL || key == NULL || obj->nbOfElement<index){
        fprintf(stderr, "Error : cannot add to the object (obj or key is NULL, or index out of range)\n");
        return 1;
    }

    char* cpy_key = NULL;
    if(bt_strcpy(&cpy_key, key)){
        fprintf(stderr, "Error : allocation failed while copying the key\n");
        return 1;
    }

    size_t sortedPos;
    if(findKey(obj,cpy_key,&sortedPos) != (size_t)-1){
        fprintf(stderr, "Error : cannot add to the object (the key already exists)\n");
        stringToZero(cpy_key, bt_strlen(cpy_key));
        free(cpy_key);
        return 1;
    }

    JsonValue cpy_value ;
    if(cpyValue(&cpy_value, &value)){
        fprintf(stderr, "Error : cannot add to the object (copy of the value failed)\n");
        stringToZero(cpy_key, bt_strlen(cpy_key));
        free(cpy_key);
        return 1;
    }

    // Plus de case libre : on double la liste. L'agrandir d'une seule case à chaque ajout serait très lent,
    // car bt_realloc recopie et efface toute la liste
    if(obj->nbOfElement == obj->capacity){
        size_t newCapacity = obj->capacity == 0 ? 4 : obj->capacity * 2;
        JsonPair* newListe = (JsonPair*)bt_realloc(obj->listeOfPair, obj->nbOfElement * sizeof(JsonPair), newCapacity * sizeof(JsonPair));
        if(newListe == NULL){
            fprintf(stderr, "Error : allocation failed while adding to the object\n");
            stringToZero(cpy_key, bt_strlen(cpy_key));
            free(cpy_key);
            freeValue(&cpy_value);
            return 1;
        }
        obj->listeOfPair = newListe;
        obj->capacity = newCapacity;
    }
    char** newSorted = (char**)realloc(obj->listeOfSortedKey, (obj->nbOfElement + 1) * sizeof(char*));
    if(newSorted == NULL){
        fprintf(stderr, "Error : allocation failed while adding to the object\n");
        stringToZero(cpy_key, bt_strlen(cpy_key));
        free(cpy_key);
        freeValue(&cpy_value);
        return 1;
    }
    obj->listeOfSortedKey = newSorted;

    for(size_t i = obj->nbOfElement; i > index; i--){
        obj->listeOfPair[i] = obj->listeOfPair[i-1];
    }

    obj->listeOfPair[index].key = cpy_key;
    obj->listeOfPair[index].value = cpy_value;
    for(size_t i = obj->nbOfElement; i > sortedPos; i--){
        obj->listeOfSortedKey[i] = obj->listeOfSortedKey[i-1];
    }
    obj->listeOfSortedKey[sortedPos] = cpy_key;
    obj->nbOfElement++;

    JsonValue parent = initJsonValue(JSON_OBJECT);
    parent.value.object = obj;
    setParent(cpy_value,parent,cpy_key);

    return 0;
}

int addToArray(JsonArray* ary, JsonValue value, size_t index){
    if(ary == NULL || ary->nbOfElement < index){
        fprintf(stderr, "Error : cannot add to the array (ary is NULL or index out of range)\n");
        return 1;
    }

    JsonValue cpy_value;
    if(cpyValue(&cpy_value, &value)){
        fprintf(stderr, "Error : cannot add to the array (copy of the value failed)\n");
        return 1;
    }

    // Plus de case libre : on double la liste. L'agrandir d'une seule case à chaque ajout serait très lent,
    // car bt_realloc recopie et efface toute la liste
    if(ary->nbOfElement == ary->capacity){
        size_t newCapacity = ary->capacity == 0 ? 4 : ary->capacity * 2;
        JsonValue* newListe = (JsonValue*)bt_realloc(ary->listeOfValue, ary->nbOfElement * sizeof(JsonValue), newCapacity * sizeof(JsonValue));
        if(newListe == NULL){
            fprintf(stderr, "Error : allocation failed while adding to the array\n");
            freeValue(&cpy_value);
            return 1;
        }
        ary->listeOfValue = newListe;
        ary->capacity = newCapacity;
    }

    for(size_t i = ary->nbOfElement; i > index; i--){
        ary->listeOfValue[i] = ary->listeOfValue[i-1];
    }
    ary->listeOfValue[index] = cpy_value;
    ary->nbOfElement++;

    JsonValue parent = initJsonValue(JSON_ARRAY);
    parent.value.array = ary;
    setParent(cpy_value,parent,NULL);

    return 0;
}

int removeFromObject(JsonObject* obj, size_t index){
    if(obj == NULL || index >= obj->nbOfElement){
        fprintf(stderr, "Error : cannot remove from the object (obj is NULL or index out of range)\n");
        return 1;
    }

    size_t pos;
    int found = 0;
    bt_dichotomie(obj->listeOfSortedKey, obj->nbOfElement, obj->listeOfPair[index].key, &pos, &found);
    if(found){
        for(size_t i = pos; i < obj->nbOfElement - 1; i++){
            obj->listeOfSortedKey[i] = obj->listeOfSortedKey[i + 1];
        }
    }

    stringToZero(obj->listeOfPair[index].key, bt_strlen(obj->listeOfPair[index].key));
    free(obj->listeOfPair[index].key);
    freeValue(&obj->listeOfPair[index].value);

    for(size_t i = index; i < obj->nbOfElement - 1; i++){
        obj->listeOfPair[i] = obj->listeOfPair[i + 1];
    }

    // La dernière case ne sert plus, mais contient encore une copie de l'élément décalé : on l'efface
    obj->nbOfElement--;
    stringToZero((char*)&obj->listeOfPair[obj->nbOfElement], sizeof(JsonPair));

    if(obj->nbOfElement == 0){
        free(obj->listeOfPair);
        free(obj->listeOfSortedKey);
        obj->listeOfPair = NULL;
        obj->capacity = 0;
        obj->listeOfSortedKey = NULL;
    }else{
        char** tmp = realloc(obj->listeOfSortedKey,obj->nbOfElement * sizeof(char*));
        if(tmp != NULL){    
            obj->listeOfSortedKey = tmp;
        }
    }

    return 0;
}

int removeFromArray(JsonArray* ary, size_t index){
    if(ary == NULL || index >= ary->nbOfElement){
        fprintf(stderr, "Error : cannot remove from the array (ary is NULL or index out of range)\n");
        return 1;
    }

    freeValue(&ary->listeOfValue[index]);

    for(size_t i = index; i < ary->nbOfElement - 1; i++){
        ary->listeOfValue[i] = ary->listeOfValue[i + 1];
    }

    // La dernière case ne sert plus, mais contient encore une copie de l'élément décalé : on l'efface
    ary->nbOfElement--;
    stringToZero((char*)&ary->listeOfValue[ary->nbOfElement], sizeof(JsonValue));

    if(ary->nbOfElement == 0){
        free(ary->listeOfValue);
        ary->listeOfValue = NULL;
        ary->capacity = 0;
    }

    return 0;
}

int modifyObject(JsonObject* obj,JsonPair paire,size_t index){
    if(obj == NULL || index >= obj->nbOfElement){
        fprintf(stderr, "Error : cannot modify the object (obj is NULL or index out of range)\n");
        return 1;
    }

    JsonPair newPair;
    newPair.key = NULL;
    if(bt_strcpy(&newPair.key,paire.key)){
        fprintf(stderr, "Error : cannot modify the object (key is NULL or out of memory)\n");
        return 1;
    }

    size_t sortedPos;
    size_t isFound = findKey(obj,newPair.key,&sortedPos);
    if(isFound != (size_t)-1 && isFound != index){
        fprintf(stderr, "Error : cannot modify the object (the key already exists at another index)\n");
        stringToZero(newPair.key, bt_strlen(newPair.key));
        free(newPair.key);
        return 1;
    }

    if(cpyValue(&newPair.value,&paire.value)){
        fprintf(stderr, "Error : cannot modify the object (copy of the value failed)\n");
        stringToZero(newPair.key, bt_strlen(newPair.key));
        free(newPair.key);
        return 1;
    }

    int found = 0;
    size_t pos;
    bt_dichotomie(obj->listeOfSortedKey, obj->nbOfElement, obj->listeOfPair[index].key, &pos, &found);
    if(found){
        for(size_t i = pos; i < obj->nbOfElement - 1; i++){
            obj->listeOfSortedKey[i] = obj->listeOfSortedKey[i + 1];
        }
    }

    bt_dichotomie(obj->listeOfSortedKey, obj->nbOfElement - 1, newPair.key, &pos, &found);
    for(size_t i = obj->nbOfElement - 1; i > pos; i--){
        obj->listeOfSortedKey[i] = obj->listeOfSortedKey[i-1];
    }
    obj->listeOfSortedKey[pos] = newPair.key;

    stringToZero(obj->listeOfPair[index].key, bt_strlen(obj->listeOfPair[index].key));
    free(obj->listeOfPair[index].key);
    freeValue(&obj->listeOfPair[index].value);
    obj->listeOfPair[index] = newPair;

    JsonValue parent = initJsonValue(JSON_OBJECT);
    parent.value.object = obj;
    setParent(newPair.value,parent,newPair.key);

    return 0;
}

//////////////////////////////////////////// accès ////////////////////////////////////////////

size_t getIndexFromObjectWithKey(JsonObject* obj,char* key){
    if(obj == NULL){
        return (size_t)-1;
    }

    // les clés sont stockées en texte normal (décodé) : simple copie, comparée telle quelle
    char* cpy_key = NULL;
    if(bt_strcpy(&cpy_key, key)){
        fprintf(stderr, "Error : cannot search the key (key is NULL or out of memory)\n");
        return (size_t)-1;
    }
    size_t sortedPos;
    size_t index = findKey(obj,cpy_key,&sortedPos);
    stringToZero(cpy_key, bt_strlen(cpy_key));
    free(cpy_key);

    return index;
}

size_t getIndexFromArray(JsonArray* ary,JsonValue target){
    if(ary == NULL){
        return (size_t) -1;
    }

    for(size_t i = 0;i<ary->nbOfElement;i++){
        if(isEqualValue(ary->listeOfValue[i],target)){
            return i;
        }
    }
    return (size_t) -1;
}

JsonValue getParent(JsonValue child){
    if(child.type == JSON_OBJECT && child.value.object != NULL){
        return child.value.object->parent;
    }else if(child.type == JSON_ARRAY && child.value.array != NULL){
        return child.value.array->parent;
    }
    return initJsonValue(JSON_NULL);
}

char* getKey(JsonValue child){
    if(child.type == JSON_OBJECT && child.value.object != NULL){
        return child.value.object->key;
    }else if(child.type == JSON_ARRAY && child.value.array != NULL){
        return child.value.array->key;
    }
    return NULL;
}

int unescapeString(char** dest, char* src){
    if(dest == NULL || src == NULL || *dest != NULL){
        return 1;
    }
    return bt_strcpy(dest,src);
}

//////////////////////////////////////////// libération ////////////////////////////////////////////

void freeValue(JsonValue* value){
    switch(value->type){
        case JSON_BOOL:
        case JSON_DECIMAL:
        case JSON_NUMBER:
            stringToZero((char*)&value->value, sizeof(value->value));
            break;
        case JSON_NULL:
        case JSON_ERROR:
        break;
        case JSON_STRING:
        case JSON_EXPONENTIAL:{
            stringToZero(value->value.string, bt_strlen(value->value.string));
            free(value->value.string);
        }
        break;
        case JSON_OBJECT:{
            freeObject(value->value.object);
        }
        break;
        case JSON_ARRAY:{
            freeArray(value->value.array);
        }
        break;
    }
    debug("free value\n");
}

static void freeObject(JsonObject *obj){
    if(obj == NULL){
        return;
    }
    for(size_t i=0;i<obj->nbOfElement;i++){
        stringToZero(obj->listeOfPair[i].key, bt_strlen(obj->listeOfPair[i].key));
        free(obj->listeOfPair[i].key);
        freeValue(&obj->listeOfPair[i].value);
    }

    free(obj->listeOfPair);
    free(obj->listeOfSortedKey);
    free(obj);
    debug("free obj\n");
}

static void freeArray(JsonArray *ary){
    if(ary == NULL){
        return;
    }
    for(size_t i = 0; i < ary->nbOfElement; i++){
        freeValue(&ary->listeOfValue[i]);
    }
    free(ary->listeOfValue);
    free(ary);
    debug("free ary\n");
}

// volatile : le compilateur n'a pas le droit de supprimer ces écritures,
// même si le bloc est libéré juste après et que personne ne relit les zéros
void stringToZero(char* str,size_t size){
    if(str == NULL){
        return;
    }
    volatile char* p = str;
    for(size_t i=0;i<size;i++){
        p[i] = 0x00;
    }
}

//////////////////////////////////////////// interne : copie, comparaison, tri ////////////////////////////////////////////

static int cpyValue(JsonValue* dest,JsonValue* src){
    if(dest == NULL ||src == NULL){
        fprintf(stderr, "Error : cannot copy the value (dest or src is NULL)\n");
        return 1;
    }else if(dest == src){
        fprintf(stderr, "Error : cannot copy the value (dest[%p] and src[%p] are the same pointer)\n", (void*)dest, (void*)src);
        return 1;
    }
    int state;

    *dest = initJsonValue(src->type);   // les 8 octets de value à zéro
    switch(dest->type){
        case JSON_NULL :
            dest->value.integer = 0;
        break;
        case JSON_BOOL :
            if(src->value.integer == 1){
                dest->value.integer = 1;
            }else if(src->value.integer == 0){
                dest->value.integer = 0;
            }else{
                dest->type = JSON_ERROR;
                dest->value.string = "invalid boolean";
                return 1;
            }
        break;
        case JSON_NUMBER:
            dest->value.integer = src->value.integer;
        break;
        case JSON_STRING :
            dest->value.string = NULL;
            state = bt_strcpy(&dest->value.string,src->value.string);
            if(state){
                fprintf(stderr, "Error : copy of a string failed\n");
                free(dest->value.string);
                return 1;
            }
        break;
        case JSON_ARRAY :
            dest->value.array = (JsonArray*)malloc(sizeof(JsonArray));
            if(dest->value.array == NULL){
                fprintf(stderr, "Error : allocation failed while copying an array\n");
                *dest = initJsonValue(JSON_ERROR);   // sinon dest resterait un array qui pointe sur NULL
                dest->value.string = "out of memory";
                return 1;
            }
            dest->value.array->nbOfElement = 0;
            dest->value.array->listeOfValue = NULL;
            dest->value.array->capacity = 0;
            dest->value.array->parent = initJsonValue(JSON_NULL);   // la copie n'est encore rangée nulle part
            dest->value.array->key = NULL;

            state = cpyArray(dest->value.array,src->value.array);
            if(state){
                fprintf(stderr, "Error : copy of an array failed\n");
                free(dest->value.array);
                *dest = initJsonValue(JSON_ERROR);
                dest->value.string = "copy failed";
                return 1;
            }
        break;
        case JSON_OBJECT :
            dest->value.object = (JsonObject*)malloc(sizeof(JsonObject));
            if(dest->value.object == NULL){
                fprintf(stderr, "Error : allocation failed while copying an object\n");
                *dest = initJsonValue(JSON_ERROR);   // sinon dest resterait un object qui pointe sur NULL
                dest->value.string = "out of memory";
                return 1;
            }
            dest->value.object->nbOfElement = 0;
            dest->value.object->listeOfPair = NULL;
            dest->value.object->capacity = 0;
            dest->value.object->listeOfSortedKey = NULL;
            dest->value.object->parent = initJsonValue(JSON_NULL);   // la copie n'est encore rangée nulle part
            dest->value.object->key = NULL;

            state = cpyObject(dest->value.object,src->value.object);
            if(state){
                fprintf(stderr, "Error : copy of an object failed\n");
                free(dest->value.object);
                *dest = initJsonValue(JSON_ERROR);
                dest->value.string = "copy failed";
                return 1;
            }
        break;
        case JSON_DECIMAL :
            dest->value.decimal = src->value.decimal;
        break;
        case JSON_EXPONENTIAL :
            dest->value.string = NULL;
            state = bt_strcpy(&dest->value.string,src->value.string);
            if(state){
                fprintf(stderr, "Error : copy of an exponential number failed\n");
                free(dest->value.string);
                return 1;
            }
        break;
        case JSON_ERROR :
            dest->value.string = src->value.string;   // message constant : on copie juste le pointeur
        break;
        default :
            fprintf(stderr, "Error : unknown type\n");
    }
    return 0;
}

static int cpyObject(JsonObject* dest,JsonObject* src){
    if(dest == NULL ||src == NULL){
        fprintf(stderr, "Error : cannot copy the object (dest or src is NULL)\n");
        return 1;
    }
    if(dest == src){
        fprintf(stderr, "Error : cannot copy the object (dest[%p] and src[%p] are the same pointer)\n", (void*)dest, (void*)src);
        return 1;
    }
    int state;

    if(dest->listeOfPair == NULL){
        dest->listeOfPair = (JsonPair*)calloc(src->nbOfElement, sizeof(JsonPair));
        if(dest->listeOfPair == NULL && src->nbOfElement > 0){
            fprintf(stderr, "Error : allocation failed while copying an object\n");
            return 1;
        }
    }else{
        if(dest->listeOfPair != NULL){
            for(size_t i = 0; i < dest->nbOfElement; i++){
                stringToZero(dest->listeOfPair[i].key, bt_strlen(dest->listeOfPair[i].key));
                free(dest->listeOfPair[i].key);
                freeValue(&dest->listeOfPair[i].value);
            }
            free(dest->listeOfPair);
            dest->listeOfPair = NULL;
            dest->capacity = 0;
            free(dest->listeOfSortedKey);
            dest->listeOfSortedKey = NULL;
            dest->nbOfElement = 0;
        }
        dest->listeOfPair = (JsonPair*)calloc(src->nbOfElement, sizeof(JsonPair));
        if(dest->listeOfPair == NULL && src->nbOfElement > 0){
            return 1;
        }
    }

    // Les enfants copiés pointent vers dest, pas vers src
    JsonValue parent = initJsonValue(JSON_OBJECT);
    parent.value.object = dest;

    dest->nbOfElement = src->nbOfElement;
    dest->capacity = src->nbOfElement;
    for(size_t i=0;i<dest->nbOfElement;i++){
        state = bt_strcpy(&dest->listeOfPair[i].key,src->listeOfPair[i].key);
        if(state){
            fprintf(stderr, "Error : copy of a key failed\n");
            for(size_t j = 0; j < i; j++){
                stringToZero(dest->listeOfPair[j].key, bt_strlen(dest->listeOfPair[j].key));
                free(dest->listeOfPair[j].key);
                freeValue(&dest->listeOfPair[j].value);
                
            }
            free(dest->listeOfPair);
            dest->listeOfPair = NULL;
            dest->capacity = 0;
            dest->nbOfElement = 0;
            return 1;
        }

        state = cpyValue(&dest->listeOfPair[i].value,&src->listeOfPair[i].value);
        if(state){
            fprintf(stderr, "Error : copy of the value of a key failed\n");
            stringToZero(dest->listeOfPair[i].key, bt_strlen(dest->listeOfPair[i].key));
            free(dest->listeOfPair[i].key);
            for(size_t j = 0; j < i; j++){
                stringToZero(dest->listeOfPair[j].key, bt_strlen(dest->listeOfPair[j].key));
                free(dest->listeOfPair[j].key);
                freeValue(&dest->listeOfPair[j].value);
                dest->nbOfElement = 0;
            }
            free(dest->listeOfPair);
            dest->listeOfPair = NULL;
            dest->capacity = 0;
            dest->nbOfElement = 0;
            return 1;
        }
        setParent(dest->listeOfPair[i].value,parent,dest->listeOfPair[i].key);
    }

    if(dest->nbOfElement > 0){
        char** cles = (char**)malloc(dest->nbOfElement * sizeof(char*));
        if(cles == NULL){
            fprintf(stderr, "Error : copy of the value of a key failed (sorted list)\n");
            for(size_t j = 0; j < dest->nbOfElement; j++){
                stringToZero(dest->listeOfPair[j].key, bt_strlen(dest->listeOfPair[j].key));
                free(dest->listeOfPair[j].key);
                freeValue(&dest->listeOfPair[j].value);
            }
            free(dest->listeOfPair);
            dest->listeOfPair = NULL;
            dest->capacity = 0;
            dest->nbOfElement = 0;
            return 1;
        }
        for(size_t i=0;i<dest->nbOfElement;i++){
            cles[i] = dest->listeOfPair[i].key;
        }
        bt_qsort(cles, dest->nbOfElement);
        dest->listeOfSortedKey = cles;
    }


    return 0;
}

static int cpyArray(JsonArray* dest,JsonArray* src){
    if(dest == NULL ||src == NULL){
        fprintf(stderr, "Error : cannot copy the array (dest or src is NULL)\n");
        return 1;
    }
    if(dest == src){
        fprintf(stderr, "Error : cannot copy the array (dest[%p] and src[%p] are the same pointer)\n", (void*)dest, (void*)src);
        return 1;
    }
    int state;

    // dest contient déjà des valeurs -> on les libère, sa liste peut être plus petite que src
    if(dest->listeOfValue != NULL){
        for(size_t i = 0; i < dest->nbOfElement; i++){
            freeValue(&dest->listeOfValue[i]);
        }
        free(dest->listeOfValue);
        dest->listeOfValue = NULL;
        dest->capacity = 0;
        dest->nbOfElement = 0;
    }

    dest->listeOfValue = (JsonValue*)calloc(src->nbOfElement,sizeof(JsonValue));
    if(dest->listeOfValue == NULL && src->nbOfElement > 0){
        fprintf(stderr, "Error : allocation failed while copying an array\n");
        return 1;
    }

    // Les enfants copiés pointent vers dest, pas vers src
    JsonValue parent = initJsonValue(JSON_ARRAY);
    parent.value.array = dest;

    dest->nbOfElement = src->nbOfElement;
    dest->capacity = src->nbOfElement;
    for(size_t i=0; i < src->nbOfElement; i++){
        state = cpyValue(&dest->listeOfValue[i],&src->listeOfValue[i]);
        if(state){
            fprintf(stderr, "Error : copy of an array element failed\n");
            for(size_t j = 0; j < i; j++){
                freeValue(&dest->listeOfValue[j]);
            }
            // On laisse dest vide et cohérent (sinon double free au prochain freeArray)
            free(dest->listeOfValue);
            dest->listeOfValue = NULL;
            dest->capacity = 0;
            dest->nbOfElement = 0;
            return 1;
        }
        setParent(dest->listeOfValue[i],parent,NULL);
    }

    return 0;
}

static int isEqualValue(JsonValue value1,JsonValue value2){
    if(value1.type != value2.type){
        return 0;
    }

    switch(value1.type){
        case JSON_NULL:
        case JSON_BOOL:
        case JSON_NUMBER:
            return value1.value.integer == value2.value.integer;
        break;
        case JSON_STRING:
        case JSON_EXPONENTIAL:
            if(bt_strcmp(value1.value.string,value2.value.string) == 0){
                return 1;
            }else{
                return 0;
            }
        break;
        case JSON_ARRAY:
            return isEqualArray(value1.value.array,value2.value.array);
        break;
        case JSON_OBJECT:
            return isEqualObject(value1.value.object,value2.value.object);
        break;
        case JSON_DECIMAL:
            return value1.value.decimal == value2.value.decimal;
        break;
        case JSON_ERROR:
            return 0;
        break;
    }
    return 0;
}

static int isEqualObject(JsonObject* object1,JsonObject* object2){
    if(object1 == NULL || object2 == NULL){
        return 0;
    }
    if(object1->nbOfElement != object2->nbOfElement){
        return 0;
    }

    for(size_t i = 0;i<object1->nbOfElement;i++){
        if(bt_strcmp(object1->listeOfPair[i].key,object2->listeOfPair[i].key) != 0 || isEqualValue(object1->listeOfPair[i].value,object2->listeOfPair[i].value) == 0){
            return 0;
        }
    }
    return 1;
}

static int isEqualArray(JsonArray* array1,JsonArray* array2){
    if(array1 == NULL || array2 == NULL){
        return 0;
    }
    if(array1->nbOfElement != array2->nbOfElement){
        return 0;
    }

    for(size_t i = 0;i<array1->nbOfElement;i++){
        if(isEqualValue(array1->listeOfValue[i],array2->listeOfValue[i]) == 0){
            return 0;
        }
    }
    return 1;
}

// Cherche une clé telle qu'elle est stockée (texte normal).
static size_t findKey(JsonObject* obj, char* storedKey, size_t* sortedPos){
    int found = 0;   // reste à 0 si bt_dichotomie s'arrête sur une erreur
    bt_dichotomie(obj->listeOfSortedKey, obj->nbOfElement, storedKey, sortedPos, &found);

    if(!found){
        return (size_t)-1;
    }else{
        for(size_t i=0;i<obj->nbOfElement;i++){
            if(obj->listeOfPair[i].key == obj->listeOfSortedKey[*sortedPos]){
                return i;
            }
        }
    }
    return (size_t)-1;
}

static void setParent(JsonValue child,JsonValue parent,char* key){
    if(child.type == JSON_OBJECT){
        child.value.object->parent = parent;
        child.value.object->key = key;
    }else if(child.type == JSON_ARRAY){
        child.value.array->parent = parent;
        child.value.array->key = key;
    }
}

static int bt_qsort(char** list,size_t size){
    if(list == NULL){
        return 1;
    }else if(size <2){
        return 0;
    }

    swap(&list[size/2], &list[size-1]);
    char* pivot = list[size-1];
    size_t i = 0;
    for(size_t j=0;j<=size-2;j++){
        int state = bt_strcmp(list[j],pivot);
        if(state < 0){
            swap(&list[i],&list[j]);
            i++;
        }else if(state > 0){

        }else{

        }
    }
    swap(&list[i],&list[size-1]);

    size_t k = i + 1;                          // la case juste après le pivot
    for(size_t j = i + 1; j < size; j++){      // on regarde ceux de droite un par un
        if(bt_strcmp(list[j],list[i]) == 0){   // égal au pivot ?
            swap(&list[k],&list[j]);           // oui : on le colle au pivot
            k++;                               // le prochain ira dans la case d'après
        }
    }
    
    // On sort la partie de droite
    bt_qsort(list,i);
    // On sort la partie de gauche
    bt_qsort(list + k,size - k);

    return 0;
}

static int bt_dichotomie(char** list, size_t size, char* key, size_t* pos,int* found){
    if((list == NULL && size > 0) || key == NULL || pos == NULL || found == NULL){
        return 1;
    }
    size_t bas = 0;
    size_t haut = size;
    size_t milieu;
    int state;

    while(bas < haut){
        milieu = bas + (haut - bas) / 2;
        state = bt_strcmp(key, list[milieu]);

        if(state == 0){
            *pos = milieu;
            *found = 1;
            return 0;
        }else if(state < 0){
            haut = milieu;
        }else{
            bas = milieu + 1;
        }
    }

    *pos = bas;
    *found = 0;
    return 0;
}

static void swap(char** str1,char** str2){
    char* buffer = *(str1);
    *(str1) = *(str2);
    *(str2) = buffer;
}

static void* bt_realloc(void *oldMemory ,size_t oldSize,size_t newSize){
    // On crée l'alloc
    char* oldMem = (char*)oldMemory;
    char* newMem = (char*)calloc(newSize,1);
    if(newMem == NULL){
        return NULL;
    }

    // On copie oldMemory dans newMemory
    for(size_t i=0;i<oldSize && i<newSize;i++){
        newMem[i] = oldMem[i];
    }

    // On met tout a 0 pour effacée la trace
    stringToZero(oldMem,oldSize);

    free(oldMem);
    return newMem;
}

static void debug(char* str){

    if(DEBUG_VALUE == 1){
        if(str == NULL){
            printf("\033[38;2;255;0;0m");
            printf("DEBUG!\n");
            printf("\033[0m");
        }else{
            printf("\033[38;2;255;0;0m");
            printf("DEBUG : %s\n",str);
            printf("\033[0m");
        }

    }
}

static int loadJson(char** dest,FILE* file){
    // Détermine la longeur du JSON
    long size = getSize(file); //Rewind -> Retour au debut
    if(size == -1){
        return 1;
    }

    // Si l'allocation de la dest existe alors realloc sinon calloc (Par sécuritée)
    if(*dest == NULL){
        *dest = (char*)calloc((size+1),sizeof(char));
        if((*dest) == NULL){
            return 1;
        }
    }else{
        char* tmp = (char*)realloc(*dest,(size+1)*sizeof(char));
        if(tmp == NULL){
            return 1;
        }
        *dest = tmp;
    }
    // On lit tout le fichier et le décale dans dest
    long read = fread(*dest,1,size,file);
    if(read < size){
        stringToZero(*dest, (size_t)size);
        free(*dest);
        *dest = NULL;
        return 1;
    }
    (*dest)[size] = '\0';
    if((long)bt_strlen(*dest) < size){
        stringToZero(*dest, (size_t)size);   // le texte après l'octet NUL peut contenir des mots de passe
        free(*dest);
        *dest = NULL;
        return 2;
    }
    return 0;
}

static long getSize(FILE* file){
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    rewind(file);
    return size;
}

//////////////////////////////////////////// interne : mémoire de yyjson ////////////////////////////////////////////

// Bloc réel : [taille (YY_HEADER octets)][ce que yyjson utilise]. yyFree ne reçoit pas la taille, elle est donc notée devant.
static void* yyMalloc(void* ctx,size_t size){
    (void)ctx;
    if(size > SIZE_MAX - YY_HEADER){
        return NULL;
    }
    char* bloc = malloc(size + YY_HEADER);
    if(bloc == NULL){
        return NULL;
    }
    memcpy(bloc,&size,sizeof(size));
    return bloc + YY_HEADER;
}

static void yyFree(void* ctx,void* ptr){
    (void)ctx;
    if(ptr == NULL){
        return;
    }
    char* bloc = (char*)ptr - YY_HEADER;
    size_t size;
    memcpy(&size,bloc,sizeof(size));
    stringToZero(ptr,size);
    free(bloc);
}

// Pas le vrai realloc : il pourrait déplacer le bloc sans effacer l'ancien
static void* yyRealloc(void* ctx,void* ptr,size_t oldSize,size_t size){
    void* nouveau = yyMalloc(ctx,size);
    if(nouveau == NULL){
        return NULL;
    }
    if(ptr != NULL){
        memcpy(nouveau,ptr,oldSize < size ? oldSize : size);
        yyFree(ctx,ptr);
    }
    return nouveau;
}
