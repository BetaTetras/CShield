#include "bt_yyJSON_usage.h"

JsonValue initCsonFromFile(char* path){
    //TODO
}

JsonValue initCson(char* json){
    //TODO
}

JsonValue initJsonValue(JsonType type){
    //TODO
}

int newJsonObject(JsonValue* dest){
    //TODO
}

int newJsonArray(JsonValue* dest){
    //TODO
}

int newJsonString(JsonValue* dest, char* str){
    //TODO
}

int newJsonNull(JsonValue* dest){
    //TODO
}

int newJsonBool(JsonValue* dest, int _bool){
    //TODO
}

int newJsonNumber(JsonValue* dest, long long int _int){
    //TODO
}

int newJsonDecimal(JsonValue* dest, double _dec){
    //TODO
}

int addToObject(JsonObject* obj, char* key, JsonValue value, size_t index){
    //TODO
}

int addToArray(JsonArray* ary, JsonValue value, size_t index){
    //TODO
}

int removeFromObject(JsonObject* obj, size_t index){
    //TODO
}

int removeFromArray(JsonArray* ary, size_t index){
    //TODO
}

int modifyObject(JsonObject* obj, JsonPair paire, size_t index){
    //TODO
}

size_t getIndexFromObjectWithKey(JsonObject* obj, char* key){
    //TODO
}

size_t getIndexFromArray(JsonArray* ary, JsonValue target){
    //TODO
}

JsonValue getParent(JsonValue child){
    //TODO
}

char* getKey(JsonValue child){
    //TODO
}

int unescapeString(char** dest, char* src){
    //TODO
}

int fprintfValue(FILE* file, JsonValue value){
    //TODO
}

int sprintfValue(char** dest, JsonValue value){
    //TODO
}

void freeValue(JsonValue* value){
    //TODO
}

void stringToZero(char* str, size_t size){
    //TODO
}
