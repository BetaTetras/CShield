#include <stdint.h>
#include <stdlib.h>
#include <stdarg.h>

#include "bt_string.h"
#include "bt_log.h"

// len = length
size_t bt_strlen(const char* str){
    if(str == NULL){
        return 0;
    }
    size_t i = 0;
    while(str[i] != '\0'){
        i++;
    }
    return i;
}

// cmp = compare
int bt_strcmp(const char* str1,const char* str2){
    if(str1 == NULL && str2 == NULL){
        return 0;
    }else if(str1 == NULL && str2 != NULL){
        return -1;
    }else if(str1 != NULL && str2 == NULL){
        return 1;
    }

    size_t size_1 = bt_strlen(str1);

    for(size_t i=0;i <= size_1;i++){
        unsigned char c1 = (unsigned char)str1[i];
        unsigned char c2 = (unsigned char)str2[i];
        if(c1 == c2){
            continue;
        }else if(c1 > c2){
            return 1;
        }else if(c1 < c2){
            return -1;
        }
    }
    return 0;
}

int bt_strpbrk(const char* str,const char* list){
    size_t len_str = bt_strlen(str);
    size_t len_list = bt_strlen(list);
    for(size_t i = 0;i<len_str;i++){
        for(size_t j=0;j<len_list;j++){
            if(str[i] == list[j]){
                return (int)i;
            }
        }
    }
    return -1;
}

// chr = cherche
int bt_strchr(char* str,char c){
    size_t len_str = bt_strlen(str);
    for(size_t i=0;i<len_str;i++){
        if(str[i] == c){
            return (int)i;
        }
    }
    return -1;
}
// char one of them 
int bt_strcoot(char c,char* listeOfChar){
    size_t len = bt_strlen(listeOfChar);

    for(size_t i = 0;i<len;i++){
        if(listeOfChar[i] == c){
            return 1;
        }
    }

    return 0;
}

// chrxt = cherche x time
int bt_strchrxt(const char* str,char c,int x){
    size_t len_str = bt_strlen(str);
    int y = 0;
    for(size_t i=0;i<len_str;i++){
        if(str[i] == c){
            if(x == y){
                return (int)i;
            }else{
                y++;
            }
        }
    }
    return -1;
}

// cpybxy = copy between x and y
int bt_strcpybxy(char **dest, const char *src, size_t x, size_t y){
    if(src == NULL){
        return 1;
    }

    if (y < x) {
        return 1;
    }

    size_t size = y - x + 2;
    // realloc dans tmp : s'il échoue, *dest garde l'ancien bloc (sinon il fuit)
    char* tmp;
    if (*dest == NULL) {
        tmp = malloc(size);
    } else {
        tmp = realloc(*dest, size);
    }
    if (tmp == NULL) {
        return 1;
    }
    *dest = tmp;

    size_t index = 0;
    for (size_t i = x; i <= y; i++) {
        (*dest)[index] = src[i];
        index++;
    }

    (*dest)[index] = '\0';
    return 0;
}

// cpy = copy
int bt_strcpy(char** dest,const char* src){
    if(src == NULL){
        return 1;
    }
    size_t size = bt_strlen(src) + 1;

    // realloc dans tmp : s'il échoue, *dest garde l'ancien bloc (sinon il fuit)
    char* tmp;
    if (*dest == NULL) {
        tmp = malloc(size);
    } else {
        tmp = realloc(*dest, size);
    }
    if (tmp == NULL) {
        return 1;
    }
    *dest = tmp;

    for(size_t i = 0;i<size;i++){
        (*dest)[i] = src[i];
    }
    (*dest)[size-1] = '\0';
    return 0;
}

// cat = concaténation
int bt_strcat(char** str1,const char* str2){
    if(str1 == NULL || str2 == NULL){
        return 1;
    }
    size_t len_str1 =  bt_strlen(*str1);
    size_t len_str2 = bt_strlen(str2);
    char* tmp = realloc(*str1,(len_str1 + len_str2 + 1) * sizeof(char));
    if(tmp == NULL){
        return 1;
    }
    *str1 = tmp;

    size_t index = 0;
    for(size_t i=len_str1;i<len_str1+len_str2;i++){
        (*str1)[i] = str2[index];
        index++;
    }

    (*str1)[len_str1+len_str2] = '\0';
    return 0;
}

// rc = replace char
int bt_strrc(char* str,char target,char replacementChar){
    if(str == NULL){
        return 1;
    }
    size_t str_len = bt_strlen(str);

    for(size_t i=0;i<str_len;i++){
        if(str[i] == target){
            str[i] = replacementChar;
        }
    }
    return 0;
}

// strii = is inside
int bt_strii(char* str,char* part){
    if(str == NULL || part == NULL){
        return -1;
    }
    size_t len_str = bt_strlen(str);
    size_t len_part = bt_strlen(part);
    if(len_str < len_part || len_part == 0 || len_str == 0){
        return 0;
    }

    size_t index = 0;
    size_t combo = 0;
    for(size_t i=0;i<len_str;i++){
        combo = 0;
        index = i;
        for(size_t j=0;j<len_part;j++){
            char str_c = str[index];
            char part_c = part[j];
            if(str_c >= 'a' && str_c <= 'z'){
                str_c = str_c - 32;
            }
            if(part_c >= 'a' && part_c <= 'z'){
                part_c = part_c - 32;
            }
            // Minuscules accentuées : en UTF-8, "é" = 0xC3 0xA9 et "É" = 0xC3 0x89 (0xB7 = "÷", pas une lettre)
            if(index > 0 && (unsigned char)str[index-1] == 0xC3){
                unsigned char u = (unsigned char)str_c;
                if(u >= 0xA0 && u <= 0xBE && u != 0xB7){
                    str_c = str_c - 32;
                }
            }
            if(j > 0 && (unsigned char)part[j-1] == 0xC3){
                unsigned char u = (unsigned char)part_c;
                if(u >= 0xA0 && u <= 0xBE && u != 0xB7){
                    part_c = part_c - 32;
                }
            }
            // "œ" = 0xC5 0x93 et "Œ" = 0xC5 0x92
            if(index > 0 && (unsigned char)str[index-1] == 0xC5 && (unsigned char)str_c == 0x93){
                str_c = str_c - 1;
            }
            if(j > 0 && (unsigned char)part[j-1] == 0xC5 && (unsigned char)part_c == 0x93){
                part_c = part_c - 1;
            }

            if(str_c == part_c){
                combo++;
                index++;
            }else{
                break;
            }

            if(combo == len_part){
                return 1;
            }
        }
    }
    return 0;
}

// strtoi = string to int
int bt_strtoi(const char* str,int* res){
    if(str == NULL || res == NULL){
        return 1;
    }
    size_t len = bt_strlen(str);
    if(len > 0 && str[len-1] == '\n'){
        len--;
    }
    size_t i = 0;
    int boolNeg = 0;
    if(len > 0 && str[0] == '-'){
        boolNeg = 1;
        i++;
    }
    if(i >= len){
        return 1;       // aucun chiffre : "", "-" ou "\n"
    }

    // On calcule en NÉGATIF : un int va jusqu'à -2147483648, mais seulement jusqu'à +2147483647.
    // Le minimum n'a pas d'équivalent positif.
    int result = 0;
    for(;i<len;i++){
        if(str[i] < '0' || str[i] > '9'){
            return 2;   // caractère invalide
        }
        int digit = str[i] - '0';
        if(result < (INT32_MIN + digit) / 10){
            return 3;   // result * 10 - digit passerait sous INT32_MIN
        }
        result = result * 10 - digit;
    }
    if(boolNeg == 1){
        *res = result;
    }else{
        if(result == INT32_MIN){
            return 3;   // +2147483648 ne tient pas dans un int
        }
        *res = -result;
    }
    return 0;
}

int isOneOfThemEqual(const char* str,size_t nbrOfElement,...){
    va_list liste;
    va_start(liste, nbrOfElement);
    int res = 0;
    for(size_t i=0;i<nbrOfElement;i++){
        if(bt_strcmp(va_arg(liste, const char*),str) == 0){
            res = 1;
            break;
        }
    }
    va_end(liste);
    return res; 
}

// Windows-1252, octets 0x80 à 0x9F : les seuls dont le numéro Unicode n'est pas leur valeur
static const unsigned short cp1252_table[32] = {
    0x20AC,0x0081,0x201A,0x0192,0x201E,0x2026,0x2020,0x2021,
    0x02C6,0x2030,0x0160,0x2039,0x0152,0x008D,0x017D,0x008F,
    0x0090,0x2018,0x2019,0x201C,0x201D,0x2022,0x2013,0x2014,
    0x02DC,0x2122,0x0161,0x203A,0x0153,0x009D,0x017E,0x0178
};

int bt_cp1252ToUtf8(char** dest,const char* src){
    if(dest == NULL || src == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL || src == NULL)");
        return 1;
    }
    const unsigned short* table = cp1252_table;

    size_t len = bt_strlen(src);
    char* out = malloc(3 * len + 1);    // au pire 3 octets par caractère
    if(out == NULL){
        LOG_ERROR("Error while allocating memory (out = malloc)");
        return 1;
    }

    size_t j = 0;
    for(size_t i=0;i<len;i++){
        unsigned char c = (unsigned char)src[i];
        unsigned int code = c;
        if(c >= 0x80 && c <= 0x9F){
            code = table[c - 0x80];
        }

        if(code < 0x80){
            out[j++] = (char)code;
        }else if(code < 0x800){
            out[j++] = (char)(0xC0 | (code >> 6));
            out[j++] = (char)(0x80 | (code & 0x3F));
        }else{
            out[j++] = (char)(0xE0 | (code >> 12));
            out[j++] = (char)(0x80 | ((code >> 6) & 0x3F));
            out[j++] = (char)(0x80 | (code & 0x3F));
        }
    }
    out[j] = '\0';

    free(*dest);
    *dest = out;
    return 0;
}

// Inverse de bt_cp1252ToUtf8 : sert à retrouver le nom d'un fichier sous Windows (noms en Windows-1252 sur le disque).
// 0 si OK, 1 si erreur système, 2 si src n'est pas de l'UTF-8 valide ou contient un caractère absent de Windows-1252 (émoji...)
int bt_utf8ToCp1252(char** dest,const char* src){
    if(dest == NULL || src == NULL){
        LOG_ERROR("Corrupted pointer (dest == NULL || src == NULL)");
        return 1;
    }

    size_t len = bt_strlen(src);
    char* out = malloc(len + 1);    // 1 octet par caractère, jamais plus que l'UTF-8
    if(out == NULL){
        LOG_ERROR("Error while allocating memory (out = malloc)");
        return 1;
    }

    size_t i = 0;
    size_t j = 0;
    while(i < len){
        unsigned char c = (unsigned char)src[i];
        unsigned int code;
        size_t nbOctets;
        if(c < 0x80){
            code = c;
            nbOctets = 1;
        }else if((c & 0xE0) == 0xC0){
            code = c & 0x1F;
            nbOctets = 2;
        }else if((c & 0xF0) == 0xE0){
            code = c & 0x0F;
            nbOctets = 3;
        }else{
            // 4 octets (émojis) ou octet invalide : rien d'équivalent en Windows-1252
            free(out);
            return 2;
        }
        if(i + nbOctets > len){
            free(out);
            return 2;
        }
        for(size_t k=1;k<nbOctets;k++){
            unsigned char suite = (unsigned char)src[i+k];
            if((suite & 0xC0) != 0x80){
                free(out);
                return 2;
            }
            code = (code << 6) | (suite & 0x3F);
        }
        i += nbOctets;

        int octet = -1;
        if(code < 0x80 || (code >= 0xA0 && code <= 0xFF)){
            octet = (int)code;
        }else{
            for(int k=0;k<32;k++){
                if(cp1252_table[k] == code){
                    octet = 0x80 + k;
                    break;
                }
            }
        }
        if(octet == -1){
            free(out);
            return 2;
        }
        out[j++] = (char)octet;
    }
    out[j] = '\0';

    free(*dest);
    *dest = out;
    return 0;
}

// Tout argv passe en UTF-8 (à partir de argv[2] : argv[1] est la commande)
int convertARGV(char* argv[],size_t argc){
    for(size_t i=2;i<argc;i++){
        char* buffer = NULL;
        if(bt_cp1252ToUtf8(&buffer,argv[i])){
            return 1;
        }
        argv[i] = buffer;
    }
    return 0;
}
