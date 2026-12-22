#include "bt_OpenSSL_usage.h"
#include <limits.h>          // INT_MAX
#include <string.h>          // strlen
#include <stdlib.h>          // malloc 
#include <openssl/evp.h>     // PKCS5_PBKDF2_HMAC, EVP_sha256
#include <openssl/hmac.h>    // HMAC
#include <openssl/crypto.h>  // OPENSSL_cleanse
#include <openssl/rand.h>    // RAND_bytes

#include "bt_vault.h"

#define DEFAULT_PBKDF2Tours 600000
#define VERIF_MESSAGE "Say thx to Tetras"

int AES_GCM_Encrypt(uint8_t** dest,size_t* size_dest,uint8_t* src,size_t size_src,char* password,int PBKDF2Tours){
    // 1. Vérification des ptr
    if(dest == NULL || size_dest == NULL || src == NULL || password == NULL || *dest != NULL){ 
        return AES_ERR_PARAM;
    }
    if(size_src > INT_MAX){
        return AES_ERR_TAILLE;
    }
    if(PBKDF2Tours <= 0){
        PBKDF2Tours = DEFAULT_PBKDF2Tours;
    }

    // 2. Remplissage des parti randomS
    uint8_t salt[16];
    if(RAND_bytes(salt,16) != 1){
        return AES_ERR_ALEA;
    }
    uint8_t nonce[12];
    if(RAND_bytes(nonce,12) != 1){
        return AES_ERR_ALEA;
    }

    // 3. Def de la clé
    uint8_t key[32];
    if(PKCS5_PBKDF2_HMAC(password,(int)strlen(password),salt,16,PBKDF2Tours,EVP_sha256(),32,key) != 1){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }

    // 4. Def de l'empreinte
    uint8_t verif[32];
    if(HMAC(EVP_sha256(),key,32,(const unsigned char*)VERIF_MESSAGE,sizeof(VERIF_MESSAGE) - 1,verif,NULL) == NULL){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }

    // 5. Allocation et création
    uint8_t* out = calloc(size_src + 81,sizeof(uint8_t));
    if(out == NULL){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }
    out[0] = VERSION_AES;   // Compatibilité STABLE et UNSTABLE
    out[1] = (uint8_t)((uint32_t)PBKDF2Tours >> 24);
    out[2] = (uint8_t)((uint32_t)PBKDF2Tours >> 16);
    out[3] = (uint8_t)((uint32_t)PBKDF2Tours >> 8);
    out[4] = (uint8_t)((uint32_t)PBKDF2Tours >> 0);

    memcpy(out + 5,salt,16);
    memcpy(out + 21,nonce,12);
    memcpy(out + 33,verif,32);

    // 6. Chiffrement
    int len = 0;
    int lenFinal = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if(ctx == NULL ||
       EVP_EncryptInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,nonce) != 1 ||
       EVP_EncryptUpdate(ctx,out + 65,&len,src,(int)size_src) != 1 ||
       EVP_EncryptFinal_ex(ctx,out + 65 + len,&lenFinal) != 1 ||
       EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,out + 65 + size_src) != 1){
        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key,sizeof(key));
        free(out);
        return AES_ERR_MEMOIRE;
    }


    // 7. Nettoyage et résultat
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key,sizeof(key));
    *dest = out;
    *size_dest = size_src + 81;
    return AES_OK;
}

int AES_GCM_Decrypt(uint8_t** dest,size_t* size_dest,uint8_t* src,size_t size_src,char* password){
    // 1. Vérification des ptr
    if(dest == NULL || size_dest == NULL || src == NULL || password == NULL || *dest != NULL ){
        return AES_ERR_PARAM;
    }

    if(size_src < 81){
        return AES_ERR_FORMAT;
    }else if(size_src - 81 > INT_MAX){
        return AES_ERR_FORMAT;
    }

    if(src[0] != VERSION_AES){
        return AES_ERR_VERSION;
    }

    // 2. On remonte les tours
    uint32_t tours = ((uint32_t)src[1] << 24) | ((uint32_t)src[2] << 16) |
                     ((uint32_t)src[3] << 8)  | ((uint32_t)src[4] << 0);

    if(tours == 0 || tours > INT_MAX){
        return AES_ERR_FORMAT;
    }

    // 3. Refaire la clé et l'empreinte 
    uint8_t key[32];
    if(PKCS5_PBKDF2_HMAC(password,(int)strlen(password),src + 5,16,(int)tours,EVP_sha256(),32,key) != 1){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }
    uint8_t verif[32];
    if(HMAC(EVP_sha256(),key,32,(const unsigned char*)VERIF_MESSAGE,sizeof(VERIF_MESSAGE) - 1,verif,NULL) == NULL){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }

    // 4. On la compare à celle du fichier
    if(CRYPTO_memcmp(verif,src + 33,32) != 0){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MDP;
    }

    // 5. Déchiffrement
    size_t taille = size_src - 81;
    uint8_t* out = calloc(taille + 1,sizeof(uint8_t));      // + 1 pour le '\0'
    if(out == NULL){
        OPENSSL_cleanse(key,sizeof(key));
        return AES_ERR_MEMOIRE;
    }

    int len = 0;
    int lenFinal = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if(ctx == NULL ||
       EVP_DecryptInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,src + 21) != 1 ||
       EVP_DecryptUpdate(ctx,out,&len,src + 65,(int)taille) != 1 ||
       EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,src + 65 + taille) != 1){
        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key,sizeof(key));
        OPENSSL_cleanse(out,taille + 1);
        free(out);
        return AES_ERR_MEMOIRE;
    }

    // 6. Vérification du tag
    int tagOK = EVP_DecryptFinal_ex(ctx,out + len,&lenFinal);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key,sizeof(key));
    if(tagOK != 1){
        OPENSSL_cleanse(out,taille + 1);
        free(out);
        return AES_ERR_AUTH;
    }

    // 7. Résultat
    *dest = out;
    *size_dest = taille;
    return AES_OK;
}

int AES_GCM_Encrypt_File(char* path,char* password,int PBKDF2Tours){
    // 1. Vérification des ptr
    if(path == NULL || password == NULL){
        return AES_ERR_PARAM;
    }

    // 2. Lecture du fichier
    uint8_t* clair = NULL;
    size_t tailleClair = 0;
    if(readVault(&clair,&tailleClair,path) != 0){
        return AES_ERR_LECTURE;
    }

    // 3. Chiffrement
    uint8_t* chiffre = NULL;
    size_t tailleChiffre = 0;
    int code = AES_GCM_Encrypt(&chiffre,&tailleChiffre,clair,tailleClair,password,PBKDF2Tours);

    // 4. On efface puis libère clair
    OPENSSL_cleanse(clair,tailleClair);
    free(clair);

    // 5. Si code n'est pas AES_OK : on le renvoie
    if(code != AES_OK){
        return code;
    }

    // 6. Écriture avec writeVault, puis free(chiffre)
    if(writeVault(chiffre,tailleChiffre,path)){
        free(chiffre);
        return AES_ERR_ECRITURE;
    }

    free(chiffre);
    return AES_OK;
}

void uint8_tToZero(uint8_t* p_uint8_t,size_t size){
    OPENSSL_cleanse(p_uint8_t,size);
}
