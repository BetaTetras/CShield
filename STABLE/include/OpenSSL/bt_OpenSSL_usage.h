#ifndef BT_OPENSSL_USAGE_H
#define BT_OPENSSL_USAGE_H
#define VERSION_AES 8       // premier octet du format : le même que UNSTABLE, pour lire les mêmes vaults

#include <stdint.h>
#include <stddef.h>

#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>


// Codes de retour (mêmes valeurs que UNSTABLE)
#define AES_OK                0   // tout s'est bien passé
#define AES_ERR_PARAM         1   // mauvais argument : pointeur NULL, *dest pas à NULL
#define AES_ERR_AUTH          2   // tag faux : données modifiées
#define AES_ERR_VERSION       3   // chiffré par une autre version du format
#define AES_ERR_MEMOIRE       4   // allocation échouée
#define AES_ERR_ALEA          5   // générateur aléatoire en échec
#define AES_ERR_OUVERTURE     6   // impossible d'ouvrir le fichier
#define AES_ERR_TAILLE        7   // taille illisible ou trop grosse
#define AES_ERR_FORMAT        8   // pas un chiffré valide : trop petit, trop gros, ou 0 tour
#define AES_ERR_LECTURE       9   // lecture incomplète
#define AES_ERR_CREATION     10   // impossible de créer le .tmp
#define AES_ERR_DROITS       11   // stat/chmod du .tmp échoué
#define AES_ERR_ECRITURE     12   // écriture échouée (disque plein...)
#define AES_ERR_REMPLACEMENT 13   // remplacement du fichier échoué
#define AES_ERR_MDP          14   // mauvais mot de passe

// Format : [version 1][tours 4, poids fort en premier][sel 16][nonce 12][empreinte 32][chiffré N][tag 16]
// empreinte = HMAC-SHA256(clé, "Say thx to Tetras")

// *dest doit valoir NULL : alloué par la fonction, libéré par l'appelant avec free.
// Decrypt ajoute un '\0' après le texte (non compté dans *size_dest).
// PBKDF2Tours : 0 ou négatif = 600 000.
int AES_GCM_Encrypt(uint8_t** dest,size_t* size_dest,uint8_t* src,size_t size_src,char* password,int PBKDF2Tours);
int AES_GCM_Decrypt(uint8_t** dest,size_t* size_dest,uint8_t* src,size_t size_src,char* password);

// Chiffre le fichier path sur place
int AES_GCM_Encrypt_File(char* path,char* password,int PBKDF2Tours);

// Met size octets à 0 sans que le compilateur puisse supprimer l'effacement (aussi déclarée dans bt_memory.h)
void uint8_tToZero(uint8_t* p_uint8_t,size_t size);

#endif
