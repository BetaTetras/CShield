#ifndef BT_PRINTF_H
#define BT_PRINTF_H

#include <stddef.h>

#include "bt_utils.h"

// Affichage en couleur (codes ANSI 24 bits), messages à niveaux et invites de saisie. Tout est écrit en UTF-8.
// Les boîtes d'affichage sont dans bt_box.h, l'aide et --info dans bt_help.h.
// Sous Windows, la console est passée en UTF-8 avec les codes ANSI activés au premier affichage,
// puis remise comme avant à la fin du programme. Rien à appeler pour ça.
// Les messages (printf_RGB, print_*) ne doivent jamais contenir de secret (mot de passe, note).
// Seules les boîtes (bt_box.h) en affichent, et seulement quand on le demande (show = 1).

// Fait vérifier le format par gcc comme pour printf (types et nombre des arguments) : fmt = n° du paramètre format, args = n° du premier argument
#if defined(__MINGW32__) && !defined(__clang__)
    // MinGW : "printf" suivrait les règles de l'ancien printf de Microsoft (faux warning sur %zu, %lld...)
    #define BT_PRINTF_CHECK(fmt,args) __attribute__((format(gnu_printf,fmt,args)))
#elif defined(__GNUC__)
    #define BT_PRINTF_CHECK(fmt,args) __attribute__((format(printf,fmt,args)))
#else
    #define BT_PRINTF_CHECK(fmt,args)
#endif
void initConsole(void);

// Mode d'affichage : 1 = couleurs et caractères UTF-8 (par défaut), 0 = ASCII sans couleur, pour les vieux terminaux.
// À appeler une fois au début du programme avec "fancy" de conf.json. Une console Windows qui refuse les codes couleur reste à 0.
// Les données de l'utilisateur (accents) restent en UTF-8 dans les deux modes.
void bt_setFancy(int fancy);
int bt_isFancy(void);                                           // mode actuel : 1 fancy, 0 simple
const char* bt_sym(const char* fancy,const char* simple);      // renvoie fancy ou simple selon le mode : bt_sym("│","|")

void printf_RGB(int r, int g, int b, const char* format, ...) BT_PRINTF_CHECK(4,5);                                // texte en couleur r,g,b (0..255)
void printf_RGB_BG(int fr, int fg, int fb, int br, int bg, int bb, const char* format, ...) BT_PRINTF_CHECK(7,8);  // texte f* sur fond b*
void char_RGB(int r, int g, int b, char c);

// Les messages sont des formats printf : print_ERR("Entrée %s/%s existe déjà", app, id).
// Une donnée de l'utilisateur va TOUJOURS dans un argument (%s), jamais comme format : print_ERR(texte) est une faille.
void print_ERR(const char* format, ...) BT_PRINTF_CHECK(1,2);   // ✗  ERROR    en rouge
void print_INF(const char* format, ...) BT_PRINTF_CHECK(1,2);   // ⓘ  INFO     en lavande
void print_WRN(const char* format, ...) BT_PRINTF_CHECK(1,2);   // ⚑  WARNING  en orange
void print_SUC(const char* format, ...) BT_PRINTF_CHECK(1,2);   // ✓  SUCCESS  en vert

// Invites de saisie, sans retour à la ligne (la saisie suit sur la même ligne) :
//   bt_printPromptPassword("perso",NULL,"Master password")       ›  PWD  perso - Master password :           (bleu)
//   bt_printPromptPassword("github","bob","New password")        ›  PWD  github / bob - New password :       (bleu)
//   bt_printPromptConfirm("Accept",1)                            ›  ASK  - Accept ? [Y/n] :                  (ambre, avant getValidation(1))
//   bt_printPromptText(NULL,"New default vault")                 ›  ENT  - New default vault :               (vert)
// PWD : tout ce qui touche à un mot de passe (vault ou entrée). ASK : validations Y/n. ENT : saisie de texte.
// context / subContext NULL : rien d'affiché (subContext seul est ignoré). label NULL : texte par défaut.
// Les couleurs sont les PROMPT_*_COLOR en tête de la section « Invites de saisie » de bt_printf.c.
void bt_printPromptPassword(const char* context,const char* subContext,const char* label);
void bt_printPromptConfirm(const char* label,int defaultAnswer);   // defaultAnswer 1 : [Y/n], 0 : [y/N]
void bt_printPromptText(const char* context,const char* label);

#endif
