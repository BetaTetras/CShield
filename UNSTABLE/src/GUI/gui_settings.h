#ifndef GUI_SETTINGS_H
#define GUI_SETTINGS_H

// Réglages propres au GUI, dans .config/gui.ini à côté de conf.json (conf.json garde les réglages communs avec la CLI).

typedef enum{
    CS_STYLE_DARK = 0,      // par défaut (direction B)
    CS_STYLE_LIGHT,
    CS_STYLE_SYSTEM
}CsStyle;

typedef struct{
    CsStyle style;
    int autolockMinutes;    // verrouillage après N minutes sans activité
    int clipboardSeconds;   // effacement du presse-papiers après N secondes
    int textScale;          // taille du texte, en % de la police de base (une valeur de cs_textScales)
}CsGuiSettings;

#define CS_AUTOLOCK_MIN 1
#define CS_AUTOLOCK_MAX 120
#define CS_CLIPBOARD_MIN 5
#define CS_CLIPBOARD_MAX 300

// Tailles de texte proposées dans les préférences : Small, Normal, Large, Larger
#define CS_TEXT_SCALE_COUNT 4
extern const int cs_textScales[CS_TEXT_SCALE_COUNT];

void cs_settingsLoad(CsGuiSettings* s);          // valeurs par défaut si le fichier n'existe pas ou est abîmé
int cs_settingsSave(const CsGuiSettings* s);     // 0 si OK, 1 sinon (raison dans error.log)

#endif
