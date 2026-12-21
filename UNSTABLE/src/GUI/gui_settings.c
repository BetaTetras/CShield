#include <glib.h>
#include <stdlib.h>

#include "gui_settings.h"
#include "bt_conf.h"
#include "bt_log.h"
#include "bt_string.h"

#define GROUP "gui"

const int cs_textScales[CS_TEXT_SCALE_COUNT] = {90,100,120,140};

// Chemin de .config/gui.ini en UTF-8 (GLib attend de l'UTF-8 sous Windows). NULL en cas d'erreur.
static char* settingsPath(void){
    char* dir = NULL;
    if(getCShieldDir(&dir)){
        return NULL;
    }
    #ifdef _WIN32
        if(bt_cp1252ToUtf8(&dir,dir)){
            free(dir);
            return NULL;
        }
    #endif
    char* path = g_build_filename(dir,".config","gui.ini",NULL);
    free(dir);
    return path;
}

static int clampInt(int value,int min,int max){
    if(value < min){
        return min;
    }
    if(value > max){
        return max;
    }
    return value;
}

void cs_settingsLoad(CsGuiSettings* s){
    s->style = CS_STYLE_DARK;
    s->autolockMinutes = 5;
    s->clipboardSeconds = 20;
    s->textScale = 100;

    char* path = settingsPath();
    if(path == NULL){
        return;
    }
    GKeyFile* file = g_key_file_new();
    if(g_key_file_load_from_file(file,path,G_KEY_FILE_NONE,NULL)){
        char* style = g_key_file_get_string(file,GROUP,"style",NULL);
        if(g_strcmp0(style,"light") == 0){
            s->style = CS_STYLE_LIGHT;
        }else if(g_strcmp0(style,"system") == 0){
            s->style = CS_STYLE_SYSTEM;
        }
        g_free(style);

        GError* error = NULL;
        int value = g_key_file_get_integer(file,GROUP,"autolock-minutes",&error);
        if(error == NULL){
            s->autolockMinutes = clampInt(value,CS_AUTOLOCK_MIN,CS_AUTOLOCK_MAX);
        }
        g_clear_error(&error);
        value = g_key_file_get_integer(file,GROUP,"clipboard-seconds",&error);
        if(error == NULL){
            s->clipboardSeconds = clampInt(value,CS_CLIPBOARD_MIN,CS_CLIPBOARD_MAX);
        }
        g_clear_error(&error);
        value = g_key_file_get_integer(file,GROUP,"text-scale",&error);
        for(int i=0;error == NULL && i<CS_TEXT_SCALE_COUNT;i++){
            if(cs_textScales[i] == value){      // une valeur inconnue garde 100 %
                s->textScale = value;
            }
        }
        g_clear_error(&error);
    }
    g_key_file_free(file);
    g_free(path);
}

int cs_settingsSave(const CsGuiSettings* s){
    char* path = settingsPath();
    if(path == NULL){
        LOG_ERROR("Impossible to build the path of gui.ini");
        return 1;
    }
    static const char* styles[] = {"dark","light","system"};
    GKeyFile* file = g_key_file_new();
    g_key_file_set_string(file,GROUP,"style",styles[s->style]);
    g_key_file_set_integer(file,GROUP,"autolock-minutes",s->autolockMinutes);
    g_key_file_set_integer(file,GROUP,"clipboard-seconds",s->clipboardSeconds);
    g_key_file_set_integer(file,GROUP,"text-scale",s->textScale);

    GError* error = NULL;
    int state = 0;
    if(!g_key_file_save_to_file(file,path,&error)){     // écrit un fichier temporaire puis le renomme
        if(error != NULL){
            LOG_ERROR(error->message);
        }else{
            LOG_ERROR("Impossible to write gui.ini");
        }
        g_clear_error(&error);
        state = 1;
    }
    g_key_file_free(file);
    g_free(path);
    return state;
}
