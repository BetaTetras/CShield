#include <gtk/gtk.h>

#include "gui_clipboard.h"

// Numéro du dernier secret copié : le minuteur d'effacement ne touche à rien si un autre secret a été copié depuis
static guint secretGeneration = 0;
static gboolean secretPending = FALSE;
static guint clearSource = 0;

#ifdef _WIN32
static unsigned long secretSequence = 0;
#endif

static GdkClipboard* clipboard(void){
    return gdk_display_get_clipboard(gdk_display_get_default());
}

void cs_clipboardClearSecret(void){
    if(!secretPending){
        return;
    }
    secretPending = FALSE;
    #ifdef _WIN32
        cs_win32ClipboardClearIf(secretSequence);
    #else
        // is_local : le contenu vient toujours de CShield (personne n'a copié autre chose depuis)
        GdkClipboard* cb = clipboard();
        if(gdk_clipboard_is_local(cb)){
            gdk_clipboard_set_content(cb,NULL);
        }
    #endif
}

static gboolean onClearTimeout(gpointer data){
    guint generation = GPOINTER_TO_UINT(data);
    clearSource = 0;
    if(generation == secretGeneration){
        cs_clipboardClearSecret();
    }
    return G_SOURCE_REMOVE;
}

void cs_clipboardCopySecret(const char* text,unsigned int clearAfterSeconds){
    if(text == NULL){
        return;
    }
    secretGeneration++;
    #ifdef _WIN32
        if(cs_win32ClipboardSet(text,&secretSequence,1)){
            return;
        }
    #else
        gdk_clipboard_set_text(clipboard(),text);
    #endif
    secretPending = TRUE;
    if(clearSource != 0){
        g_source_remove(clearSource);
    }
    clearSource = g_timeout_add_seconds(clearAfterSeconds,onClearTimeout,GUINT_TO_POINTER(secretGeneration));
}

void cs_clipboardCopyPlain(const char* text){
    if(text == NULL){
        return;
    }
    // Un texte ordinaire remplace le secret : plus rien à effacer
    secretPending = FALSE;
    secretGeneration++;
    #ifdef _WIN32
        unsigned long ignored = 0;
        cs_win32ClipboardSet(text,&ignored,0);
    #else
        gdk_clipboard_set_text(clipboard(),text);
    #endif
}
