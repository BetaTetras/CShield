// Fenêtres de dialogue du GUI.
// Toute modification du vault suit le même chemin :
//   cs_sessionSnapshot -> fonction de bt_api.h -> sauvegarde en arrière-plan (cs_runSave)
//   - succès : cs_sessionDropSnapshot, bt_logAction, rafraîchissement
//   - échec (de l'API ou de la sauvegarde) : cs_sessionRollback, le vault en mémoire redevient celui du disque

#include <stdlib.h>
#include <string.h>

#include "gui.h"
#include "gui_crash.h"
#include "bt_api.h"
#include "bt_log.h"
#include "bt_utils.h"
#include "cson.h"               // VERSION_CSON
#include "AES.h"                // VERSION_AES

/* ---------- Outils ---------- */

// Nom d'un dialogue pour les étapes de gui_crash.c : son titre, ou le titre d'une alerte
static const char* dialogName(AdwDialog* dialog){
    const char* name = NULL;
    if(ADW_IS_ALERT_DIALOG(dialog)){
        name = adw_alert_dialog_get_heading(ADW_ALERT_DIALOG(dialog));
    }
    if(name == NULL || name[0] == '\0'){
        name = adw_dialog_get_title(dialog);
    }
    if(name != NULL && name[0] != '\0'){
        return name;
    }
    return "untitled";
}

static void onDialogClosed(AdwDialog* dialog,gpointer data){
    (void)data;
    cs_crashStep("dialog '%s' closed",dialogName(dialog));
    if(G.openDialog == dialog){
        cs_setOpenDialog(NULL);
    }
    cs_restoreFocus();
}

static void presentDialog(AdwDialog* dialog){
    cs_crashStep("dialog '%s' opened",dialogName(dialog));
    cs_setOpenDialog(dialog);
    g_signal_connect(dialog,"closed",G_CALLBACK(onDialogClosed),NULL);
    adw_dialog_present(dialog,GTK_WIDGET(G.window));
}

// Copie sans les espaces autour (à libérer avec g_free)
static char* strippedText(GtkWidget* editable){
    return g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(editable))));
}

/* Le message d'erreur vit seul dans un groupe placé en haut du formulaire.
   Le groupe reste masqué tant qu'il n'y a pas d'erreur : pas d'espace vide dans le dialogue. */
static GtkWidget* addErrorGroup(GtkWidget* page){
    GtkWidget* label = gtk_label_new(NULL);
    gtk_label_set_wrap(GTK_LABEL(label),TRUE);
    gtk_label_set_xalign(GTK_LABEL(label),0);
    gtk_widget_set_margin_start(label,12);
    gtk_widget_set_margin_end(label,12);
    gtk_widget_add_css_class(label,"error");
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),label);
    gtk_widget_set_visible(group,FALSE);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));
    return label;
}

/* Un AdwDialog garde la hauteur qu'il avait à l'ouverture. Pour les petits dialogues (marqués "cs-fit"),
   on lui redonne la hauteur naturelle de son contenu quand un message apparaît ou disparaît. */
static void fitDialogToContent(GtkWidget* inside){
    GtkWidget* widget = gtk_widget_get_ancestor(inside,ADW_TYPE_DIALOG);
    if(widget == NULL || g_object_get_data(G_OBJECT(widget),"cs-fit") == NULL){
        return;
    }
    AdwDialog* dialog = ADW_DIALOG(widget);
    GtkWidget* child = adw_dialog_get_child(dialog);
    int natural = 0;
    gtk_widget_measure(child,GTK_ORIENTATION_VERTICAL,adw_dialog_get_content_width(dialog),NULL,&natural,NULL,NULL);
    if(natural > 0){
        adw_dialog_set_content_height(dialog,natural);
    }
}

static void setError(GtkWidget* label,const char* message){
    gboolean show = message != NULL && message[0] != '\0';
    if(show){
        gtk_label_set_text(GTK_LABEL(label),message);
    }else{
        gtk_label_set_text(GTK_LABEL(label),"");
    }
    GtkWidget* group = gtk_widget_get_ancestor(label,ADW_TYPE_PREFERENCES_GROUP);
    if(group != NULL && gtk_widget_get_visible(group) != show){
        gtk_widget_set_visible(group,show);
        fitDialogToContent(label);
    }
    if(!show){
        return;
    }
    // Le message est en haut : on y remonte pour qu'il soit vu même si le formulaire a défilé
    GtkWidget* page = gtk_widget_get_ancestor(label,ADW_TYPE_PREFERENCES_PAGE);
    if(page != NULL){
        adw_preferences_page_scroll_to_top(ADW_PREFERENCES_PAGE(page));
    }
#if GTK_CHECK_VERSION(4,14,0)
    gtk_accessible_announce(GTK_ACCESSIBLE(label),message,GTK_ACCESSIBLE_ANNOUNCEMENT_PRIORITY_HIGH);
#endif
}

// Dialogue avec une barre "Cancel / titre / action" et un contenu défilant
static AdwDialog* newFormDialog(const char* title,const char* actionLabel,GtkWidget** actionButton,GtkWidget* content){
    AdwDialog* dialog = adw_dialog_new();
    adw_dialog_set_title(dialog,title);
    adw_dialog_set_content_width(dialog,520);

    GtkWidget* view = adw_toolbar_view_new();
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_show_start_title_buttons(ADW_HEADER_BAR(header),FALSE);
    adw_header_bar_set_show_end_title_buttons(ADW_HEADER_BAR(header),FALSE);
    GtkWidget* cancel = gtk_button_new_with_label("Cancel");
    g_signal_connect_swapped(cancel,"clicked",G_CALLBACK(adw_dialog_close),dialog);
    adw_header_bar_pack_start(ADW_HEADER_BAR(header),cancel);
    *actionButton = gtk_button_new_with_label(actionLabel);
    gtk_widget_add_css_class(*actionButton,"suggested-action");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),*actionButton);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),content);
    adw_dialog_set_child(dialog,view);
    adw_dialog_set_default_widget(dialog,*actionButton);
    return dialog;
}

// Entrée dans un champ = bouton d'action du dialogue
static GtkWidget* passwordRow(const char* title){
    GtkWidget* row = adw_password_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),title);
    adw_entry_row_set_activates_default(ADW_ENTRY_ROW(row),TRUE);
    return row;
}

/* Force du mot de passe, sous son champ : quatre barres, en couleur jusqu'au niveau de passwordScore (le même calcul
   que la CLI). Champ vide : tout en gris. Les couleurs dépendent du thème : updateAccent (gui_main.c). */
#define STRENGTH_LEVELS 4
static const char* const strengthNames[STRENGTH_LEVELS] = {"Weak","Medium","Strong","Extreme"};
static const char* const strengthClasses[STRENGTH_LEVELS] = {"cs-weak","cs-medium","cs-strong","cs-extreme"};

static void updateStrength(GtkWidget* pwdRow,GtkWidget* strengthRow){
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(pwdRow));
    int level = -1;
    if(pwd[0] != '\0'){
        level = passwordScore((char*)pwd);     // ne modifie pas le texte
    }
    GtkWidget* part = gtk_widget_get_first_child(gtk_list_box_row_get_child(GTK_LIST_BOX_ROW(strengthRow)));
    for(int i=0;i<STRENGTH_LEVELS && part != NULL;i++){
        if(i <= level){
            gtk_widget_add_css_class(part,strengthClasses[i]);
        }else{
            gtk_widget_remove_css_class(part,strengthClasses[i]);
        }
        part = gtk_widget_get_next_sibling(part);
    }
    // Pour les lecteurs d'écran, qui ne voient pas les couleurs
    const char* name = "none";
    if(level >= 0){
        name = strengthNames[level];
    }
    char* label = g_strdup_printf("Password strength: %s",name);
    gtk_accessible_update_property(GTK_ACCESSIBLE(strengthRow),GTK_ACCESSIBLE_PROPERTY_LABEL,label,-1);
    g_free(label);
}

// Ligne à ajouter juste après pwdRow, dans le même groupe : elle suit le texte de pwdRow toute seule
static GtkWidget* strengthRow(GtkWidget* pwdRow){
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_box_set_homogeneous(GTK_BOX(box),TRUE);
    gtk_widget_add_css_class(box,"cs-strength");
    for(int i=0;i<STRENGTH_LEVELS;i++){
        GtkWidget* part = gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
        GtkWidget* bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,0);
        gtk_widget_add_css_class(bar,"cs-strength-bar");
        GtkWidget* name = gtk_label_new(strengthNames[i]);
        gtk_label_set_xalign(GTK_LABEL(name),0);
        gtk_box_append(GTK_BOX(part),bar);
        gtk_box_append(GTK_BOX(part),name);
        gtk_box_append(GTK_BOX(box),part);
    }
    GtkWidget* row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row),box);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row),FALSE);
    gtk_widget_set_focusable(row,FALSE);       // rien à y faire au clavier : Tab passe au champ suivant
    g_signal_connect_object(pwdRow,"changed",G_CALLBACK(updateStrength),row,0);
    updateStrength(pwdRow,row);
    return row;
}

static GtkWidget* entryRow(const char* title){
    GtkWidget* row = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),title);
    adw_entry_row_set_activates_default(ADW_ENTRY_ROW(row),TRUE);
    return row;
}

/* Les mêmes briques, pour gui_manage.c (gestion des vaults, générateur, journal) */
void cs_presentDialog(AdwDialog* dialog){ presentDialog(dialog); }
char* cs_strippedText(GtkWidget* editable){ return strippedText(editable); }
GtkWidget* cs_addErrorGroup(GtkWidget* page){ return addErrorGroup(page); }
void cs_setError(GtkWidget* label,const char* message){ setError(label,message); }
AdwDialog* cs_formDialog(const char* title,const char* actionLabel,GtkWidget** actionButton,GtkWidget* content){
    AdwDialog* dialog = newFormDialog(title,actionLabel,actionButton,content);
    adw_dialog_set_content_width(dialog,460);
    g_object_set_data(G_OBJECT(dialog),"cs-fit",GINT_TO_POINTER(1));    // petit formulaire : suit la hauteur de son contenu
    return dialog;
}
GtkWidget* cs_passwordRow(const char* title){ return passwordRow(title); }
GtkWidget* cs_strengthRow(GtkWidget* pwdRow){ return strengthRow(pwdRow); }
GtkWidget* cs_entryRow(const char* title){ return entryRow(title); }

/* ---------- Nouvelle entrée / modification ---------- */

typedef struct{
    AdwDialog* dialog;
    char* origApp;              // NULL : nouvelle entrée
    char* origId;
    char* origNote;
    char* origLink;
    char* origTags;             // tags d'origine joints par ", " (pour voir s'ils ont changé)
    size_t idsInApp;            // nombre d'identifiants de origApp (avertissement de renommage)
    GtkWidget* appRow;
    GtkWidget* idRow;
    GtkWidget* linkRow;
    GtkWidget* pwdRow;
    GtkWidget* lengthRow;
    GtkWidget* upperRow;
    GtkWidget* lowerRow;
    GtkWidget* digitsRow;
    GtkWidget* symbolsRow;
    GtkWidget* tagsRow;
    GtkTextBuffer* note;
    GtkWidget* nameGroup;
    GtkWidget* error;
    GtkWidget* saveButton;
    char* newApp;
    char* newId;
}EntryDialog;

static void freeEntryDialog(gpointer p){
    EntryDialog* d = p;
    g_free(d->origApp);
    g_free(d->origId);
    g_free(d->origNote);
    g_free(d->origLink);
    g_free(d->origTags);
    g_free(d->newApp);
    g_free(d->newId);
    g_free(d);
}

// Découpe "mail, work ,  mail" -> {"mail","work"} (sans vides ni doublons)
static GPtrArray* parseTags(const char* text){
    GPtrArray* tags = g_ptr_array_new_with_free_func(g_free);
    char** parts = g_strsplit(text,",",-1);
    for(char** part = parts;*part != NULL;part++){
        char* tag = g_strstrip(g_strdup(*part));
        gboolean duplicate = FALSE;
        for(guint i=0;i<tags->len;i++){
            if(bt_strcmp(g_ptr_array_index(tags,i),tag) == 0){
                duplicate = TRUE;
            }
        }
        if(tag[0] == '\0' || duplicate){
            g_free(tag);
        }else{
            g_ptr_array_add(tags,tag);
        }
    }
    g_strfreev(parts);
    return tags;
}

static char* joinTags(GPtrArray* tags){
    g_ptr_array_add(tags,NULL);
    char* joined = g_strjoinv(", ",(char**)tags->pdata);
    g_ptr_array_remove_index(tags,tags->len - 1);
    return joined;
}

static void onGenerate(EntryDialog* d){
    GenParameter p;
    p.length = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->lengthRow));
    p.uppercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->upperRow));
    p.lowercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->lowerRow));
    p.digits = adw_switch_row_get_active(ADW_SWITCH_ROW(d->digitsRow));
    p.symbols = adw_switch_row_get_active(ADW_SWITCH_ROW(d->symbolsRow));
    if(!p.uppercase && !p.lowercase && !p.digits && !p.symbols){
        setError(d->error,"Choose at least one type of character for the generator.");
        return;
    }
    char* pwd = NULL;
    if(bt_pwdGen(&pwd,p) != 0){
        setError(d->error,cs_statusMessage(CS_ERR_SYSTEM));
        free(pwd);
        return;
    }
    gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),pwd);
    nukeString(pwd,bt_strlen(pwd));
    free(pwd);
    setError(d->error,NULL);
}

// Prévient que renommer l'app renomme aussi ses autres identifiants (une app regroupe ses identifiants)
static void onAppNameChanged(EntryDialog* d){
    if(d->origApp == NULL){
        return;
    }
    char* app = strippedText(d->appRow);
    if(d->idsInApp > 1 && app[0] != '\0' && bt_strcmp(app,d->origApp) != 0){
        const char* plural = "";
        if(d->idsInApp > 2){
            plural = "s";
        }
        char* text = g_strdup_printf("Renaming the application also renames it for its %zu other ID%s.",
                                     d->idsInApp - 1,plural);
        adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(d->nameGroup),text);
        g_free(text);
    }else{
        adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(d->nameGroup),NULL);
    }
    g_free(app);
}

static void onEntrySaved(CsStatus status,gpointer data){
    EntryDialog* d = data;
    if(status != CS_OK){
        cs_sessionRollback(G.session);
        setError(d->error,cs_statusMessage(status));
        gtk_widget_set_sensitive(d->saveButton,TRUE);
        return;
    }
    cs_sessionDropSnapshot(G.session);
    if(d->origApp == NULL){
        bt_logAction(ACTION_ADD,cs_sessionVault(G.session),1);
    }else{
        bt_logAction(ACTION_MODIFY,cs_sessionVault(G.session),1);
    }
    cs_viewRefresh(d->newApp,d->newId);
    if(d->origApp == NULL){
        cs_toast("Entry added");
    }else{
        cs_toast("Changes saved");
    }
    adw_dialog_close(d->dialog);
}

// Message pour un retour de addEntry / modEntry (2 à 8)
static const char* apiMessage(int state,EntryDialog* d,char** owned){
    switch(state){
        case API_EMPTY_PWD:         // 2 pour addEntry, API_NO_APP pour modEntry : même valeur, voir l'appelant
        default:
            return cs_statusMessage(CS_ERR_SYSTEM);
        case API_ALREADY_EXISTS:
            return "This application already has an entry with this ID.";
        case API_APP_NAME_TAKEN:
            *owned = g_strdup_printf("An application named “%s” already exists. To move this entry there, "
                                     "create it in “%s” and delete this one.",d->newApp,d->newApp);
            return *owned;
        case API_ID_NAME_TAKEN:
            *owned = g_strdup_printf("“%s” already has an ID named “%s”.",d->origApp,d->newId);
            return *owned;
        case API_NEW_PWD_EMPTY:
            return "The new password cannot be empty.";
    }
}

static void onEntrySave(EntryDialog* d){
    if(G.busy || G.session == NULL){
        return;
    }
    char* app = strippedText(d->appRow);
    char* id = strippedText(d->idRow);
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    gboolean hasPwd = pwd != NULL && pwd[0] != '\0';
    if(app[0] == '\0' || id[0] == '\0'){
        if(app[0] == '\0'){
            setError(d->error,"Enter the name of the application or website.");
        }else{
            setError(d->error,"Enter the ID (user name, email…).");
        }
        g_free(app);
        g_free(id);
        return;
    }
    if(d->origApp == NULL && !hasPwd){
        setError(d->error,"Enter a password, or use “Generate”.");
        g_free(app);
        g_free(id);
        return;
    }

    GPtrArray* tags = parseTags(gtk_editable_get_text(GTK_EDITABLE(d->tagsRow)));
    char* tagsText = joinTags(tags);
    GtkTextIter start,end;
    gtk_text_buffer_get_bounds(d->note,&start,&end);
    char* note = gtk_text_buffer_get_text(d->note,&start,&end,FALSE);
    g_strstrip(note);
    char* link = strippedText(d->linkRow);

    g_free(d->newApp);
    g_free(d->newId);
    d->newApp = g_strdup(app);
    d->newId = g_strdup(id);

    if(cs_sessionSnapshot(G.session) != CS_OK){
        setError(d->error,cs_statusMessage(CS_ERR_SYSTEM));
        goto end;
    }

    JsonValue* root = cs_sessionRoot(G.session);
    int state = 0;
    gboolean changed = FALSE;
    char* noTags[1] = {NULL};       // tags.items doit être non NULL pour vider les tags
    if(d->origApp == NULL){
        CShieldParams p = {0};
        p.app = app;
        p.id = id;
        p.pwd = g_strdup(pwd);
        p.note = NULL;
        if(note[0] != '\0'){
            p.note = note;
        }
        if(link[0] != '\0'){
            p.link = link;
        }
        p.tags.items = NULL;
        if(tags->len > 0){
            p.tags.items = (char**)tags->pdata;
        }
        p.tags.count = tags->len;
        state = addEntry(root,&p);
        cs_wipeAndFree(p.pwd);
        if(state == API_EMPTY_PWD){
            state = API_NEW_PWD_EMPTY;      // même message
        }
        changed = TRUE;
    }else{
        // 1. Contenu (mot de passe, lien, note, tags), sur l'entrée d'origine
        if(hasPwd || bt_strcmp(note,d->origNote) != 0 || bt_strcmp(link,d->origLink) != 0 || bt_strcmp(tagsText,d->origTags) != 0){
            CShieldParams p = {0};
            p.app = d->origApp;
            p.id = d->origId;
            p.note = note;
            p.link = link;
            if(tags->len > 0){
                p.tags.items = (char**)tags->pdata;
            }else{
                p.tags.items = noTags;
            }
            p.tags.count = tags->len;
            p.tagsMethod = TAGS_REPLACE;
            if(hasPwd){
                p.newPassword = 1;
                p.pwd = g_strdup(pwd);
            }
            size_t badTag = (size_t)-1;
            state = modEntry(root,&p,&badTag);
            cs_wipeAndFree(p.pwd);
            changed = TRUE;
        }
        // 2. Nouvel identifiant
        if(state == 0 && bt_strcmp(id,d->origId) != 0){
            CShieldParams p = {0};
            p.app = d->origApp;
            p.id = d->origId;
            p.newIDName = id;
            size_t badTag = (size_t)-1;
            state = modEntry(root,&p,&badTag);
            changed = TRUE;
        }
        // 3. Nouveau nom d'app (renomme toute l'app)
        if(state == 0 && bt_strcmp(app,d->origApp) != 0){
            CShieldParams p = {0};
            p.app = d->origApp;
            p.newAppName = app;
            size_t badTag = (size_t)-1;
            state = modEntry(root,&p,&badTag);
            changed = TRUE;
        }
    }

    if(state != 0){
        if(d->origApp != NULL && (state == API_NO_APP || state == API_NO_ID)){
            state = 1;      // l'entrée d'origine a disparu : ne devrait pas arriver
        }
        cs_sessionRollback(G.session);
        char* owned = NULL;
        setError(d->error,apiMessage(state,d,&owned));
        g_free(owned);
        goto end;
    }
    if(!changed){
        cs_sessionDropSnapshot(G.session);
        adw_dialog_close(d->dialog);
        goto end;
    }
    gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),"");
    setError(d->error,NULL);
    gtk_widget_set_sensitive(d->saveButton,FALSE);
    cs_runSave(onEntrySaved,d);

end:
    g_free(app);
    g_free(id);
    g_free(tagsText);
    g_free(note);
    g_free(link);
    g_ptr_array_free(tags,TRUE);
}

void cs_dialogEntry(const char* app,const char* id){
    if(G.session == NULL || G.busy){
        return;
    }
    EntryDialog* d = g_new0(EntryDialog,1);
    gboolean editing = app != NULL && id != NULL;

    GtkWidget* page = adw_preferences_page_new();
    d->error = addErrorGroup(page);

    d->nameGroup = adw_preferences_group_new();
    d->appRow = entryRow("Application");
    d->idRow = entryRow("ID");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(d->nameGroup),d->appRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(d->nameGroup),d->idRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(d->nameGroup));

    GtkWidget* pwdGroup = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(pwdGroup),"Password");
    if(editing){
        adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(pwdGroup),
            "Leave empty to keep the current password. The old one goes to the history.");
    }
    if(editing){
        d->pwdRow = passwordRow("New password");
    }else{
        d->pwdRow = passwordRow("Password");
    }
    GtkWidget* generate = gtk_button_new();
    GtkWidget* generateContent = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(generateContent),"view-refresh-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(generateContent),"Generate");
    gtk_button_set_child(GTK_BUTTON(generate),generateContent);
    gtk_widget_set_valign(generate,GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(generate,"Generate a password with the options below");
    g_signal_connect_swapped(generate,"clicked",G_CALLBACK(onGenerate),d);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(d->pwdRow),generate);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),d->pwdRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),strengthRow(d->pwdRow));

    GenParameter gen = {20,1,1,1,1};
    if(getGenParam(&gen) != 0 || gen.length <= 0){
        gen = (GenParameter){20,1,1,1,1};
    }
    GtkWidget* expander = adw_expander_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(expander),"Generator Options");
    d->lengthRow = adw_spin_row_new_with_range(4,256,1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->lengthRow),"Length");
    int length = gen.length;
    if(length < 4){
        length = 4;
    }
    adw_spin_row_set_value(ADW_SPIN_ROW(d->lengthRow),length);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander),d->lengthRow);
    struct{ GtkWidget** row; const char* title; const char* subtitle; int active; }switches[] = {
        {&d->upperRow,"Uppercase","A–Z",gen.uppercase},
        {&d->lowerRow,"Lowercase","a–z",gen.lowercase},
        {&d->digitsRow,"Digits","0–9",gen.digits},
        {&d->symbolsRow,"Symbols","! @ # $ % …",gen.symbols},
    };
    for(size_t i=0;i<G_N_ELEMENTS(switches);i++){
        *switches[i].row = adw_switch_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(*switches[i].row),switches[i].title);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(*switches[i].row),switches[i].subtitle);
        adw_switch_row_set_active(ADW_SWITCH_ROW(*switches[i].row),switches[i].active != 0);
        adw_expander_row_add_row(ADW_EXPANDER_ROW(expander),*switches[i].row);
    }
    adw_expander_row_set_expanded(ADW_EXPANDER_ROW(expander),!editing);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),expander);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(pwdGroup));

    GtkWidget* moreGroup = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(moreGroup),"Link, Tags and Note");
    d->linkRow = entryRow("Link (e.g. youtube.com)");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(moreGroup),d->linkRow);
    d->tagsRow = entryRow("Tags, separated by commas");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(moreGroup),d->tagsRow);
    GtkWidget* noteView = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(noteView),GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(noteView),10);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(noteView),10);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(noteView),12);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(noteView),12);
    gtk_widget_add_css_class(noteView,"cs-note");
    gtk_widget_set_size_request(noteView,-1,96);
    d->note = gtk_text_view_get_buffer(GTK_TEXT_VIEW(noteView));
    GtkWidget* noteTitle = gtk_label_new("Note");
    gtk_label_set_xalign(GTK_LABEL(noteTitle),0);
    gtk_widget_add_css_class(noteTitle,"caption");
    gtk_widget_add_css_class(noteTitle,"dim-label");
    gtk_widget_set_margin_top(noteTitle,12);
    gtk_widget_set_margin_bottom(noteTitle,6);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(moreGroup),noteTitle);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(moreGroup),noteView);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(moreGroup));

    if(editing){
        d->origApp = g_strdup(app);
        d->origId = g_strdup(id);
        gtk_editable_set_text(GTK_EDITABLE(d->appRow),app);
        gtk_editable_set_text(GTK_EDITABLE(d->idRow),id);
        CShieldEntry e = {0};
        CShieldParams p = {0};
        p.app = (char*)app;
        p.id = (char*)id;
        p.show = 0;
        if(getSingleEntry(cs_sessionRoot(G.session),&e,&p) == 0){
            if(e.note != NULL){
                d->origNote = g_strdup(e.note);
            }else{
                d->origNote = g_strdup("");
            }
            if(e.link != NULL){
                d->origLink = g_strdup(e.link);
            }else{
                d->origLink = g_strdup("");
            }
            GPtrArray* tags = g_ptr_array_new();
            for(size_t i=0;i<e.nbOfTags;i++){
                g_ptr_array_add(tags,e.tags[i]);
            }
            d->origTags = joinTags(tags);
            g_ptr_array_free(tags,TRUE);
        }else{
            d->origNote = g_strdup("");
            d->origLink = g_strdup("");
            d->origTags = g_strdup("");
        }
        bt_freeCShieldEntry(&e);
        gtk_editable_set_text(GTK_EDITABLE(d->tagsRow),d->origTags);
        gtk_text_buffer_set_text(d->note,d->origNote,-1);
        gtk_editable_set_text(GTK_EDITABLE(d->linkRow),d->origLink);

        CShieldEntry* entries = NULL;
        size_t n = 0;
        p.id = NULL;
        if(getAllFromApp(cs_sessionRoot(G.session),&entries,&n,&p) == 0){
            d->idsInApp = n;
            for(size_t i=0;i<n;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }
        g_signal_connect_swapped(d->appRow,"changed",G_CALLBACK(onAppNameChanged),d);
    }else if(app != NULL){
        gtk_editable_set_text(GTK_EDITABLE(d->appRow),app);     // ajouter un identifiant à l'app affichée
    }

    if(editing){
        d->dialog = newFormDialog("Edit Entry","Save",&d->saveButton,page);
    }else{
        d->dialog = newFormDialog("New Entry","Save",&d->saveButton,page);
    }
    adw_dialog_set_content_height(d->dialog,680);
    g_signal_connect_swapped(d->saveButton,"clicked",G_CALLBACK(onEntrySave),d);
    g_object_set_data_full(G_OBJECT(d->dialog),"state",d,freeEntryDialog);
    presentDialog(d->dialog);
    // Le curseur va au premier champ à remplir
    if(editing){
        gtk_widget_grab_focus(d->pwdRow);
    }else if(app != NULL){
        gtk_widget_grab_focus(d->idRow);
    }else{
        gtk_widget_grab_focus(d->appRow);
    }
}

/* ---------- Suppression ---------- */

typedef struct{
    char* app;
    int removed;
}DeleteJob;

static void onDeleted(CsStatus status,gpointer data){
    DeleteJob* job = data;
    if(status != CS_OK){
        cs_sessionRollback(G.session);
        cs_toast(cs_statusMessage(status));
    }else{
        cs_sessionDropSnapshot(G.session);
        bt_logAction(ACTION_DELETE,cs_sessionVault(G.session),job->removed);
        cs_viewRefresh(job->app,NULL);
        cs_toast("Entry deleted");
    }
    g_free(job->app);
    g_free(job);
}

static void onDeleteResponse(AdwAlertDialog* alert,const char* response,gpointer data){
    (void)alert;
    (void)data;
    if(g_strcmp0(response,"delete") != 0 || G.session == NULL || G.busy){
        return;
    }
    const char* app = g_object_get_data(G_OBJECT(alert),"app");
    const char* id = g_object_get_data(G_OBJECT(alert),"id");
    if(cs_sessionSnapshot(G.session) != CS_OK){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    CShieldParams p = {0};
    p.app = (char*)app;
    p.id = (char*)id;
    int removed = 0;
    int state = removeEntry(cs_sessionRoot(G.session),&p,&removed);
    if(state != 0 && state != API_APP_REMOVED){
        cs_sessionRollback(G.session);
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    DeleteJob* job = g_new0(DeleteJob,1);
    job->app = g_strdup(app);
    job->removed = 1;
    if(removed > 0){
        job->removed = removed;
    }
    cs_runSave(onDeleted,job);
}

void cs_dialogDelete(const char* app,const char* id){
    if(G.session == NULL || G.busy){
        return;
    }
    char* body = g_strdup_printf("“%s · %s” and its password history will be deleted for good.",app,id);
    AdwDialog* alert = adw_alert_dialog_new("Delete this entry?",body);
    g_free(body);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(alert),"cancel","Cancel","delete","Delete",NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(alert),"delete",ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(alert),"cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(alert),"cancel");
    g_object_set_data_full(G_OBJECT(alert),"app",g_strdup(app),g_free);
    g_object_set_data_full(G_OBJECT(alert),"id",g_strdup(id),g_free);
    g_signal_connect(alert,"response",G_CALLBACK(onDeleteResponse),NULL);
    presentDialog(alert);
}

/* ---------- Nouveau vault ---------- */

typedef struct{
    AdwDialog* dialog;
    GtkWidget* nameRow;
    GtkWidget* pwdRow;
    GtkWidget* confirmRow;
    GtkWidget* error;
    GtkWidget* createButton;
    char* name;
}NewVaultDialog;

static void freeNewVaultDialog(gpointer p){
    NewVaultDialog* d = p;
    g_free(d->name);
    g_free(d);
}

static void onVaultCreated(CsStatus status,gpointer data){
    NewVaultDialog* d = data;
    if(status != CS_OK){
        setError(d->error,cs_statusMessage(status));
        gtk_widget_set_sensitive(d->createButton,TRUE);
        return;
    }
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault) == 0 && (defaultVault == NULL || defaultVault[0] == '\0')){
        setDefaultVault(d->name);       // le premier vault devient celui qui s'ouvre au lancement
    }
    free(defaultVault);
    cs_refreshVaultList();
    char* message = g_strdup_printf("Vault “%s” created",d->name);
    cs_toast(message);
    g_free(message);
    adw_dialog_close(d->dialog);
}

static void onCreateVault(NewVaultDialog* d){
    if(G.busy){
        return;
    }
    char* name = strippedText(d->nameRow);
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    const char* confirm = gtk_editable_get_text(GTK_EDITABLE(d->confirmRow));
    const char* error = NULL;
    if(!isValidVaultName(name)){
        error = cs_statusMessage(CS_ERR_INVALID_NAME);
    }else if(vaultAlreadyCreated(name,NULL) == 1){
        error = cs_statusMessage(CS_ERR_EXISTS);
    }else if(pwd == NULL || pwd[0] == '\0'){
        error = "Choose a master password.";
    }else if(bt_strcmp(pwd,confirm) != 0){
        error = "The two passwords are not the same.";
    }
    if(error != NULL){
        setError(d->error,error);
        g_free(name);
        return;
    }
    char* password = g_strdup(pwd);
    gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),"");
    gtk_editable_set_text(GTK_EDITABLE(d->confirmRow),"");
    setError(d->error,NULL);
    g_free(d->name);
    d->name = name;
    gtk_widget_set_sensitive(d->createButton,FALSE);
    cs_runCreateVault(name,password,onVaultCreated,d);
}

void cs_dialogNewVault(void){
    if(G.busy){
        return;
    }
    NewVaultDialog* d = g_new0(NewVaultDialog,1);
    GtkWidget* page = adw_preferences_page_new();
    d->error = addErrorGroup(page);
    GtkWidget* nameGroup = adw_preferences_group_new();
    d->nameRow = entryRow("Vault name");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(nameGroup),d->nameRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(nameGroup));

    GtkWidget* pwdGroup = adw_preferences_group_new();
    d->pwdRow = passwordRow("Master password");
    d->confirmRow = passwordRow("Confirm master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),d->pwdRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),strengthRow(d->pwdRow));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pwdGroup),d->confirmRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(pwdGroup));

    GtkWidget* infoGroup = adw_preferences_group_new();
    GtkWidget* warning = gtk_label_new("There is no way to recover a forgotten master password. Keep it somewhere safe.");
    gtk_label_set_wrap(GTK_LABEL(warning),TRUE);
    gtk_label_set_xalign(GTK_LABEL(warning),0);
    gtk_widget_add_css_class(warning,"cs-warning");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(infoGroup),warning);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(infoGroup));

    d->dialog = newFormDialog("New Vault","Create",&d->createButton,page);
    adw_dialog_set_content_width(d->dialog,460);
    g_object_set_data(G_OBJECT(d->dialog),"cs-fit",GINT_TO_POINTER(1));
    g_signal_connect_swapped(d->createButton,"clicked",G_CALLBACK(onCreateVault),d);
    g_object_set_data_full(G_OBJECT(d->dialog),"state",d,freeNewVaultDialog);
    presentDialog(d->dialog);
    gtk_widget_grab_focus(d->nameRow);
}

/* ---------- Mot de passe maître ---------- */

typedef struct{
    AdwDialog* dialog;
    GtkWidget* currentRow;
    GtkWidget* newRow;
    GtkWidget* confirmRow;
    GtkWidget* error;
    GtkWidget* changeButton;
    int backupsFailed;          // une sauvegarde au moins garde l'ancien mot de passe
}PasswordDialog;

static void onPasswordChanged(CsStatus status,gpointer data){
    PasswordDialog* d = data;
    if(status != CS_OK){
        setError(d->error,cs_statusMessage(status));
        gtk_widget_set_sensitive(d->changeButton,TRUE);
        return;
    }
    if(d->backupsFailed){
        cs_toast("Master password changed, but some backups still use the old one");
    }else{
        cs_toast("Master password changed");
    }
    adw_dialog_close(d->dialog);
}

static void onChangePassword(PasswordDialog* d){
    if(G.busy || G.session == NULL){
        return;
    }
    const char* current = gtk_editable_get_text(GTK_EDITABLE(d->currentRow));
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->newRow));
    const char* confirm = gtk_editable_get_text(GTK_EDITABLE(d->confirmRow));
    if(!cs_sessionCheckPassword(G.session,current)){
        setError(d->error,"The current master password is wrong.");
        return;
    }
    if(pwd == NULL || pwd[0] == '\0'){
        setError(d->error,"Choose a new master password.");
        return;
    }
    if(bt_strcmp(pwd,confirm) != 0){
        setError(d->error,"The two new passwords are not the same.");
        return;
    }
    char* password = g_strdup(pwd);
    gtk_editable_set_text(GTK_EDITABLE(d->currentRow),"");
    gtk_editable_set_text(GTK_EDITABLE(d->newRow),"");
    gtk_editable_set_text(GTK_EDITABLE(d->confirmRow),"");
    setError(d->error,NULL);
    gtk_widget_set_sensitive(d->changeButton,FALSE);
    cs_runChangePassword(password,&d->backupsFailed,onPasswordChanged,d);
}

void cs_dialogChangePassword(void){
    if(G.session == NULL || G.busy){
        return;
    }
    PasswordDialog* d = g_new0(PasswordDialog,1);
    GtkWidget* page = adw_preferences_page_new();
    d->error = addErrorGroup(page);
    GtkWidget* currentGroup = adw_preferences_group_new();
    char* description = g_markup_printf_escaped("The vault “%s” and its backups will be encrypted again with the new password.",cs_sessionVault(G.session));
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(currentGroup),description);
    g_free(description);
    d->currentRow = passwordRow("Current master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(currentGroup),d->currentRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(currentGroup));

    GtkWidget* newGroup = adw_preferences_group_new();
    d->newRow = passwordRow("New master password");
    d->confirmRow = passwordRow("Confirm new master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(newGroup),d->newRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(newGroup),strengthRow(d->newRow));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(newGroup),d->confirmRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(newGroup));

    d->dialog = newFormDialog("Master Password","Change",&d->changeButton,page);
    adw_dialog_set_content_width(d->dialog,460);
    g_object_set_data(G_OBJECT(d->dialog),"cs-fit",GINT_TO_POINTER(1));
    g_signal_connect_swapped(d->changeButton,"clicked",G_CALLBACK(onChangePassword),d);
    g_object_set_data_full(G_OBJECT(d->dialog),"state",d,g_free);
    presentDialog(d->dialog);
    gtk_widget_grab_focus(d->currentRow);
}

/* ---------- Préférences ----------
   Réglages du GUI (style, verrouillage, presse-papiers) : enregistrés tout de suite dans gui.ini.
   Réglages communs avec la CLI (générateur, itérations, vault par défaut, journal) : écrits dans conf.json
   à la fermeture du dialogue, avec readConfStruct puis setUpNewConf (les autres valeurs restent telles quelles). */

typedef struct{
    AdwDialog* dialog;
    GtkWidget* styleRow;
    GtkWidget* textRow;
    GtkWidget* autolockRow;
    GtkWidget* clipboardRow;
    GtkWidget* iterationsRow;
    GtkWidget* lengthRow;
    GtkWidget* switchRows[4];
    GtkWidget* defaultRow;
    GtkWidget* logRow;
    GtkWidget* vaultsFolderRow;     // sous-titre : dossier des vaults
    GtkWidget* backupsRow;          // sauvegardes gardées par vault
    GtkWidget* logFileRow;          // sous-titre : fichier du journal des actions
    GtkWidget* fancyRow;
    GtkStringList* vaults;          // "None" puis les noms des vaults
    CShieldConf conf;               // conf.json à l'ouverture (valeurs de départ des réglages)
    gboolean confRead;
    gboolean confChanged;           // un réglage de conf.json a changé (sauf le vault par défaut)
    gboolean defaultChanged;        // l'utilisateur a choisi un autre vault par défaut
    gboolean rebuilding;            // liste des vaults en cours de remplissage : pas un choix de l'utilisateur
    gboolean closed;
}PrefsDialog;

static void saveGuiSettings(PrefsDialog* d){
    G.settings.style = (CsStyle)adw_combo_row_get_selected(ADW_COMBO_ROW(d->styleRow));
    G.settings.autolockMinutes = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->autolockRow));
    G.settings.clipboardSeconds = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->clipboardRow));
    guint text = adw_combo_row_get_selected(ADW_COMBO_ROW(d->textRow));
    if(text < CS_TEXT_SCALE_COUNT && cs_textScales[text] != G.settings.textScale){
        G.settings.textScale = cs_textScales[text];
        cs_applyTextSize();
    }
    cs_applyStyle();
    cs_settingsSave(&G.settings);
}

static void onConfChanged(PrefsDialog* d){
    d->confChanged = TRUE;
}

static void onDefaultChanged(PrefsDialog* d){
    if(!d->rebuilding){
        d->defaultChanged = TRUE;
    }
}

static void freePrefsDialog(gpointer p){
    PrefsDialog* d = p;
    if(d->confRead){
        bt_freeCShieldConf(&d->conf);
    }
    g_object_unref(d->vaults);
    g_free(d);
}

// Chemin "pour fopen" (Windows-1252 sous Windows) -> UTF-8 pour l'affichage. À libérer avec free.
static char* pathForDisplay(char* path){
    char* dest = NULL;
    #ifdef _WIN32
        int state = bt_cp1252ToUtf8(&dest,path);
    #else
        int state = bt_strcpy(&dest,path);
    #endif
    if(state){
        free(dest);
        return NULL;
    }
    return dest;
}

// Remplit la liste "vault par défaut" depuis le dossier des vaults actuel, en gardant le vault par défaut de conf.json
static void fillDefaultVaults(PrefsDialog* d){
    d->rebuilding = TRUE;
    guint n = g_list_model_get_n_items(G_LIST_MODEL(d->vaults));
    gtk_string_list_splice(d->vaults,0,n,NULL);
    gtk_string_list_append(d->vaults,"None");
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault) != 0){
        defaultVault = NULL;
    }
    guint selected = 0;
    gboolean found = FALSE;
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 0;
    if(getAllVaultNameAndSize(&names,&sizes,&count) == 0){
        for(size_t i=0;i<count;i++){
            gtk_string_list_append(d->vaults,names[i]);
            if(defaultVault != NULL && bt_strcmp(defaultVault,names[i]) == 0){
                selected = (guint)i + 1;
                found = TRUE;
            }
        }
        bt_deepFree(count,(void**)names);
        free(sizes);
    }
    // Vault par défaut absent de ce dossier : on le garde dans la liste (comme la CLI, qui prévient sans le changer)
    if(!found && defaultVault != NULL && defaultVault[0] != '\0'){
        gtk_string_list_append(d->vaults,defaultVault);
        selected = g_list_model_get_n_items(G_LIST_MODEL(d->vaults)) - 1;
    }
    free(defaultVault);
    adw_combo_row_set_selected(ADW_COMBO_ROW(d->defaultRow),selected);
    d->rebuilding = FALSE;
}

// Message d'un chemin refusé (problème de cs_confSetVaultsFolder / cs_confSetActionLogFile)
static const char* pathProblem(CsStatus status,int problem,gboolean folder){
    if(status != CS_ERR_BAD_PATH){
        return cs_statusMessage(status);
    }
    switch(problem){
        case 2:  return "This path is too long.";
        case 3:  return "The path cannot be empty.";
        case 4:  return "The path must be absolute.";
        case 5:  return "This path contains a character CShield does not accept (* ? \" < > |).";
        default:
            if(folder){
                return "This folder cannot be opened.";
            }
            return "This file cannot be opened for writing.";
    }
}

static void prefsToast(PrefsDialog* d,const char* message){
    if(d->closed){
        cs_toast(message);
    }else{
        adw_preferences_dialog_add_toast(ADW_PREFERENCES_DIALOG(d->dialog),cs_toastNew(message));
    }
}

static void onVaultsFolderChosen(GObject* source,GAsyncResult* result,gpointer data){
    AdwDialog* dialog = data;              // référence prise avant l'ouverture du sélecteur
    PrefsDialog* d = g_object_get_data(G_OBJECT(dialog),"cs-prefs");
    GFile* folder = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source),result,NULL);
    char* path = NULL;
    if(folder != NULL){
        path = g_file_get_path(folder);
    }
    if(folder != NULL && path == NULL){
        prefsToast(d,"Choose a folder stored on this computer.");
    }else if(path != NULL){
        char* old = NULL;
        if(getVaultsPath(&old) != 0){
            old = NULL;
        }
        int problem = 0;
        int defaultMissing = 0;
        CsStatus status = cs_confSetVaultsFolder(path,&problem,&defaultMissing);
        if(status != CS_OK){
            prefsToast(d,pathProblem(status,problem,TRUE));
        }else{
            if(!d->closed){
                adw_action_row_set_subtitle(ADW_ACTION_ROW(d->vaultsFolderRow),path);
                fillDefaultVaults(d);
            }
            cs_refreshVaultList();
            GString* body = g_string_new(NULL);
            g_string_append_printf(body,"CShield now looks for vaults in:\n%s",path);
            if(old != NULL && bt_strcmp(old,path) != 0){
                g_string_append_printf(body,"\n\nVaults are not moved automatically: move the .cshield files from\n%s\n"
                                            "yourself if you want to keep using them.",old);
            }
            if(defaultMissing){
                g_string_append(body,"\n\nYour default vault is not in this folder: pick another one under “Default vault”.");
            }
            AdwDialog* alert = adw_alert_dialog_new("Vaults Folder Changed",body->str);
            adw_alert_dialog_add_response(ADW_ALERT_DIALOG(alert),"ok","OK");
            if(d->closed){
                adw_dialog_present(alert,GTK_WIDGET(G.window));
            }else{
                adw_dialog_present(alert,GTK_WIDGET(d->dialog));
            }
            g_string_free(body,TRUE);
        }
        free(old);
    }
    g_free(path);
    if(folder != NULL){
        g_object_unref(folder);
    }
    g_object_unref(dialog);
}

static void onChooseVaultsFolder(PrefsDialog* d){
    if(G.busy){
        return;
    }
    GtkFileDialog* chooser = gtk_file_dialog_new();
    gtk_file_dialog_set_title(chooser,"Choose the Vaults Folder");
    char* current = NULL;
    if(getVaultsPath(&current) == 0 && current != NULL){
        GFile* initial = g_file_new_for_path(current);
        gtk_file_dialog_set_initial_folder(chooser,initial);
        g_object_unref(initial);
    }
    free(current);
    gtk_file_dialog_select_folder(chooser,G.window,NULL,onVaultsFolderChosen,g_object_ref(d->dialog));
    g_object_unref(chooser);
}

static void onLogFileChosen(GObject* source,GAsyncResult* result,gpointer data){
    AdwDialog* dialog = data;
    PrefsDialog* d = g_object_get_data(G_OBJECT(dialog),"cs-prefs");
    GFile* file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source),result,NULL);
    char* path = NULL;
    if(file != NULL){
        path = g_file_get_path(file);
    }
    if(file != NULL && path == NULL){
        prefsToast(d,"Choose a file stored on this computer.");
    }else if(path != NULL){
        int problem = 0;
        CsStatus status = cs_confSetActionLogFile(path,&problem);
        if(status != CS_OK){
            prefsToast(d,pathProblem(status,problem,FALSE));
        }else{
            if(!d->closed){
                adw_action_row_set_subtitle(ADW_ACTION_ROW(d->logFileRow),path);
            }
            prefsToast(d,"New actions are written to this file");
        }
    }
    g_free(path);
    if(file != NULL){
        g_object_unref(file);
    }
    g_object_unref(dialog);
}

static void onChooseLogFile(PrefsDialog* d){
    if(G.busy){
        return;
    }
    GtkFileDialog* chooser = gtk_file_dialog_new();
    gtk_file_dialog_set_title(chooser,"Choose the Action Log File");
    char* current = NULL;
    if(getActionLoggerPath(&current) == 0 && current != NULL){
        GFile* file = g_file_new_for_path(current);
        gtk_file_dialog_set_initial_file(chooser,file);
        g_object_unref(file);
    }else{
        gtk_file_dialog_set_initial_name(chooser,"action.log");
    }
    free(current);
    gtk_file_dialog_save(chooser,G.window,NULL,onLogFileChosen,g_object_ref(d->dialog));
    g_object_unref(chooser);
}

static void onOpenLog(PrefsDialog* d){
    adw_dialog_close(d->dialog);
    cs_dialogLog();
}

// Ligne d'un chemin : sous-titre sélectionnable (copier-coller), bouton à droite si button non NULL
static GtkWidget* pathRow(const char* title,const char* path,GtkWidget* button){
    GtkWidget* row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row),FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),title);
    if(path != NULL){
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),path);
    }else{
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),"?");
    }
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(row),TRUE);
    if(button != NULL){
        gtk_widget_set_valign(button,GTK_ALIGN_CENTER);
        adw_action_row_add_suffix(ADW_ACTION_ROW(row),button);
    }
    return row;
}

// Chemin venant de l'exécutable (getCShieldDir, getConfPath, getErrorLogPath) en UTF-8, à libérer avec free
static char* installPath(int (*getter)(char**)){
    char* path = NULL;
    if(getter(&path) != 0 || path == NULL){
        free(path);
        return NULL;
    }
    char* display = pathForDisplay(path);
    free(path);
    return display;
}

// Le générateur a besoin d'au moins un type de caractère : on rallume celui qu'on vient d'éteindre
static void onSwitchToggled(GtkWidget* row,GParamSpec* pspec,PrefsDialog* d){
    (void)pspec;
    int active = 0;
    for(int i=0;i<4;i++){
        active += adw_switch_row_get_active(ADW_SWITCH_ROW(d->switchRows[i]));
    }
    if(active == 0){
        adw_switch_row_set_active(ADW_SWITCH_ROW(row),TRUE);
        adw_preferences_dialog_add_toast(ADW_PREFERENCES_DIALOG(d->dialog),
                                         cs_toastNew("The generator needs at least one type of character"));
        return;
    }
    d->confChanged = TRUE;
}

/* conf.json est relu à la fermeture : le dossier des vaults et le fichier du journal ont pu changer entre-temps
   (cs_confSet...), on ne réécrit que ce que les réglages de cette fenêtre décident. */
static void onPrefsClosed(AdwDialog* dialog,PrefsDialog* d){
    (void)dialog;
    d->closed = TRUE;
    if(!d->confRead || (!d->confChanged && !d->defaultChanged)){
        return;
    }
    CShieldConf conf;
    if(readConfStruct(&conf) != 0){
        cs_toast("The preferences could not be saved. Details are in log/error.log.");
        return;
    }
    if(d->confChanged){
        conf.pbkdf2_iterations = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->iterationsRow));
        conf.gen.length = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->lengthRow));
        conf.gen.uppercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->switchRows[0]));
        conf.gen.lowercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->switchRows[1]));
        conf.gen.digits = adw_switch_row_get_active(ADW_SWITCH_ROW(d->switchRows[2]));
        conf.gen.symbols = adw_switch_row_get_active(ADW_SWITCH_ROW(d->switchRows[3]));
        conf.backups = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->backupsRow));
        conf.log_action = adw_switch_row_get_active(ADW_SWITCH_ROW(d->logRow));
        conf.fancy = adw_switch_row_get_active(ADW_SWITCH_ROW(d->fancyRow));
    }
    if(d->defaultChanged){
        guint selected = adw_combo_row_get_selected(ADW_COMBO_ROW(d->defaultRow));
        const char* vault = "";         // ligne 0 ("None") ou rien de choisi : plus de vault par défaut
        if(selected != 0 && selected != GTK_INVALID_LIST_POSITION){
            vault = gtk_string_list_get_string(d->vaults,selected);
        }
        free(conf.default_vault);
        conf.default_vault = NULL;
        bt_strcpy(&conf.default_vault,vault);
    }
    if(setUpNewConf(conf) != 0){
        cs_toast("The preferences could not be saved. Details are in log/error.log.");
    }
    bt_freeCShieldConf(&conf);
    cs_refreshIterations();
    cs_refreshVaultList();
}

static GtkWidget* spinRow(const char* title,const char* subtitle,double min,double max,double step,double value){
    GtkWidget* row = adw_spin_row_new_with_range(min,max,step);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),title);
    if(subtitle != NULL){
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),subtitle);
    }
    adw_spin_row_set_value(ADW_SPIN_ROW(row),value);
    return row;
}

void cs_dialogPreferences(void){
    if(G.busy){
        return;
    }
    PrefsDialog* d = g_new0(PrefsDialog,1);
    d->confRead = readConfStruct(&d->conf) == 0;
    if(!d->confRead){
        d->conf = (CShieldConf){0};
        d->conf.pbkdf2_iterations = 600000;
        d->conf.gen = (GenParameter){20,1,1,1,1};
        d->conf.backups = 5;
    }
    if(d->conf.pbkdf2_iterations < 100000){
        d->conf.pbkdf2_iterations = 600000;
    }

    d->dialog = adw_preferences_dialog_new();
    adw_dialog_set_title(d->dialog,"Preferences");
    adw_dialog_set_content_width(d->dialog,560);
    GtkWidget* page = adw_preferences_page_new();

    GtkWidget* look = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(look),"Appearance");
    const char* styles[] = {"Dark","Light","System",NULL};
    d->styleRow = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->styleRow),"Style");
    GtkStringList* styleList = gtk_string_list_new(styles);
    adw_combo_row_set_model(ADW_COMBO_ROW(d->styleRow),G_LIST_MODEL(styleList));
    g_object_unref(styleList);
    adw_combo_row_set_selected(ADW_COMBO_ROW(d->styleRow),(guint)G.settings.style);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(look),d->styleRow);

    const char* textSizes[] = {"Small","Normal","Large","Larger",NULL};     // même ordre que cs_textScales
    d->textRow = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->textRow),"Text size");
    GtkStringList* textList = gtk_string_list_new(textSizes);
    adw_combo_row_set_model(ADW_COMBO_ROW(d->textRow),G_LIST_MODEL(textList));
    g_object_unref(textList);
    guint textIndex = 1;
    for(guint i=0;i<CS_TEXT_SCALE_COUNT;i++){
        if(cs_textScales[i] == G.settings.textScale){
            textIndex = i;
        }
    }
    adw_combo_row_set_selected(ADW_COMBO_ROW(d->textRow),textIndex);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(look),d->textRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(look));

    GtkWidget* security = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(security),"Security");
    d->autolockRow = spinRow("Lock after inactivity","Minutes",CS_AUTOLOCK_MIN,CS_AUTOLOCK_MAX,1,G.settings.autolockMinutes);
    d->clipboardRow = spinRow("Clear the clipboard after","Seconds",CS_CLIPBOARD_MIN,CS_CLIPBOARD_MAX,5,G.settings.clipboardSeconds);
    d->iterationsRow = spinRow("PBKDF2 iterations",
                               "Higher is slower to unlock and harder to crack. Used the next time a vault is saved.",
                               100000,10000000,100000,d->conf.pbkdf2_iterations);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(security),d->autolockRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(security),d->clipboardRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(security),d->iterationsRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(security));

    GtkWidget* generator = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(generator),"Password Generator");
    int length = d->conf.gen.length;
    if(length < 4){
        length = 20;        // longueur invalide dans conf.json : la valeur par défaut
    }
    d->lengthRow = spinRow("Length",NULL,4,256,1,length);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(generator),d->lengthRow);
    const char* titles[] = {"Uppercase","Lowercase","Digits","Symbols"};
    const char* subtitles[] = {"A–Z","a–z","0–9","! @ # $ % …"};
    int values[] = {d->conf.gen.uppercase,d->conf.gen.lowercase,d->conf.gen.digits,d->conf.gen.symbols};
    for(int i=0;i<4;i++){
        d->switchRows[i] = adw_switch_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->switchRows[i]),titles[i]);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(d->switchRows[i]),subtitles[i]);
        adw_switch_row_set_active(ADW_SWITCH_ROW(d->switchRows[i]),values[i] != 0);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(generator),d->switchRows[i]);
    }
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(generator));

    GtkWidget* vaults = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(vaults),"Vaults");
    d->vaults = gtk_string_list_new(NULL);
    d->defaultRow = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->defaultRow),"Default vault");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->defaultRow),"Opened when CShield starts");
    adw_combo_row_set_model(ADW_COMBO_ROW(d->defaultRow),G_LIST_MODEL(d->vaults));
    fillDefaultVaults(d);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaults),d->defaultRow);
    GtkWidget* changeFolder = gtk_button_new_with_label("Change…");
    g_signal_connect_swapped(changeFolder,"clicked",G_CALLBACK(onChooseVaultsFolder),d);
    d->vaultsFolderRow = pathRow("Vaults folder",d->conf.vaults_dir_path,changeFolder);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaults),d->vaultsFolderRow);
    d->backupsRow = spinRow("Backups per vault","One a day at most, 0 to turn them off",0,100,1,d->conf.backups);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaults),d->backupsRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(vaults));

    GtkWidget* logging = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(logging),"Activity Log");
    d->logRow = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->logRow),"Log actions");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->logRow),"Writes what you do to your vaults (never your secrets)");
    adw_switch_row_set_active(ADW_SWITCH_ROW(d->logRow),d->conf.log_action == 1);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(logging),d->logRow);
    GtkWidget* changeLog = gtk_button_new_with_label("Change…");
    g_signal_connect_swapped(changeLog,"clicked",G_CALLBACK(onChooseLogFile),d);
    d->logFileRow = pathRow("Action log file",d->conf.log_action_path,changeLog);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(logging),d->logFileRow);
    GtkWidget* openLog = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(openLog),"Open Activity Log");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(openLog),"Actions and errors, with filters");
    adw_action_row_add_suffix(ADW_ACTION_ROW(openLog),gtk_image_new_from_icon_name("go-next-symbolic"));
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(openLog),TRUE);
    g_signal_connect_swapped(openLog,"activated",G_CALLBACK(onOpenLog),d);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(logging),openLog);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(logging));

    GtkWidget* cli = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(cli),"Command Line");
    d->fancyRow = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->fancyRow),"Colored output");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->fancyRow),"Boxes and colors in the terminal for the cshield command. "
                                                            "Turn it off for old terminals.");
    adw_switch_row_set_active(ADW_SWITCH_ROW(d->fancyRow),d->conf.fancy != 0);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(cli),d->fancyRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(cli));

    // Ce que montre cshield --info
    GtkWidget* install = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(install),"Installation");
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(install),"Shared with the cshield command (cshield --info).");
    char* dir = installPath(getCShieldDir);
    char* confPath = installPath(getConfPath);
    char* errorLog = installPath(getErrorLogPath);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(install),pathRow("CShield folder",dir,NULL));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(install),pathRow("Configuration",confPath,NULL));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(install),pathRow("Error log",errorLog,NULL));
    free(dir);
    free(confPath);
    free(errorLog);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(install));

    adw_preferences_dialog_add(ADW_PREFERENCES_DIALOG(d->dialog),ADW_PREFERENCES_PAGE(page));

    // Signaux après les valeurs de départ : seules les modifications de l'utilisateur comptent
    g_signal_connect_swapped(d->styleRow,"notify::selected",G_CALLBACK(saveGuiSettings),d);
    g_signal_connect_swapped(d->textRow,"notify::selected",G_CALLBACK(saveGuiSettings),d);
    g_signal_connect_swapped(d->autolockRow,"notify::value",G_CALLBACK(saveGuiSettings),d);
    g_signal_connect_swapped(d->clipboardRow,"notify::value",G_CALLBACK(saveGuiSettings),d);
    g_signal_connect_swapped(d->iterationsRow,"notify::value",G_CALLBACK(onConfChanged),d);
    g_signal_connect_swapped(d->lengthRow,"notify::value",G_CALLBACK(onConfChanged),d);
    g_signal_connect_swapped(d->backupsRow,"notify::value",G_CALLBACK(onConfChanged),d);
    for(int i=0;i<4;i++){
        g_signal_connect(d->switchRows[i],"notify::active",G_CALLBACK(onSwitchToggled),d);
    }
    g_signal_connect_swapped(d->defaultRow,"notify::selected",G_CALLBACK(onDefaultChanged),d);
    g_signal_connect_swapped(d->logRow,"notify::active",G_CALLBACK(onConfChanged),d);
    g_signal_connect_swapped(d->fancyRow,"notify::active",G_CALLBACK(onConfChanged),d);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-prefs",d,freePrefsDialog);
    g_signal_connect(d->dialog,"closed",G_CALLBACK(onPrefsClosed),d);
    presentDialog(d->dialog);
}

/* ---------- À propos ---------- */

/* Page Details de About : une section par lien (titre puis bouton), au lieu de la liste de liens sans titres.
   libadwaita n'offre pas de titres pour ses liens : les sections sont ajoutées sous le texte de présentation.
   Si la page n'a pas la forme attendue (autre version de libadwaita), on garde ses liens ordinaires. */

#define ABOUT_COMMENTS "An open source password manager written entirely in C, from its AES-256-GCM encryption to its JSON parser.\n\n" \
                       "Made by a French computer science student."

// Étiquette à côté du numéro de version : son nom, sa couleur (style.css) et l'explication affichée au survol
#define EDITION_NAME  "UNSTABLE"
#define EDITION_CLASS "cs-edition-unstable"
#define EDITION_WHY   "UNSTABLE does not mean you will lose your data!\n\n" \
                      "It means the encryption and the JSON code were written from scratch for this project, " \
                      "so fewer people have used and checked them than well-known libraries like OpenSSL.\n\n" \
                      "It passes the same tests as STABLE, and both can open the same vaults."

typedef struct{
    const char* heading;
    const char* title;
    const char* subtitle;
    const char* url;
}AboutLink;

static const AboutLink aboutLinks[] = {
    {"Source Code","CShield","Core, command line and interface","https://github.com/BetaTetras/CShield"},
    {"Encryption","AES-256-GCM","Version " BT_TO_STRING(VERSION_AES),"https://github.com/BetaTetras/AES-256-GCM"},
    {"JSON","CSON","Version " BT_TO_STRING(VERSION_CSON),"https://github.com/BetaTetras/CSON"},
};

static void onAboutLinkActivated(AdwActionRow* row,gpointer data){
    (void)data;
    GtkUriLauncher* launcher = gtk_uri_launcher_new(g_object_get_data(G_OBJECT(row),"cs-url"));
    gtk_uri_launcher_launch(launcher,GTK_WINDOW(G.window),NULL,NULL,NULL);
    g_object_unref(launcher);
}

static GtkWidget* findDescendant(GtkWidget* root,GType type){
    for(GtkWidget* child = gtk_widget_get_first_child(root);child != NULL;child = gtk_widget_get_next_sibling(child)){
        if(G_TYPE_CHECK_INSTANCE_TYPE(child,type)){
            return child;
        }
        GtkWidget* found = findDescendant(child,type);
        if(found != NULL){
            return found;
        }
    }
    return NULL;
}

static GtkWidget* findLabel(GtkWidget* root,const char* text){
    for(GtkWidget* child = gtk_widget_get_first_child(root);child != NULL;child = gtk_widget_get_next_sibling(child)){
        if(GTK_IS_LABEL(child) && g_strcmp0(gtk_label_get_label(GTK_LABEL(child)),text) == 0){
            return child;
        }
        GtkWidget* found = findLabel(child,text);
        if(found != NULL){
            return found;
        }
    }
    return NULL;
}

static GtkWidget* findWithClass(GtkWidget* root,const char* cssClass){
    for(GtkWidget* child = gtk_widget_get_first_child(root);child != NULL;child = gtk_widget_get_next_sibling(child)){
        if(gtk_widget_has_css_class(child,cssClass)){
            return child;
        }
        GtkWidget* found = findWithClass(child,cssClass);
        if(found != NULL){
            return found;
        }
    }
    return NULL;
}

// Met l'étiquette STABLE / UNSTABLE à droite du numéro de version. libadwaita ne le prévoit pas : le bouton de version est
// déplacé dans une ligne avec l'étiquette. S'il est introuvable (autre version de libadwaita), rien ne change.
static void addEditionTag(AdwDialog* about){
    GtkWidget* content = adw_dialog_get_child(about);
    GtkWidget* version = NULL;
    if(content != NULL){
        version = findWithClass(content,"app-version");
    }
    GtkWidget* box = NULL;
    if(version != NULL){
        box = gtk_widget_get_parent(version);
    }
    if(box == NULL || !GTK_IS_BOX(box)){
        return;
    }
    GtkWidget* line = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
    gtk_widget_set_halign(line,GTK_ALIGN_CENTER);
    gtk_box_insert_child_after(GTK_BOX(box),line,version);

    g_object_ref(version);      // gtk_box_remove le libérerait
    gtk_box_remove(GTK_BOX(box),version);
    gtk_box_append(GTK_BOX(line),version);
    g_object_unref(version);

    GtkWidget* tag = gtk_label_new(EDITION_NAME);
    gtk_widget_add_css_class(tag,"cs-edition");
    gtk_widget_add_css_class(tag,EDITION_CLASS);
    gtk_widget_set_tooltip_text(tag,EDITION_WHY);
    gtk_box_append(GTK_BOX(line),tag);
}

// Ajoute les sections sous le texte de la page Details ; FALSE si la page n'a pas la forme attendue
static gboolean addAboutLinkSections(AdwDialog* about){
    // Avant d'être affiché, le dialogue n'a pas encore rattaché son contenu : on part de ce contenu
    GtkWidget* content = adw_dialog_get_child(about);
    GtkWidget* navigation = NULL;
    if(content != NULL && ADW_IS_NAVIGATION_VIEW(content)){
        navigation = content;
    }else if(content != NULL){
        navigation = findDescendant(content,ADW_TYPE_NAVIGATION_VIEW);
    }
    if(navigation == NULL){
        return FALSE;
    }
    // Une page pas encore affichée n'est pas dans l'arbre des widgets : on la demande par son nom
    AdwNavigationPage* details = adw_navigation_view_find_page(ADW_NAVIGATION_VIEW(navigation),"details");
    if(details == NULL){
        return FALSE;
    }
    GtkWidget* comments = findLabel(GTK_WIDGET(details),ABOUT_COMMENTS);
    GtkWidget* box = NULL;
    if(comments != NULL){
        box = gtk_widget_get_parent(comments);
    }
    if(box == NULL || !GTK_IS_BOX(box)){
        return FALSE;
    }
    for(size_t i=0;i<G_N_ELEMENTS(aboutLinks);i++){
        GtkWidget* group = adw_preferences_group_new();
        adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),aboutLinks[i].heading);
        gtk_widget_add_css_class(group,"cs-about-links");
        GtkWidget* row = adw_action_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),aboutLinks[i].title);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),aboutLinks[i].subtitle);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row),TRUE);
        gtk_widget_set_tooltip_text(row,aboutLinks[i].url);
        adw_action_row_add_suffix(ADW_ACTION_ROW(row),gtk_image_new_from_icon_name("adw-external-link-symbolic"));
        g_object_set_data(G_OBJECT(row),"cs-url",(gpointer)aboutLinks[i].url);   // chaîne statique
        g_signal_connect(row,"activated",G_CALLBACK(onAboutLinkActivated),NULL);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),row);
        gtk_box_append(GTK_BOX(box),group);
    }
    return TRUE;
}

void cs_dialogAbout(void){
    AdwDialog* about = adw_about_dialog_new();
    adw_about_dialog_set_application_name(ADW_ABOUT_DIALOG(about),"CShield");
    adw_about_dialog_set_application_icon(ADW_ABOUT_DIALOG(about),"me.tetras.CShield");
    adw_about_dialog_set_version(ADW_ABOUT_DIALOG(about),VERSION_CSHIELD_STR);
    addEditionTag(about);
    adw_about_dialog_set_developer_name(ADW_ABOUT_DIALOG(about),"BetaTetras");
    adw_about_dialog_set_comments(ADW_ABOUT_DIALOG(about),ABOUT_COMMENTS);
    if(!addAboutLinkSections(about)){
        for(size_t i=0;i<G_N_ELEMENTS(aboutLinks);i++){                      // repli : la liste de libadwaita
            char* title = g_strdup_printf("%s (%s)",aboutLinks[i].title,aboutLinks[i].heading);
            adw_about_dialog_add_link(ADW_ABOUT_DIALOG(about),title,aboutLinks[i].url);
            g_free(title);
        }
    }
    adw_about_dialog_set_issue_url(ADW_ABOUT_DIALOG(about),"https://github.com/BetaTetras/CShield/issues");
    adw_about_dialog_set_copyright(ADW_ABOUT_DIALOG(about),"© 2026 BetaTetras");
    adw_about_dialog_set_license_type(ADW_ABOUT_DIALOG(about),GTK_LICENSE_MIT_X11);
    // Sections de crédits plutôt que "developers" (libadwaita l'intitule "Code by") : chacun pour ce qu'il a fait
    adw_about_dialog_add_credit_section(ADW_ABOUT_DIALOG(about),"Core and CLI",
                                        (const char*[]){"BetaTetras https://github.com/BetaTetras",NULL});
    adw_about_dialog_add_credit_section(ADW_ABOUT_DIALOG(about),"GUI and code review",
                                        (const char*[]){"Claude (Anthropic) https://claude.ai",NULL});
    adw_about_dialog_add_credit_section(ADW_ABOUT_DIALOG(about),"Interface built with",
                                        (const char*[]){"GTK 4 https://gtk.org","libadwaita https://gnome.pages.gitlab.gnome.org/libadwaita/",NULL});
    g_signal_connect(about,"closed",G_CALLBACK(onDialogClosed),NULL);
    adw_dialog_present(about,GTK_WIDGET(G.window));
}
