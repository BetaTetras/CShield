#include <stdlib.h>
#ifndef _WIN32
    #include <sys/stat.h>
#endif

#include "gui.h"
#include "gui_clipboard.h"
#include "gui_crash.h"
#include "bt_utils.h"
#include "bt_log.h"

CsGui G;

#define APP_ID "me.tetras.CShield.Unstable"    // propre à chaque version : STABLE et UNSTABLE peuvent être ouvertes en même temps
#define APP_ICON "me.tetras.CShield"

/* ---------- Petits outils ---------- */

void cs_wipeAndFree(char* secret){
    if(secret != NULL){
        nukeString(secret,bt_strlen(secret));
        g_free(secret);
    }
}

// Notification en texte brut : libadwaita lit le titre comme du balisage Pango par défaut,
// et un nom de vault peut contenir '&' (une phrase de l'easter egg, "<3")
AdwToast* cs_toastNew(const char* message){
    AdwToast* toast = adw_toast_new(message);
    adw_toast_set_use_markup(toast,FALSE);
    return toast;
}

void cs_toast(const char* message){
    adw_toast_overlay_add_toast(G.toasts,cs_toastNew(message));
}

const char* cs_statusMessage(CsStatus status){
    switch(status){
        case CS_OK:                 return "";
        case CS_ERR_BAD_PASSWORD:   return "Wrong master password.";
        case CS_ERR_EMPTY_PASSWORD: return "The password cannot be empty.";
        case CS_ERR_NOT_FOUND:      return "This vault no longer exists.";
        case CS_ERR_TOO_BIG:        return "This vault is too large to open (64 MB or more).";
        case CS_ERR_TAMPERED:       return "This vault is damaged or was modified outside CShield. It cannot be opened.";
        case CS_ERR_VERSION:        return "This vault was made by another version of CShield. Update CShield to open it.";
        case CS_ERR_INVALID_NAME:   return "A vault name cannot be empty, start with “.” or “-”, or contain / \\ : * ? \" < > |";
        case CS_ERR_EXISTS:         return "A vault with this name already exists.";
        case CS_ERR_INVALID_JSON:   return "This file is not a CShield vault.";
        case CS_ERR_BAD_PATH:       return "CShield cannot use this file or folder: it is missing, not accessible, "
                                           "or its path contains characters CShield cannot handle.";
        case CS_ERR_CONFLICT:       return "The vault was changed by another program (the CLI?) since you unlocked it. "
                                           "Nothing was saved: lock and unlock the vault, then try again.";
        case CS_ERR_SYSTEM:
        default:                    return "Something went wrong. Details are in log/error.log.";
    }
}

void cs_setOpenDialog(AdwDialog* dialog){
    G.openDialog = dialog;
}

/* Sans widget qui a le focus, la fenêtre ne reçoit plus les raccourcis (Ctrl+N, Ctrl+F…).
   Ça arrive quand le widget qui l'avait disparaît : menu refermé, liste reconstruite, dialogue fermé.
   On attend la fin de l'événement en cours (idle) : libadwaita rend d'abord le focus de son côté. */
static guint focusIdle = 0;

static gboolean onRestoreFocus(gpointer data){
    (void)data;
    focusIdle = 0;
    if(G.window == NULL || G.openDialog != NULL){
        return G_SOURCE_REMOVE;
    }
    GtkWidget* focus = gtk_root_get_focus(GTK_ROOT(G.window));
    if(focus != NULL && gtk_widget_get_mapped(focus)){
        return G_SOURCE_REMOVE;
    }
    const char* page = gtk_stack_get_visible_child_name(G.pages);
    if(g_strcmp0(page,"unlock") == 0){
        gtk_widget_grab_focus(G.unlockEntry);
    }else if(g_strcmp0(page,"main") == 0){
        cs_viewFocusDefault();
    }else{
        gtk_widget_child_focus(GTK_WIDGET(G.pages),GTK_DIR_TAB_FORWARD);
    }
    return G_SOURCE_REMOVE;
}

void cs_restoreFocus(void){
    if(focusIdle == 0){
        focusIdle = g_idle_add(onRestoreFocus,NULL);
    }
}

// Nombre d'itérations PBKDF2 de conf.json (600 000 s'il est illisible ou hors limites, comme la CLI)
void cs_refreshIterations(void){
    int iterations = 0;
    if(getPBKDF2Iterations(&iterations) != 0 || iterations <= 0){
        iterations = 600000;
    }
    G.pbkdf2Iterations = iterations;
}

/* ---------- Style : sombre par défaut, accent menthe (direction B) ---------- */

static GtkCssProvider* accentProvider = NULL;

static void updateAccent(void){
    gboolean dark = adw_style_manager_get_dark(adw_style_manager_get_default());
    const char* bg = "#1c7c65";         // thème clair
    const char* text = "#16654f";
    const char* fg = "#ffffff";
    // Force du mot de passe (strengthRow, gui_dialogs.c) : teintes foncées, lisibles sur fond blanc
    const char* strength = ".cs-weak{color:#c81e1e;}.cs-medium{color:#b45309;}.cs-strong{color:#15803d;}.cs-extreme{color:#1d4ed8;}";
    if(dark){
        bg = "#4fd1b4";
        text = "#4fd1b4";
        fg = "#0f2620";
        // Mêmes couleurs que printScore (bt_password.c) dans la CLI
        strength = ".cs-weak{color:#f87171;}.cs-medium{color:#fb923c;}.cs-strong{color:#4ade80;}.cs-extreme{color:#60a5fa;}";
    }
    char* css = NULL;
    // libadwaita 1.6 a remplacé les couleurs nommées par des variables CSS
    if(adw_get_major_version() > 1 || adw_get_minor_version() >= 6){
        css = g_strdup_printf(":root{--accent-bg-color:%s;--accent-color:%s;--accent-fg-color:%s;}%s",bg,text,fg,strength);
    }else{
        css = g_strdup_printf("@define-color accent_bg_color %s;@define-color accent_color %s;@define-color accent_fg_color %s;%s",bg,text,fg,strength);
    }
    gtk_css_provider_load_from_string(accentProvider,css);
    g_free(css);
}

void cs_applyStyle(void){
    static const AdwColorScheme schemes[] = {ADW_COLOR_SCHEME_FORCE_DARK,ADW_COLOR_SCHEME_FORCE_LIGHT,ADW_COLOR_SCHEME_DEFAULT};
    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),schemes[G.settings.style]);
    updateAccent();
}

/* ---------- Taille du texte ----------
   libadwaita est dessiné pour une police d'environ 11 pt (celle de GNOME). Sous Windows, GTK prend la police
   des messages du système : Segoe UI 9 pt, trop petite pour ce style. On la monte à 10,5 pt (14 px à 100 %,
   la taille du texte des applications Windows 11), puis on applique la taille choisie dans les préférences.
   Toutes les tailles du style (style.css et libadwaita) sont relatives à cette police : tout suit. */

static char* baseFont = NULL;      // police du système au démarrage, avant nos changements

void cs_applyTextSize(void){
    GtkSettings* settings = gtk_settings_get_default();
    if(settings == NULL){
        return;
    }
    if(baseFont == NULL){
        g_object_get(settings,"gtk-font-name",&baseFont,NULL);
    }
    const char* fontName = "Sans 11";       // police du système introuvable
    if(baseFont != NULL){
        fontName = baseFont;
    }
    PangoFontDescription* font = pango_font_description_from_string(fontName);
    double size = pango_font_description_get_size(font) / (double)PANGO_SCALE;
    if(size <= 0 || pango_font_description_get_size_is_absolute(font)){
        size = 11;
    }
    #ifdef _WIN32
        if(size < 10.5){
            size = 10.5;
        }
    #endif
    size = size * G.settings.textScale / 100.0;
    pango_font_description_set_size(font,(int)(size * PANGO_SCALE + 0.5));
    char* name = pango_font_description_to_string(font);
    g_object_set(settings,"gtk-font-name",name,NULL);
    g_free(name);
    pango_font_description_free(font);
}

static void setupStyle(void){
    accentProvider = gtk_css_provider_new();
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),GTK_STYLE_PROVIDER(accentProvider),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
    g_signal_connect(adw_style_manager_get_default(),"notify::dark",G_CALLBACK(updateAccent),NULL);
    cs_applyStyle();
}

/* ---------- Travaux en arrière-plan ----------
   PBKDF2 (600 000 tours) prend environ 0,3 s : ouvrir, sauvegarder ou créer un vault se fait dans un thread pour que la
   fenêtre ne gèle pas. Pendant ce temps (G.busy), la fenêtre ne reçoit plus les clics ni les touches : le cœur de CShield
   n'est jamais appelé par deux threads à la fois. */

typedef enum{
    JOB_OPEN,
    JOB_SAVE,
    JOB_CHANGE_PWD,
    JOB_CREATE_AND_OPEN,
    JOB_WORK
}CsJobKind;

typedef struct{
    CsJobKind kind;
    char* vault;
    char* pwd;
    int iterations;
    CsSession* session;
    CsStatus status;
    gboolean todayFailed;       // vault ouvert, mais sa copie du jour a raté
    int* backupsFailed;         // JOB_CHANGE_PWD : voir cs_sessionChangePassword
    CsJobDone done;
    CsWork work;
    gpointer data;
}CsJob;

static void freeJob(gpointer p){
    CsJob* job = p;
    cs_wipeAndFree(job->pwd);
    g_free(job->vault);
    g_free(job);
}

static void setBusy(gboolean busy){
    G.busy = busy;
    gtk_widget_set_can_target(GTK_WIDGET(G.pages),!busy);
    if(G.openDialog != NULL){
        gtk_widget_set_can_target(GTK_WIDGET(G.openDialog),!busy);
    }
    gtk_widget_set_visible(G.busySpinner,busy);
    gtk_spinner_set_spinning(GTK_SPINNER(G.busySpinner),busy);
    if(busy){
        gtk_stack_set_visible_child_name(G.unlockButtonStack,"spinner");
    }else{
        gtk_stack_set_visible_child_name(G.unlockButtonStack,"label");
    }
    gtk_widget_set_sensitive(G.unlockButton,!busy);
}

static const char* jobName(CsJobKind kind){
    switch(kind){
        case JOB_OPEN:              return "unlock";
        case JOB_SAVE:              return "save";
        case JOB_CHANGE_PWD:        return "change password";
        case JOB_CREATE_AND_OPEN:   return "create vault";
        case JOB_WORK:              return "vault operation";
    }
    return "?";
}

static void runJobThread(GTask* task,gpointer source,gpointer taskData,GCancellable* cancellable){
    (void)source;
    (void)cancellable;
    CsJob* job = taskData;
    switch(job->kind){
        case JOB_OPEN:
            job->status = cs_sessionOpen(job->vault,job->pwd,&job->session);
            // Copie du jour, avant toute modification. Si elle rate, le vault s'ouvre quand même
            if(job->status == CS_OK && createBackup(job->vault) != 0){
                job->todayFailed = TRUE;
            }
            break;
        case JOB_SAVE:
            job->status = cs_sessionSave(job->session,job->iterations);
            break;
        case JOB_CHANGE_PWD:
            job->status = cs_sessionChangePassword(job->session,job->pwd,job->iterations,job->backupsFailed);
            break;
        case JOB_CREATE_AND_OPEN:
            job->status = cs_vaultCreate(job->vault,job->pwd,job->iterations);
            if(job->status == CS_OK){
                job->status = cs_sessionOpen(job->vault,job->pwd,&job->session);
            }
            break;
        case JOB_WORK:
            job->status = job->work(job->data);
            break;
    }
    g_task_return_boolean(task,TRUE);
}

static void onOpened(CsStatus status,CsSession* session);

static void onJobFinished(GObject* source,GAsyncResult* result,gpointer userData){
    (void)source;
    (void)userData;
    CsJob* job = g_task_get_task_data(G_TASK(result));
    cs_crashStep("background job '%s' finished (status %d)",jobName(job->kind),(int)job->status);
    setBusy(FALSE);

    if(job->kind == JOB_OPEN){
        onOpened(job->status,job->session);
        job->session = NULL;
        if(job->todayFailed){
            cs_toast("Today's backup could not be made. Details are in log/error.log.");
        }
    }else if(job->kind == JOB_CREATE_AND_OPEN){
        // Le dialogue de création affiche l'erreur s'il y en a une, ou se ferme ; puis le vault s'ouvre
        if(job->done != NULL){
            job->done(job->status,job->data);
        }
        if(job->session != NULL){
            g_free(G.vaultName);
            G.vaultName = g_strdup(job->vault);
            onOpened(CS_OK,job->session);
            job->session = NULL;
        }
    }else if(job->done != NULL){
        job->done(job->status,job->data);
    }

    if(G.quitAfterJob){
        gtk_window_close(G.window);
    }
}

static void startJob(CsJob* job){
    cs_crashStep("background job '%s' started",jobName(job->kind));
    setBusy(TRUE);
    GTask* task = g_task_new(NULL,NULL,onJobFinished,NULL);
    g_task_set_task_data(task,job,freeJob);
    g_task_run_in_thread(task,runJobThread);
    g_object_unref(task);
}

void cs_runSave(CsJobDone done,gpointer data){
    CsJob* job = g_new0(CsJob,1);
    job->kind = JOB_SAVE;
    job->session = G.session;
    job->iterations = G.pbkdf2Iterations;
    job->done = done;
    job->data = data;
    startJob(job);
}

void cs_runChangePassword(char* newPassword,int* backupsFailed,CsJobDone done,gpointer data){
    CsJob* job = g_new0(CsJob,1);
    job->kind = JOB_CHANGE_PWD;
    job->session = G.session;
    job->pwd = newPassword;
    job->backupsFailed = backupsFailed;
    job->iterations = G.pbkdf2Iterations;
    job->done = done;
    job->data = data;
    startJob(job);
}

void cs_runCreateVault(const char* name,char* password,CsJobDone done,gpointer data){
    CsJob* job = g_new0(CsJob,1);
    job->kind = JOB_CREATE_AND_OPEN;
    job->vault = g_strdup(name);
    job->pwd = password;
    job->iterations = G.pbkdf2Iterations;
    job->done = done;
    job->data = data;
    startJob(job);
}

void cs_runWork(CsWork work,CsJobDone done,gpointer data){
    CsJob* job = g_new0(CsJob,1);
    job->kind = JOB_WORK;
    job->work = work;
    job->done = done;
    job->data = data;
    startJob(job);
}

/* ---------- Actions (menus et raccourcis) ---------- */

static const char* sessionActions[] = {"lock","new-entry","search","change-password","switch-vault","copy-password","delete-app"};

static void setSessionActionsEnabled(gboolean enabled){
    for(size_t i=0;i<G_N_ELEMENTS(sessionActions);i++){
        GAction* action = g_action_map_lookup_action(G_ACTION_MAP(G.app),sessionActions[i]);
        g_simple_action_set_enabled(G_SIMPLE_ACTION(action),enabled);
    }
}

/* ---------- Page "vaults" ---------- */

static void onVaultActivated(AdwActionRow* row,gpointer data){
    (void)data;
    cs_showUnlock(g_object_get_data(G_OBJECT(row),"vault"));
}

/* Taille d'un fichier en anglais, unités de 1000 comme g_format_size. Pas g_format_size : elle se traduit
   dans la langue du système ("octets") et met une virgule décimale en français. Calcul en entiers : pas de printf
   de flottant, donc pas de dépendance à la locale. À libérer avec g_free. */
char* cs_formatSize(guint64 bytes){
    if(bytes < 1000){
        if(bytes == 1){
            return g_strdup("1 byte");
        }
        return g_strdup_printf("%" G_GUINT64_FORMAT " bytes",bytes);
    }
    static const char* units[] = {"kB","MB","GB","TB"};
    guint64 unit = 1000;
    size_t u = 0;
    while(u + 1 < G_N_ELEMENTS(units) && bytes >= unit * 1000 - 50){     // 999 950 octets -> "1.0 MB", pas "1000.0 kB"
        unit *= 1000;
        u++;
    }
    guint64 tenths = (bytes * 10 + unit / 2) / unit;
    return g_strdup_printf("%" G_GUINT64_FORMAT ".%" G_GUINT64_FORMAT " %s",tenths / 10,tenths % 10,units[u]);
}

// Élément de menu qui lance app.<action> avec le nom du vault en paramètre
static void appendVaultItem(GMenu* menu,const char* label,const char* action,const char* vault){
    GMenuItem* item = g_menu_item_new(label,NULL);
    g_menu_item_set_action_and_target_value(item,action,g_variant_new_string(vault));
    g_menu_append_item(menu,item);
    g_object_unref(item);
}

// Bouton "⋮" d'un vault : tout ce que font rename, copy, backups, restore, decrypt, remove et config --default_vault
static GtkWidget* vaultMenuButton(const char* vault,gboolean isDefault){
    GMenu* menu = g_menu_new();
    GMenu* manage = g_menu_new();
    appendVaultItem(manage,"Rename…","app.vault-rename",vault);
    appendVaultItem(manage,"Duplicate…","app.vault-copy",vault);
    if(!isDefault){
        appendVaultItem(manage,"Set as Default","app.vault-default",vault);
    }
    g_menu_append_section(menu,NULL,G_MENU_MODEL(manage));
    GMenu* data = g_menu_new();
    appendVaultItem(data,"Backups…","app.vault-backups",vault);
    appendVaultItem(data,"Export as JSON…","app.vault-export",vault);
    g_menu_append_section(menu,NULL,G_MENU_MODEL(data));
    GMenu* danger = g_menu_new();
    appendVaultItem(danger,"Delete Vault…","app.vault-remove",vault);
    g_menu_append_section(menu,NULL,G_MENU_MODEL(danger));

    GtkWidget* button = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button),"view-more-symbolic");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button),G_MENU_MODEL(menu));
    gtk_widget_add_css_class(button,"flat");
    gtk_widget_set_valign(button,GTK_ALIGN_CENTER);
    char* tooltip = g_strdup_printf("Manage “%s”",vault);
    gtk_widget_set_tooltip_text(button,tooltip);
    g_free(tooltip);
    g_object_unref(manage);
    g_object_unref(data);
    g_object_unref(danger);
    g_object_unref(menu);
    return button;
}

void cs_refreshVaultList(void){
    cs_crashStep("refresh of the vault list");
    gtk_list_box_remove_all(G.vaultList);

    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 0;
    if(getAllVaultNameAndSize(&names,&sizes,&count) != 0){
        names = NULL;
        count = 0;
    }
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault) != 0){
        defaultVault = NULL;
    }

    for(size_t i=0;i<count;i++){
        GtkWidget* row = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row),FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),names[i]);
        char* size = cs_formatSize((guint64)sizes[i]);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),size);
        g_free(size);

        // Initiale du coffre sur une pastille : couleur tirée du nom, on reconnaît ses coffres d'un coup d'œil
        GtkWidget* avatar = adw_avatar_new(40,names[i],TRUE);
        gtk_widget_set_valign(avatar,GTK_ALIGN_CENTER);
        adw_action_row_add_prefix(ADW_ACTION_ROW(row),avatar);
        if(defaultVault != NULL && bt_strcmp(defaultVault,names[i]) == 0){
            GtkWidget* badge = gtk_label_new("Default");
            gtk_widget_add_css_class(badge,"cs-badge");
            gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);
            adw_action_row_add_suffix(ADW_ACTION_ROW(row),badge);
        }
        adw_action_row_add_suffix(ADW_ACTION_ROW(row),vaultMenuButton(names[i],
                                  defaultVault != NULL && bt_strcmp(defaultVault,names[i]) == 0));
        adw_action_row_add_suffix(ADW_ACTION_ROW(row),gtk_image_new_from_icon_name("go-next-symbolic"));
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row),TRUE);
        g_object_set_data_full(G_OBJECT(row),"vault",g_strdup(names[i]),g_free);
        g_signal_connect(row,"activated",G_CALLBACK(onVaultActivated),NULL);
        gtk_list_box_append(G.vaultList,row);
    }
    if(count > 0){
        gtk_stack_set_visible_child_name(G.vaultsStack,"list");
    }else{
        gtk_stack_set_visible_child_name(G.vaultsStack,"empty");
    }

    bt_deepFree(count,(void**)names);
    free(sizes);
    free(defaultVault);
}

static GtkWidget* menuButton(GMenuModel* model){
    GtkWidget* button = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button),"open-menu-symbolic");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button),model);
    gtk_widget_set_tooltip_text(button,"Main Menu");
    return button;
}

/* ---------- Easter egg : trois clics rapides sur le bouclier ---------- */

// Phrases de resources/splashes.txt (une par ligne, '#' : commentaire), lues au premier triple clic
static GPtrArray* splashes = NULL;
static guint lastSplash = G_MAXUINT;
static AdwToast* splashToast = NULL;     // celle affichée : une nouvelle phrase la remplace au lieu d'attendre

static void loadSplashes(void){
    splashes = g_ptr_array_new_with_free_func(g_free);
    GBytes* bytes = g_resources_lookup_data("/me/tetras/CShield/splashes.txt",G_RESOURCE_LOOKUP_FLAGS_NONE,NULL);
    if(bytes == NULL){
        return;
    }
    gsize size = 0;
    const char* data = g_bytes_get_data(bytes,&size);
    char* text = g_strndup(data,size);
    char** lines = g_strsplit(text,"\n",-1);
    for(char** line = lines;*line != NULL;line++){
        char* phrase = g_strstrip(*line);           // enlève aussi le '\r' des fins de ligne Windows
        if(phrase[0] != '\0' && phrase[0] != '#' && g_utf8_validate(phrase,-1,NULL)){
            g_ptr_array_add(splashes,g_strdup(phrase));
        }
    }
    g_strfreev(lines);
    g_free(text);
    g_bytes_unref(bytes);
}

static void onSplashDismissed(AdwToast* toast,gpointer data){
    (void)data;
    if(splashToast == toast){
        splashToast = NULL;
    }
}

static void onLogoPressed(GtkGestureClick* gesture,int presses,double x,double y,gpointer data){
    (void)gesture;
    (void)x;
    (void)y;
    (void)data;
    if(presses != 3){
        return;
    }
    if(splashes == NULL){
        loadSplashes();
    }
    if(splashes->len == 0){
        return;
    }
    // Au hasard, mais jamais deux fois la même phrase d'affilée
    guint index;
    if(splashes->len > 1 && lastSplash < splashes->len){
        index = (lastSplash + 1 + (guint)g_random_int_range(0,(gint32)splashes->len - 1)) % splashes->len;
    }else{
        index = (guint)g_random_int_range(0,(gint32)splashes->len);
    }
    lastSplash = index;
    cs_crashStep("easter egg");
    if(splashToast != NULL){
        adw_toast_dismiss(splashToast);
    }
    splashToast = cs_toastNew(g_ptr_array_index(splashes,index));
    adw_toast_set_timeout(splashToast,3);
    g_signal_connect(splashToast,"dismissed",G_CALLBACK(onSplashDismissed),NULL);
    adw_toast_overlay_add_toast(G.toasts,splashToast);
}

static GtkWidget* buildVaultsPage(void){
    GtkWidget* view = adw_toolbar_view_new();
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),adw_window_title_new("CShield",NULL));
    GMenu* menu = g_menu_new();
    GMenu* tools = g_menu_new();
    g_menu_append(tools,"Password Generator","app.generator");
    g_menu_append(tools,"Import Vault from JSON…","app.import-vault");
    g_menu_append(tools,"Activity Log","app.activity-log");
    g_menu_append_section(menu,NULL,G_MENU_MODEL(tools));
    g_object_unref(tools);
    GMenu* app = g_menu_new();
    g_menu_append(app,"Preferences","app.preferences");
    g_menu_append(app,"About CShield","app.about");
    g_menu_append_section(menu,NULL,G_MENU_MODEL(app));
    g_object_unref(app);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),menuButton(G_MENU_MODEL(menu)));
    g_object_unref(menu);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);

    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL,24);
    gtk_widget_set_margin_top(box,36);
    gtk_widget_set_margin_bottom(box,36);
    gtk_widget_set_margin_start(box,24);
    gtk_widget_set_margin_end(box,24);

    GtkWidget* logo = gtk_image_new_from_icon_name(APP_ICON);
    gtk_image_set_pixel_size(GTK_IMAGE(logo),104);
    GtkGesture* logoClicks = gtk_gesture_click_new();       // easter egg : trois clics rapides
    g_signal_connect(logoClicks,"pressed",G_CALLBACK(onLogoPressed),NULL);
    gtk_widget_add_controller(logo,GTK_EVENT_CONTROLLER(logoClicks));
    gtk_box_append(GTK_BOX(box),logo);

    GtkWidget* titles = gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
    GtkWidget* title = gtk_label_new("Your Vaults");
    gtk_widget_add_css_class(title,"title-1");
    gtk_box_append(GTK_BOX(titles),title);
    GtkWidget* subtitle = gtk_label_new("Choose the vault to open.");
    gtk_widget_add_css_class(subtitle,"dim-label");
    gtk_box_append(GTK_BOX(titles),subtitle);
    gtk_box_append(GTK_BOX(box),titles);

    G.vaultsStack = GTK_STACK(gtk_stack_new());
    gtk_stack_set_vhomogeneous(G.vaultsStack,FALSE);
    G.vaultList = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(G.vaultList,GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(G.vaultList),"boxed-list");
    gtk_stack_add_named(G.vaultsStack,GTK_WIDGET(G.vaultList),"list");
    GtkWidget* empty = gtk_label_new("No vault yet. Create your first one to get started.");
    gtk_label_set_wrap(GTK_LABEL(empty),TRUE);
    gtk_label_set_justify(GTK_LABEL(empty),GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(empty,"dim-label");
    gtk_stack_add_named(G.vaultsStack,empty,"empty");
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(G.vaultsStack));

    GtkWidget* newVault = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(newVault),adw_button_content_new());
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(newVault))),"list-add-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(newVault))),"New Vault");
    gtk_widget_add_css_class(newVault,"pill");
    g_signal_connect_swapped(newVault,"clicked",G_CALLBACK(cs_dialogNewVault),NULL);
    GtkWidget* importVault = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(importVault),adw_button_content_new());
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(importVault))),"document-open-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(importVault))),"Import JSON");
    gtk_widget_add_css_class(importVault,"pill");
    gtk_widget_set_tooltip_text(importVault,"Create a vault from a JSON file (cshield encrypt)");
    g_signal_connect_swapped(importVault,"clicked",G_CALLBACK(cs_dialogImportVault),NULL);
    GtkWidget* buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    gtk_widget_set_halign(buttons,GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(buttons),newVault);
    gtk_box_append(GTK_BOX(buttons),importVault);
    gtk_box_append(GTK_BOX(box),buttons);

    GtkWidget* footer = gtk_label_new("Your vaults stay on this computer, encrypted with AES-256-GCM. No account, no cloud.");
    gtk_label_set_wrap(GTK_LABEL(footer),TRUE);
    gtk_label_set_justify(GTK_LABEL(footer),GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(footer,"dim-label");
    gtk_widget_add_css_class(footer,"caption");
    gtk_box_append(GTK_BOX(box),footer);

    GtkWidget* clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp),480);
    adw_clamp_set_child(ADW_CLAMP(clamp),box);
    GtkWidget* scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),clamp);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),scroll);
    return view;
}

void cs_showVaults(void){
    if(G.session != NULL){
        cs_lock(FALSE);
    }
    cs_refreshVaultList();
    cs_crashStep("page Vaults");
    gtk_stack_set_visible_child_name(G.pages,"vaults");
}

/* ---------- Page "unlock" ---------- */

static void showUnlockError(const char* message){
    gtk_label_set_text(G.unlockError,message);
    gtk_widget_set_visible(GTK_WIDGET(G.unlockError),message != NULL && message[0] != '\0');
}

static void onOpened(CsStatus status,CsSession* session){
    if(status != CS_OK){
        cs_sessionClose(session);
        showUnlockError(cs_statusMessage(status));
        gtk_widget_grab_focus(G.unlockEntry);
        return;
    }
    G.session = session;
    G.lastActivity = g_get_monotonic_time();
    showUnlockError(NULL);
    cs_refreshIterations();
    adw_window_title_set_title(G.vaultTitle,cs_sessionVault(session));
    setSessionActionsEnabled(TRUE);
    cs_viewRefresh(NULL,NULL);
    cs_crashStep("page Vault (opened)");
    gtk_stack_set_visible_child_name(G.pages,"main");
}

static void onUnlockClicked(void){
    if(G.busy || G.vaultName == NULL){
        return;
    }
    const char* text = gtk_editable_get_text(GTK_EDITABLE(G.unlockEntry));
    if(text == NULL || text[0] == '\0'){
        showUnlockError("Enter the master password.");
        return;
    }
    CsJob* job = g_new0(CsJob,1);
    job->kind = JOB_OPEN;
    job->vault = g_strdup(G.vaultName);
    job->pwd = g_strdup(text);
    gtk_editable_set_text(GTK_EDITABLE(G.unlockEntry),"");
    showUnlockError(NULL);
    startJob(job);
}

static GtkLabel* unlockInfo = NULL;

static GtkWidget* buildUnlockPage(void){
    GtkWidget* view = adw_toolbar_view_new();
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),gtk_label_new(NULL));
    GtkWidget* back = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(back),adw_button_content_new());
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(back))),"go-previous-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(back))),"Vaults");
    g_signal_connect_swapped(back,"clicked",G_CALLBACK(cs_showVaults),NULL);
    adw_header_bar_pack_start(ADW_HEADER_BAR(header),back);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);

    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL,20);
    gtk_widget_set_valign(box,GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(box,24);
    gtk_widget_set_margin_bottom(box,48);
    gtk_widget_set_margin_start(box,24);
    gtk_widget_set_margin_end(box,24);

    GtkWidget* lock = gtk_image_new_from_icon_name("system-lock-screen-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(lock),44);
    gtk_widget_add_css_class(lock,"cs-lock-circle");
    gtk_widget_set_halign(lock,GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(box),lock);

    G.unlockTitle = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_ellipsize(G.unlockTitle,PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(GTK_WIDGET(G.unlockTitle),"title-1");
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(G.unlockTitle));
    GtkWidget* hint = gtk_label_new("Enter your master password to open this vault.");
    gtk_label_set_wrap(GTK_LABEL(hint),TRUE);
    gtk_label_set_justify(GTK_LABEL(hint),GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(hint,"dim-label");
    gtk_box_append(GTK_BOX(box),hint);

    GtkWidget* group = adw_preferences_group_new();
    G.unlockEntry = adw_password_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(G.unlockEntry),"Master password");
    g_signal_connect_swapped(G.unlockEntry,"entry-activated",G_CALLBACK(onUnlockClicked),NULL);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),G.unlockEntry);
    gtk_box_append(GTK_BOX(box),group);

    G.unlockError = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_wrap(G.unlockError,TRUE);
    gtk_label_set_justify(G.unlockError,GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(G.unlockError),"error");
    gtk_widget_set_visible(GTK_WIDGET(G.unlockError),FALSE);
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(G.unlockError));

    G.unlockButtonStack = GTK_STACK(gtk_stack_new());
    gtk_stack_add_named(G.unlockButtonStack,gtk_label_new("Unlock"),"label");
    GtkWidget* spinner = gtk_spinner_new();
    gtk_spinner_start(GTK_SPINNER(spinner));
    gtk_stack_add_named(G.unlockButtonStack,spinner,"spinner");
    G.unlockButton = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(G.unlockButton),GTK_WIDGET(G.unlockButtonStack));
    gtk_widget_add_css_class(G.unlockButton,"pill");
    gtk_widget_add_css_class(G.unlockButton,"suggested-action");
    g_signal_connect_swapped(G.unlockButton,"clicked",G_CALLBACK(onUnlockClicked),NULL);
    gtk_box_append(GTK_BOX(box),G.unlockButton);

    unlockInfo = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_wrap(unlockInfo,TRUE);
    gtk_label_set_xalign(unlockInfo,0);
    gtk_widget_add_css_class(GTK_WIDGET(unlockInfo),"cs-info");
    gtk_widget_add_css_class(GTK_WIDGET(unlockInfo),"caption");
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(unlockInfo));

    GtkWidget* clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp),380);
    adw_clamp_set_child(ADW_CLAMP(clamp),box);
    GtkWidget* scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),clamp);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),scroll);
    return view;
}

void cs_showUnlock(const char* vault){
    if(vault != G.vaultName){
        g_free(G.vaultName);
        G.vaultName = g_strdup(vault);
    }
    gtk_label_set_text(G.unlockTitle,G.vaultName);
    const char* plural = "";
    if(G.settings.autolockMinutes > 1){
        plural = "s";
    }
    char* info = g_strdup_printf("A forgotten master password cannot be recovered: that is what protects your data. "
                                 "The vault locks itself after %d minute%s of inactivity.",
                                 G.settings.autolockMinutes,plural);
    gtk_label_set_text(unlockInfo,info);
    g_free(info);
    showUnlockError(NULL);
    if(G.vaultName != NULL){
        cs_crashStep("page Unlock ('%s')",G.vaultName);
    }else{
        cs_crashStep("page Unlock ('?')");
    }
    gtk_stack_set_visible_child_name(G.pages,"unlock");
    gtk_widget_grab_focus(G.unlockEntry);
}

/* ---------- Verrouillage ---------- */

void cs_lock(gboolean showToast){
    if(G.session == NULL || G.busy){
        return;
    }
    if(G.openDialog != NULL){
        adw_dialog_force_close(G.openDialog);
        G.openDialog = NULL;
    }
    cs_clipboardClearSecret();
    cs_viewReset();
    cs_sessionClose(G.session);
    G.session = NULL;
    setSessionActionsEnabled(FALSE);
    cs_showUnlock(G.vaultName);
    if(showToast){
        cs_toast("Vault locked");
    }
}

static gboolean onAutolockTick(gpointer data){
    (void)data;
    if(G.session != NULL && !G.busy){
        gint64 idle = g_get_monotonic_time() - G.lastActivity;
        if(idle >= (gint64)G.settings.autolockMinutes * 60 * G_USEC_PER_SEC){
            cs_lock(FALSE);
            cs_toast("Vault locked after inactivity");
        }
    }
    return G_SOURCE_CONTINUE;
}

static void noteActivity(void){
    G.lastActivity = g_get_monotonic_time();
}

static gboolean onKeyCapture(GtkEventControllerKey* controller,guint keyval,guint keycode,GdkModifierType state,gpointer data){
    (void)controller;
    (void)keyval;
    (void)keycode;
    (void)state;
    (void)data;
    noteActivity();
    return G.busy;      // pendant un travail en arrière-plan, les touches sont ignorées
}

static void onMotion(GtkEventControllerMotion* controller,double x,double y,gpointer data){
    (void)controller;
    (void)x;
    (void)y;
    (void)data;
    noteActivity();
}

static void onPress(GtkGestureClick* gesture,int n,double x,double y,gpointer data){
    (void)gesture;
    (void)n;
    (void)x;
    (void)y;
    (void)data;
    noteActivity();
}

/* ---------- Fenêtre ---------- */

static gboolean onCloseRequest(GtkWindow* window,gpointer data){
    (void)window;
    (void)data;
    if(G.busy){
        G.quitAfterJob = TRUE;      // la sauvegarde en cours se termine d'abord
        return TRUE;
    }
    cs_clipboardClearSecret();
    if(G.session != NULL){
        cs_viewReset();
        cs_sessionClose(G.session);
        G.session = NULL;
    }
    return FALSE;
}

static void onAction(GSimpleAction* action,GVariant* parameter,gpointer data){
    (void)parameter;
    (void)data;
    if(G.busy){
        return;
    }
    const char* name = g_action_get_name(G_ACTION(action));
    cs_crashStep("action '%s'",name);
    if(g_strcmp0(name,"preferences") == 0){
        cs_dialogPreferences();
    }else if(g_strcmp0(name,"about") == 0){
        cs_dialogAbout();
    }else if(g_strcmp0(name,"quit") == 0){
        gtk_window_close(G.window);
    }else if(g_strcmp0(name,"lock") == 0){
        cs_lock(TRUE);
    }else if(g_strcmp0(name,"new-entry") == 0){
        cs_dialogEntry(G.selApp,NULL);
    }else if(g_strcmp0(name,"search") == 0){
        cs_viewFocusSearch();
    }else if(g_strcmp0(name,"change-password") == 0){
        cs_dialogChangePassword();
    }else if(g_strcmp0(name,"switch-vault") == 0){
        cs_showVaults();
    }else if(g_strcmp0(name,"copy-password") == 0){
        cs_viewCopySelectedPassword();
    }else if(g_strcmp0(name,"clear-clipboard") == 0){
        cs_clipboardClearSecret();
        cs_toast("Clipboard cleared");
    }else if(g_strcmp0(name,"generator") == 0){
        cs_dialogGenerator();
    }else if(g_strcmp0(name,"import-vault") == 0){
        cs_dialogImportVault();
    }else if(g_strcmp0(name,"activity-log") == 0){
        cs_dialogLog();
    }else if(g_strcmp0(name,"delete-app") == 0 && G.selApp != NULL){
        cs_dialogDeleteApp(G.selApp);
    }
}

// Actions sur un vault de la liste (paramètre : son nom)
static void onVaultAction(GSimpleAction* action,GVariant* parameter,gpointer data){
    (void)data;
    if(G.busy || parameter == NULL){
        return;
    }
    const char* name = g_action_get_name(G_ACTION(action));
    const char* vault = g_variant_get_string(parameter,NULL);
    cs_crashStep("action '%s' on vault '%s'",name,vault);
    if(g_strcmp0(name,"vault-rename") == 0){
        cs_dialogRenameVault(vault);
    }else if(g_strcmp0(name,"vault-copy") == 0){
        cs_dialogCopyVault(vault);
    }else if(g_strcmp0(name,"vault-backups") == 0){
        cs_dialogBackups(vault);
    }else if(g_strcmp0(name,"vault-export") == 0){
        cs_dialogExportVault(vault);
    }else if(g_strcmp0(name,"vault-remove") == 0){
        cs_dialogRemoveVault(vault);
    }else if(g_strcmp0(name,"vault-default") == 0){
        cs_setDefaultVaultFromGui(vault);
    }
}

static void addActions(void){
    static const char* names[] = {"preferences","about","quit","lock","new-entry","search","change-password",
                                  "switch-vault","copy-password","clear-clipboard","generator","import-vault",
                                  "activity-log","delete-app"};
    for(size_t i=0;i<G_N_ELEMENTS(names);i++){
        GSimpleAction* action = g_simple_action_new(names[i],NULL);
        g_signal_connect(action,"activate",G_CALLBACK(onAction),NULL);
        g_action_map_add_action(G_ACTION_MAP(G.app),G_ACTION(action));
        g_object_unref(action);
    }
    static const char* vaultActions[] = {"vault-rename","vault-copy","vault-backups","vault-export","vault-remove",
                                         "vault-default"};
    for(size_t i=0;i<G_N_ELEMENTS(vaultActions);i++){
        GSimpleAction* action = g_simple_action_new(vaultActions[i],G_VARIANT_TYPE_STRING);
        g_signal_connect(action,"activate",G_CALLBACK(onVaultAction),NULL);
        g_action_map_add_action(G_ACTION_MAP(G.app),G_ACTION(action));
        g_object_unref(action);
    }
    static const struct{ const char* action; const char* accel; }accels[] = {
        {"app.preferences","<Control>comma"},
        {"app.quit","<Control>q"},
        {"app.lock","<Control>l"},
        {"app.new-entry","<Control>n"},
        {"app.search","<Control>f"},
        {"app.copy-password","<Control><Shift>c"},
    };
    for(size_t i=0;i<G_N_ELEMENTS(accels);i++){
        const char* list[] = {accels[i].accel,NULL};
        gtk_application_set_accels_for_action(GTK_APPLICATION(G.app),accels[i].action,list);
    }
    setSessionActionsEnabled(FALSE);
}

/* Le lancement précédent a planté : on le dit, la trace est dans le journal des erreurs */
static gboolean openErrorLog(gpointer data){
    (void)data;
    cs_dialogLogErrors();
    return G_SOURCE_REMOVE;
}

static void onCrashNoticeResponse(AdwAlertDialog* alert,const char* response,gpointer data){
    (void)alert;
    (void)data;
    if(g_strcmp0(response,"log") == 0){
        g_idle_add(openErrorLog,NULL);      // après la fermeture de cette alerte
    }
}

static void showCrashNotice(void){
    AdwDialog* alert = adw_alert_dialog_new("CShield Closed Unexpectedly",
        "The last session ended with a crash. What happened was written to the error log: "
        "you can send it to BetaTetras so it gets fixed.");
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(alert),"close","Close","log","Show Error Log",NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(alert),"log",ADW_RESPONSE_SUGGESTED);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(alert),"log");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(alert),"close");
    g_signal_connect(alert,"response",G_CALLBACK(onCrashNoticeResponse),NULL);
    cs_presentDialog(alert);
}

static void onActivate(GApplication* application,gpointer data){
    (void)data;
    if(G.window != NULL){
        gtk_window_present(G.window);
        return;
    }
    cs_settingsLoad(&G.settings);
    setupStyle();
    cs_applyTextSize();
    addActions();
    gtk_window_set_default_icon_name(APP_ICON);

    G.window = GTK_WINDOW(adw_application_window_new(GTK_APPLICATION(application)));
    gtk_window_set_title(G.window,"CShield");
    gtk_window_set_default_size(G.window,1180,760);
    gtk_widget_set_size_request(GTK_WIDGET(G.window),940,600);
    g_signal_connect(G.window,"close-request",G_CALLBACK(onCloseRequest),NULL);

    GtkEventController* keys = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(keys,GTK_PHASE_CAPTURE);
    g_signal_connect(keys,"key-pressed",G_CALLBACK(onKeyCapture),NULL);
    gtk_widget_add_controller(GTK_WIDGET(G.window),keys);
    GtkEventController* motion = gtk_event_controller_motion_new();
    g_signal_connect(motion,"motion",G_CALLBACK(onMotion),NULL);
    gtk_widget_add_controller(GTK_WIDGET(G.window),motion);
    GtkGesture* click = gtk_gesture_click_new();
    gtk_event_controller_set_propagation_phase(GTK_EVENT_CONTROLLER(click),GTK_PHASE_CAPTURE);
    g_signal_connect(click,"pressed",G_CALLBACK(onPress),NULL);
    gtk_widget_add_controller(GTK_WIDGET(G.window),GTK_EVENT_CONTROLLER(click));

    G.pages = GTK_STACK(gtk_stack_new());
    gtk_stack_set_transition_type(G.pages,GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_add_named(G.pages,buildVaultsPage(),"vaults");
    gtk_stack_add_named(G.pages,buildUnlockPage(),"unlock");
    gtk_stack_add_named(G.pages,cs_buildMainPage(),"main");

    G.toasts = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    adw_toast_overlay_set_child(G.toasts,GTK_WIDGET(G.pages));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(G.window),GTK_WIDGET(G.toasts));

    G.autolockSource = g_timeout_add_seconds(5,onAutolockTick,NULL);

    // Premier lancement : dossiers et conf.json, comme la CLI
    if(cs_setupIfNeeded() != 0 || isConfReadable() != 0){
        cs_refreshVaultList();
        gtk_stack_set_visible_child_name(G.pages,"vaults");
        gtk_window_present(G.window);
        AdwDialog* alert = adw_alert_dialog_new("CShield cannot start",
            "The configuration (.config/conf.json) cannot be read or created. Details are in log/error.log.");
        adw_alert_dialog_add_response(ADW_ALERT_DIALOG(alert),"close","Close");
        adw_dialog_present(alert,GTK_WIDGET(G.window));
        return;
    }
    cs_refreshIterations();

    // Coffre par défaut : directement l'écran de déverrouillage
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault) == 0 && defaultVault != NULL && defaultVault[0] != '\0'
       && vaultAlreadyCreated(defaultVault,NULL) == 1){
        cs_refreshVaultList();
        cs_showUnlock(defaultVault);
    }else{
        cs_showVaults();
    }
    free(defaultVault);
    gtk_window_present(G.window);
    if(cs_crashLastRunCrashed()){
        showCrashNotice();
    }
    cs_crashTestIfAsked();
}

static void onShutdown(GApplication* application,gpointer data){
    (void)application;
    (void)data;
    cs_crashStep("quit");
    cs_clipboardClearSecret();
    if(G.session != NULL){
        cs_sessionClose(G.session);
        G.session = NULL;
    }
}

int main(int argc,char* argv[]){
    /* Interface en anglais seulement : sans ça, GTK et libadwaita traduisent leurs propres textes
       ("Details", "Credits", "Cancel"...) dans la langue du système quand leurs traductions sont installées. */
    g_setenv("LANGUAGE","en",TRUE);
    cs_crashInstall();          // plantages et messages de GTK -> log/error.log
    #ifndef _WIN32
        umask(0077);        // fichiers créés : lisibles seulement par l'utilisateur
    #endif
    #ifdef _WIN32
        GApplicationFlags flags = G_APPLICATION_NON_UNIQUE;     // pas de bus D-Bus sous Windows
    #else
        GApplicationFlags flags = G_APPLICATION_DEFAULT_FLAGS;  // une seule fenêtre : un 2e lancement la remet devant
    #endif
    G.app = adw_application_new(APP_ID,flags);
    // Style et icônes : sans ça, GTK les chercherait dans un dossier tiré de APP_ID
    g_application_set_resource_base_path(G_APPLICATION(G.app),"/me/tetras/CShield");
    g_signal_connect(G.app,"activate",G_CALLBACK(onActivate),NULL);
    g_signal_connect(G.app,"shutdown",G_CALLBACK(onShutdown),NULL);
    int status = g_application_run(G_APPLICATION(G.app),argc,argv);
    g_object_unref(G.app);
    return status;
}
