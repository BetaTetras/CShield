// Tout ce que la CLI sait faire en dehors des entrées une par une :
//   vaults        rename, copy, backups, restore, decrypt (export), encrypt (import), remove, config --default_vault
//   application   dlt --app <app> sans --id (toutes ses entrées)
//   outils        gen (générateur sans vault), log (journal des actions et des erreurs)
// Les opérations qui demandent le mot de passe maître (PBKDF2) passent par cs_runWork : la fenêtre ne gèle pas.
// Les vérifications elles-mêmes sont dans gui_session.c, testées par tests/test.c.

#include <stdlib.h>
#include <string.h>

#include "gui.h"
#include "gui_clipboard.h"
#include "gui_crash.h"
#include "bt_api.h"
#include "bt_log.h"
#include "bt_utils.h"

/* ---------- Outils ---------- */

// Explication sous forme de texte, dans son propre groupe
static GtkWidget* addNote(GtkWidget* page,const char* text,gboolean warning){
    GtkWidget* label = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(label),TRUE);
    gtk_label_set_xalign(GTK_LABEL(label),0);
    if(warning){
        gtk_widget_add_css_class(label,"cs-warning");
    }else{
        gtk_widget_add_css_class(label,"dim-label");
    }
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),label);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));
    return label;
}

// Bouton d'action d'un formulaire en rouge (suppression, export en clair)
static void makeDestructive(GtkWidget* button){
    gtk_widget_remove_css_class(button,"suggested-action");
    gtk_widget_add_css_class(button,"destructive-action");
}

// Ouvre le dossier qui contient path dans le gestionnaire de fichiers (Explorateur sous Windows)
static void showContainingFolder(const char* path){
    if(path == NULL){
        return;
    }
    GFile* file = g_file_new_for_path(path);
    GFile* parent = g_file_get_parent(file);
    GtkFileLauncher* launcher;
    if(parent != NULL){
        launcher = gtk_file_launcher_new(parent);      // le dossier qui contient le fichier
    }else{
        launcher = gtk_file_launcher_new(file);
    }
    gtk_file_launcher_launch(launcher,G.window,NULL,NULL,NULL);
    g_object_unref(launcher);
    if(parent != NULL){
        g_object_unref(parent);
    }
    g_object_unref(file);
}

/* ---------- Renommer / dupliquer un vault (rename, copy) ---------- */

typedef struct{
    AdwDialog* dialog;
    char* vault;
    gboolean copy;              // TRUE : dupliquer, FALSE : renommer
    GtkWidget* nameRow;
    GtkWidget* error;
}NameDialog;

static void freeNameDialog(gpointer p){
    NameDialog* d = p;
    g_free(d->vault);
    g_free(d);
}

static void onNameConfirm(NameDialog* d){
    if(G.busy){
        return;
    }
    char* name = cs_strippedText(d->nameRow);
    if(!d->copy && bt_strcmp(name,d->vault) == 0){       // rien à faire
        g_free(name);
        adw_dialog_close(d->dialog);
        return;
    }
    CsStatus status;
    int backupsFailed = 0;
    if(d->copy){
        status = cs_vaultCopy(d->vault,name);
    }else{
        status = cs_vaultRename(d->vault,name,&backupsFailed);
    }
    if(status != CS_OK){
        cs_setError(d->error,cs_statusMessage(status));
        g_free(name);
        return;
    }
    if(!d->copy && G.vaultName != NULL && bt_strcmp(G.vaultName,d->vault) == 0){
        g_free(G.vaultName);
        G.vaultName = g_strdup(name);
    }
    char* message;
    if(d->copy){
        message = g_strdup_printf("“%s” duplicated as “%s”",d->vault,name);
    }else if(backupsFailed){
        message = g_strdup_printf("“%s” renamed to “%s”, but its backups kept the old name",d->vault,name);
    }else{
        message = g_strdup_printf("“%s” renamed to “%s”",d->vault,name);
    }
    cs_toast(message);
    g_free(message);
    g_free(name);
    cs_refreshVaultList();
    adw_dialog_close(d->dialog);
}

static void nameDialog(const char* vault,gboolean copy){
    if(G.busy || vault == NULL){
        return;
    }
    NameDialog* d = g_new0(NameDialog,1);
    d->vault = g_strdup(vault);
    d->copy = copy;

    GtkWidget* page = adw_preferences_page_new();
    d->error = cs_addErrorGroup(page);
    GtkWidget* group = adw_preferences_group_new();
    char* description;
    if(copy){
        description = g_markup_printf_escaped("The copy of “%s” stays encrypted and opens with the same master password.",vault);
    }else{
        description = g_markup_printf_escaped("Only the name of “%s” changes: its master password and its entries stay the same.",vault);
    }
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),description);
    g_free(description);
    if(copy){
        d->nameRow = cs_entryRow("Name of the copy");
    }else{
        d->nameRow = cs_entryRow("New name");
    }
    char* initial;
    if(copy){
        initial = g_strdup_printf("%s_copy",vault);
    }else{
        initial = g_strdup(vault);
    }
    gtk_editable_set_text(GTK_EDITABLE(d->nameRow),initial);
    g_free(initial);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),d->nameRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));

    GtkWidget* button = NULL;
    if(copy){
        d->dialog = cs_formDialog("Duplicate Vault","Duplicate",&button,page);
    }else{
        d->dialog = cs_formDialog("Rename Vault","Rename",&button,page);
    }
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeNameDialog);
    g_signal_connect_swapped(button,"clicked",G_CALLBACK(onNameConfirm),d);
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(d->nameRow);
    gtk_editable_select_region(GTK_EDITABLE(d->nameRow),0,-1);
}

void cs_dialogRenameVault(const char* vault){
    nameDialog(vault,FALSE);
}

void cs_dialogCopyVault(const char* vault){
    nameDialog(vault,TRUE);
}

/* ---------- Vault par défaut (config --default_vault) ---------- */

void cs_setDefaultVaultFromGui(const char* vault){
    if(G.busy || vault == NULL){
        return;
    }
    char* copy = g_strdup(vault);
    if(setDefaultVault(copy) != 0){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
    }else{
        char* message = g_strdup_printf("“%s” is now the default vault",vault);
        cs_toast(message);
        g_free(message);
    }
    g_free(copy);
    cs_refreshVaultList();
}

/* ---------- Sauvegardes d'un vault (backups) ---------- */

static void onRestoreClicked(GtkWidget* button,AdwDialog* dialog){
    // Copies : les originaux sont libérés avec la fenêtre
    char* vault = g_strdup(g_object_get_data(G_OBJECT(dialog),"vault"));
    char* day = g_strdup(g_object_get_data(G_OBJECT(button),"day"));
    adw_dialog_close(dialog);
    cs_dialogRestoreBackup(vault,day);
    g_free(vault);
    g_free(day);
}

static void onBackupsPreferences(AdwDialog* dialog){
    adw_dialog_close(dialog);
    cs_dialogPreferences();
}

void cs_dialogBackups(const char* vault){
    if(G.busy || vault == NULL){
        return;
    }

    // 1. On lit le réglage et la liste des sauvegardes, de la plus récente à la plus ancienne
    int kept = 0;
    char* folder = NULL;
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 0;
    if(getBackups(&kept) || getBackupsPathFromVaultName(&folder,vault) || getAllBackupsFromVault(folder,&names,&sizes,&count)){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        free(folder);
        return;
    }
    free(folder);

    AdwDialog* dialog = adw_dialog_new();
    g_object_set_data_full(G_OBJECT(dialog),"vault",g_strdup(vault),g_free);
    adw_dialog_set_title(dialog,"Backups");
    adw_dialog_set_content_width(dialog,460);
    GtkWidget* view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),adw_header_bar_new());

    if(count == 0){
        // 2. Aucune sauvegarde : on dit pourquoi
        GtkWidget* empty = adw_status_page_new();
        gtk_widget_add_css_class(empty,"compact");
        adw_status_page_set_icon_name(ADW_STATUS_PAGE(empty),"document-open-recent-symbolic");
        if(kept > 0){
            adw_status_page_set_title(ADW_STATUS_PAGE(empty),"No backup yet");
            adw_status_page_set_description(ADW_STATUS_PAGE(empty),"A copy is made the first time you open this vault each day.");
        }else{
            adw_status_page_set_title(ADW_STATUS_PAGE(empty),"Backups are turned off");
            GtkWidget* button = gtk_button_new_with_label("Preferences");
            gtk_widget_add_css_class(button,"pill");
            gtk_widget_set_halign(button,GTK_ALIGN_CENTER);
            g_signal_connect_swapped(button,"clicked",G_CALLBACK(onBackupsPreferences),dialog);
            adw_status_page_set_child(ADW_STATUS_PAGE(empty),button);
        }
        adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),empty);
    }else{
        // 3. Sinon une ligne par sauvegarde
        GtkWidget* group = adw_preferences_group_new();
        char* title = g_markup_escape_text(vault,-1);       // un nom de vault peut contenir "&"
        adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),title);
        g_free(title);
        char* description;
        if(kept == 0){
            description = g_strdup("No new copy is made, but these ones can still be restored.");
        }else if(kept == 1){
            description = g_strdup("A copy is made the first time you open this vault each day, if it has changed. Only the last one is kept.");
        }else{
            description = g_strdup_printf("A copy is made the first time you open this vault each day, if it has changed. The last %d are kept.",kept);
        }
        adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),description);
        g_free(description);

        GDate today;
        g_date_clear(&today,1);
        g_date_set_time_t(&today,time(NULL));               // date d'ici, comme le nom des sauvegardes
        for(size_t i=0;i<count;i++){
            char day[11];
            g_snprintf(day,sizeof day,"%.10s",names[i]);    // sans ".cshield"
            GDateYear year = (GDateYear)atoi(day);
            GDateMonth month = (GDateMonth)atoi(day + 5);
            GDateDay dayOfMonth = (GDateDay)atoi(day + 8);
            if(!isValidDate(day) || !g_date_valid_dmy(dayOfMonth,month,year)){
                continue;                                   // fichier mis là à la main : pas une vraie date
            }

            // "Today", "Yesterday" ou "9 days ago" (rien si la date est dans le futur)
            GDate date;
            g_date_clear(&date,1);
            g_date_set_dmy(&date,dayOfMonth,month,year);
            int age = g_date_days_between(&date,&today);
            char* size = cs_formatSize((guint64)sizes[i]);
            char* subtitle;
            if(age == 0){
                subtitle = g_strdup_printf("Today · %s",size);
            }else if(age == 1){
                subtitle = g_strdup_printf("Yesterday · %s",size);
            }else if(age > 1){
                subtitle = g_strdup_printf("%d days ago · %s",age,size);
            }else{
                subtitle = g_strdup(size);
            }

            char iso[32];
            g_snprintf(iso,sizeof iso,"%sT00:00:00",day);
            char* shown = cs_formatDate(iso,TRUE);
            GtkWidget* row = adw_action_row_new();
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),shown);
            adw_action_row_set_subtitle(ADW_ACTION_ROW(row),subtitle);

            GtkWidget* button = gtk_button_new_with_label("Restore…");
            char* tooltip = g_strdup_printf("Restore the backup of %s",shown);
            gtk_widget_set_tooltip_text(button,tooltip);
            gtk_widget_set_valign(button,GTK_ALIGN_CENTER);
            g_object_set_data_full(G_OBJECT(button),"day",g_strdup(day),g_free);
            g_signal_connect(button,"clicked",G_CALLBACK(onRestoreClicked),dialog);
            adw_action_row_add_suffix(ADW_ACTION_ROW(row),button);
            adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),row);

            g_free(tooltip);
            g_free(shown);
            g_free(subtitle);
            g_free(size);
        }

        if(kept == 0){
            GtkWidget* banner = adw_banner_new("Backups are turned off");
            adw_banner_set_button_label(ADW_BANNER(banner),"Preferences");
            adw_banner_set_revealed(ADW_BANNER(banner),TRUE);
            g_signal_connect_swapped(banner,"button-clicked",G_CALLBACK(onBackupsPreferences),dialog);
            adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),banner);
        }
        GtkWidget* page = adw_preferences_page_new();
        adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));
        adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),page);
    }

    bt_deepFree(count,(void**)names);
    free(sizes);
    adw_dialog_set_child(dialog,view);
    cs_presentDialog(dialog);
}

/* ---------- Restaurer une sauvegarde (restore) ---------- */

typedef struct{
    AdwDialog* dialog;
    char* vault;
    char* date;                 // "2026-12-30"
    GtkWidget* pwdRow;
    GtkWidget* error;
    char* pwd;                  // copie pour le thread (effacée au retour)
}RestoreDialog;

static void freeRestoreDialog(gpointer p){
    RestoreDialog* d = p;
    cs_wipeAndFree(d->pwd);
    g_free(d->vault);
    g_free(d->date);
    g_free(d);
}

static CsStatus restoreWork(gpointer data){
    RestoreDialog* d = data;
    return cs_vaultRestore(d->vault,d->date,d->pwd);
}

static void onRestored(CsStatus status,gpointer data){
    RestoreDialog* d = data;
    cs_wipeAndFree(d->pwd);
    d->pwd = NULL;
    if(status != CS_OK){
        if(status == CS_ERR_NOT_FOUND){
            cs_setError(d->error,"This backup no longer exists.");
        }else{
            cs_setError(d->error,cs_statusMessage(status));
        }
        if(status == CS_ERR_BAD_PASSWORD){
            gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),"");
            gtk_widget_grab_focus(d->pwdRow);
        }
        return;
    }
    char* message = g_strdup_printf("“%s” restored",d->vault);
    cs_toast(message);
    g_free(message);
    cs_refreshVaultList();
    adw_dialog_close(d->dialog);
}

static void onRestore(RestoreDialog* d){
    if(G.busy){
        return;
    }
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    if(pwd[0] == '\0'){
        cs_setError(d->error,cs_statusMessage(CS_ERR_EMPTY_PASSWORD));
        return;
    }
    cs_wipeAndFree(d->pwd);
    d->pwd = g_strdup(pwd);
    cs_setError(d->error,NULL);
    cs_runWork(restoreWork,onRestored,d);
}

void cs_dialogRestoreBackup(const char* vault,const char* date){
    if(G.busy || vault == NULL || date == NULL){
        return;
    }
    RestoreDialog* d = g_new0(RestoreDialog,1);
    d->vault = g_strdup(vault);
    d->date = g_strdup(date);

    GtkWidget* page = adw_preferences_page_new();
    d->error = cs_addErrorGroup(page);
    char iso[32];
    g_snprintf(iso,sizeof iso,"%.10sT00:00:00",date);
    char* day = cs_formatDate(iso,TRUE);
    char* warning = g_strdup_printf("“%s” will be replaced by its backup of %s. Everything changed since then is lost.",vault,day);
    addNote(page,warning,TRUE);
    g_free(warning);
    g_free(day);
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),"Enter the master password of this backup.");
    d->pwdRow = cs_passwordRow("Master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),d->pwdRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));

    GtkWidget* button = NULL;
    d->dialog = cs_formDialog("Restore Backup","Restore",&button,page);
    makeDestructive(button);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeRestoreDialog);
    g_signal_connect_swapped(button,"clicked",G_CALLBACK(onRestore),d);
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(d->pwdRow);
}

/* ---------- Exporter en JSON clair (decrypt) ---------- */

typedef struct{
    AdwDialog* dialog;
    char* vault;
    GtkWidget* pwdRow;
    GtkWidget* error;
    char* pwd;                  // copie pour le thread (effacée au retour)
    char* jsonPath;             // rempli par cs_vaultExport
}ExportDialog;

static void freeExportDialog(gpointer p){
    ExportDialog* d = p;
    cs_wipeAndFree(d->pwd);
    g_free(d->vault);
    free(d->jsonPath);
    g_free(d);
}

static CsStatus exportWork(gpointer data){
    ExportDialog* d = data;
    free(d->jsonPath);
    d->jsonPath = NULL;
    return cs_vaultExport(d->vault,d->pwd,&d->jsonPath);
}

static void onExportedResponse(AdwAlertDialog* alert,const char* response,gpointer data){
    (void)data;
    if(g_strcmp0(response,"folder") == 0){
        showContainingFolder(g_object_get_data(G_OBJECT(alert),"path"));
    }
}

static void onExported(CsStatus status,gpointer data){
    ExportDialog* d = data;
    cs_wipeAndFree(d->pwd);
    d->pwd = NULL;
    if(status == CS_ERR_EXISTS){
        const char* jsonPath = "The JSON file";
        if(d->jsonPath != NULL){
            jsonPath = d->jsonPath;
        }
        char* message = g_strdup_printf("“%s” already exists. Move or delete it, then export again.",jsonPath);
        cs_setError(d->error,message);
        g_free(message);
        return;
    }
    if(status != CS_OK){
        cs_setError(d->error,cs_statusMessage(status));
        if(status == CS_ERR_BAD_PASSWORD){
            gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),"");
            gtk_widget_grab_focus(d->pwdRow);
        }
        return;
    }

    char* path = g_strdup(d->jsonPath);
    adw_dialog_close(d->dialog);
    AdwDialog* alert = adw_alert_dialog_new("Vault Exported",NULL);
    adw_alert_dialog_format_body(ADW_ALERT_DIALOG(alert),
        "The unencrypted file is:\n%s\n\nAnyone who can open it can read all your passwords. Delete it once you are done, "
        "or turn it back into a vault with Import JSON.",path);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(alert),"folder","Show in Folder","ok","OK",NULL);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(alert),"ok");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(alert),"ok");
    g_object_set_data_full(G_OBJECT(alert),"path",path,g_free);
    g_signal_connect(alert,"response",G_CALLBACK(onExportedResponse),NULL);
    adw_dialog_present(alert,GTK_WIDGET(G.window));
}

static void onExport(ExportDialog* d){
    if(G.busy){
        return;
    }
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    if(pwd[0] == '\0'){
        cs_setError(d->error,cs_statusMessage(CS_ERR_EMPTY_PASSWORD));
        return;
    }
    cs_setError(d->error,NULL);
    cs_wipeAndFree(d->pwd);
    d->pwd = g_strdup(pwd);
    cs_runWork(exportWork,onExported,d);
}

void cs_dialogExportVault(const char* vault){
    if(G.busy || vault == NULL){
        return;
    }
    ExportDialog* d = g_new0(ExportDialog,1);
    d->vault = g_strdup(vault);

    GtkWidget* page = adw_preferences_page_new();
    d->error = cs_addErrorGroup(page);
    char* warning = g_strdup_printf("This writes everything in “%s” (passwords, history, links, notes and tags) to a plain, "
                                    "unencrypted JSON file next to your vaults. Anyone who can read that file can read "
                                    "your passwords.",vault);
    addNote(page,warning,TRUE);
    g_free(warning);
    GtkWidget* group = adw_preferences_group_new();
    d->pwdRow = cs_passwordRow("Master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),d->pwdRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));

    GtkWidget* button = NULL;
    d->dialog = cs_formDialog("Export as JSON","Export",&button,page);
    makeDestructive(button);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeExportDialog);
    g_signal_connect_swapped(button,"clicked",G_CALLBACK(onExport),d);
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(d->pwdRow);
}

/* ---------- Importer un JSON (encrypt [-e] [-r]) ---------- */

typedef struct{
    AdwDialog* dialog;
    GtkWidget* fileRow;         // AdwActionRow : le fichier choisi en sous-titre
    GtkWidget* nameRow;
    GtkWidget* pwdRow;
    GtkWidget* confirmRow;
    GtkWidget* replaceRow;
    GtkWidget* eraseRow;
    GtkWidget* error;
    char* file;                 // chemin du JSON (UTF-8)
    // Pour le thread
    char* name;
    char* pwd;
    int replace;
    int iterations;
    int replaced;
    CsJsonProblem problem;
}ImportDialog;

static void freeImportDialog(gpointer p){
    ImportDialog* d = p;
    cs_wipeAndFree(d->pwd);
    cs_jsonProblemClear(&d->problem);
    g_free(d->file);
    g_free(d->name);
    g_free(d);
}

static void onJsonChosen(GObject* source,GAsyncResult* result,gpointer data){
    AdwDialog* dialog = data;              // référence prise avant l'ouverture du sélecteur
    ImportDialog* d = g_object_get_data(G_OBJECT(dialog),"cs-data");
    GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source),result,NULL);
    if(file != NULL && d != NULL){
        char* path = g_file_get_path(file);
        if(path == NULL){
            cs_setError(d->error,"Choose a file stored on this computer.");
        }else{
            g_free(d->file);
            d->file = path;
            adw_action_row_set_subtitle(ADW_ACTION_ROW(d->fileRow),path);
            // Nom du vault proposé : le nom du fichier sans ".json"
            if(gtk_editable_get_text(GTK_EDITABLE(d->nameRow))[0] == '\0'){
                char* base = g_file_get_basename(file);
                if(g_str_has_suffix(base,".json")){
                    base[strlen(base) - 5] = '\0';
                }
                gtk_editable_set_text(GTK_EDITABLE(d->nameRow),base);
                g_free(base);
            }
            cs_setError(d->error,NULL);
        }
    }
    if(file != NULL){
        g_object_unref(file);
    }
    g_object_unref(dialog);
}

static void onChooseJson(ImportDialog* d){
    GtkFileDialog* chooser = gtk_file_dialog_new();
    gtk_file_dialog_set_title(chooser,"Choose a JSON File");
    GListStore* filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    GtkFileFilter* json = gtk_file_filter_new();
    gtk_file_filter_set_name(json,"JSON files");
    gtk_file_filter_add_pattern(json,"*.json");
    gtk_file_filter_add_pattern(json,"*.JSON");
    g_list_store_append(filters,json);
    GtkFileFilter* all = gtk_file_filter_new();
    gtk_file_filter_set_name(all,"All files");
    gtk_file_filter_add_pattern(all,"*");
    g_list_store_append(filters,all);
    gtk_file_dialog_set_filters(chooser,G_LIST_MODEL(filters));
    gtk_file_dialog_set_default_filter(chooser,json);
    g_object_unref(json);
    g_object_unref(all);
    g_object_unref(filters);
    gtk_file_dialog_open(chooser,G.window,NULL,onJsonChosen,g_object_ref(d->dialog));
    g_object_unref(chooser);
}

static CsStatus importWork(gpointer data){
    ImportDialog* d = data;
    cs_jsonProblemClear(&d->problem);
    return cs_vaultImport(d->file,d->name,d->pwd,d->replace,d->iterations,&d->replaced,&d->problem);
}

static void onImported(CsStatus status,gpointer data){
    ImportDialog* d = data;
    cs_wipeAndFree(d->pwd);
    d->pwd = NULL;
    if(status == CS_ERR_INVALID_JSON){
        GString* message = g_string_new("This file is not a CShield vault");
        if(d->problem.message != NULL){
            g_string_append_printf(message,": %s",d->problem.message);
        }
        g_string_append(message,".");
        if(d->problem.app != NULL){
            g_string_append_printf(message,"\nApplication: %s",d->problem.app);
        }
        if(d->problem.id != NULL){
            g_string_append_printf(message,"\nID: %s",d->problem.id);
        }
        if(d->problem.field != NULL){
            g_string_append_printf(message,"\nField: %s",d->problem.field);
        }
        cs_setError(d->error,message->str);
        g_string_free(message,TRUE);
        return;
    }
    if(status == CS_ERR_EXISTS){
        char* message = g_strdup_printf("A vault named “%s” already exists. Turn on “Replace the existing vault” to overwrite it.",
                                        d->name);
        cs_setError(d->error,message);
        g_free(message);
        return;
    }
    if(status != CS_OK){
        cs_setError(d->error,cs_statusMessage(status));
        return;
    }

    const char* done = "created";
    if(d->replaced){
        done = "replaced";
    }
    char* message;
    if(adw_switch_row_get_active(ADW_SWITCH_ROW(d->eraseRow))){
        int state = cs_eraseJsonFile(d->file);
        if(state == 2){
            message = g_strdup_printf("Vault “%s” %s. The JSON file was deleted without being overwritten first",d->name,done);
        }else if(state != 0){
            message = g_strdup_printf("Vault “%s” %s. The JSON file could not be erased: delete it yourself",d->name,done);
        }else{
            message = g_strdup_printf("Vault “%s” %s and the JSON file safe-erased",d->name,done);
        }
    }else{
        message = g_strdup_printf("Vault “%s” %s from the JSON file",d->name,done);
    }
    cs_toast(message);
    g_free(message);
    cs_refreshVaultList();
    adw_dialog_close(d->dialog);
}

static void startImport(ImportDialog* d){
    g_free(d->name);
    d->name = cs_strippedText(d->nameRow);
    cs_wipeAndFree(d->pwd);
    d->pwd = g_strdup(gtk_editable_get_text(GTK_EDITABLE(d->pwdRow)));
    d->replace = adw_switch_row_get_active(ADW_SWITCH_ROW(d->replaceRow));
    d->iterations = G.pbkdf2Iterations;
    cs_setError(d->error,NULL);
    cs_runWork(importWork,onImported,d);
}

static void onReplaceResponse(AdwAlertDialog* alert,const char* response,gpointer data){
    (void)alert;
    AdwDialog* dialog = data;
    ImportDialog* d = g_object_get_data(G_OBJECT(dialog),"cs-data");
    if(g_strcmp0(response,"replace") == 0 && d != NULL && !G.busy){
        startImport(d);
    }
    g_object_unref(dialog);
}

static void onImport(ImportDialog* d){
    if(G.busy){
        return;
    }
    if(d->file == NULL){
        cs_setError(d->error,"Choose the JSON file to import.");
        return;
    }
    char* name = cs_strippedText(d->nameRow);
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    const char* confirm = gtk_editable_get_text(GTK_EDITABLE(d->confirmRow));
    const char* problem = NULL;
    if(!isValidVaultName(name)){
        problem = cs_statusMessage(CS_ERR_INVALID_NAME);
    }else if(pwd[0] == '\0'){
        problem = "Choose a master password for this vault.";
    }else if(strcmp(pwd,confirm) != 0){
        problem = "The two passwords are not the same.";
    }
    if(problem != NULL){
        cs_setError(d->error,problem);
        g_free(name);
        return;
    }
    int exists = vaultAlreadyCreated(name,NULL);
    gboolean replace = adw_switch_row_get_active(ADW_SWITCH_ROW(d->replaceRow));
    if(exists == 1 && !replace){
        char* message = g_strdup_printf("A vault named “%s” already exists. Turn on “Replace the existing vault” to overwrite it.",name);
        cs_setError(d->error,message);
        g_free(message);
        g_free(name);
        return;
    }
    if(exists == 1){
        AdwDialog* alert = adw_alert_dialog_new(NULL,NULL);
        adw_alert_dialog_format_heading(ADW_ALERT_DIALOG(alert),"Replace “%s”?",name);
        adw_alert_dialog_set_body(ADW_ALERT_DIALOG(alert),
            "Its current content is overwritten by the JSON file, with the new master password. This cannot be undone.");
        adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(alert),"cancel","Cancel","replace","Replace",NULL);
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(alert),"replace",ADW_RESPONSE_DESTRUCTIVE);
        adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(alert),"cancel");
        adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(alert),"cancel");
        g_signal_connect(alert,"response",G_CALLBACK(onReplaceResponse),g_object_ref(d->dialog));
        adw_dialog_present(alert,GTK_WIDGET(G.window));
        g_free(name);
        return;
    }
    g_free(name);
    startImport(d);
}

void cs_dialogImportVault(void){
    if(G.busy){
        return;
    }
    ImportDialog* d = g_new0(ImportDialog,1);

    GtkWidget* page = adw_preferences_page_new();
    d->error = cs_addErrorGroup(page);

    GtkWidget* fileGroup = adw_preferences_group_new();
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(fileGroup),
        "A JSON file with the structure of a CShield vault, for example one made by Export as JSON.");
    d->fileRow = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->fileRow),"JSON file");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->fileRow),"No file chosen");
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(d->fileRow),FALSE);
    GtkWidget* choose = gtk_button_new_with_label("Choose…");
    gtk_widget_set_valign(choose,GTK_ALIGN_CENTER);
    g_signal_connect_swapped(choose,"clicked",G_CALLBACK(onChooseJson),d);
    adw_action_row_add_suffix(ADW_ACTION_ROW(d->fileRow),choose);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(d->fileRow),choose);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(fileGroup),d->fileRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(fileGroup));

    GtkWidget* vaultGroup = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(vaultGroup),"New Vault");
    d->nameRow = cs_entryRow("Vault name");
    d->pwdRow = cs_passwordRow("Master password");
    d->confirmRow = cs_passwordRow("Confirm master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaultGroup),d->nameRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaultGroup),d->pwdRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaultGroup),cs_strengthRow(d->pwdRow));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(vaultGroup),d->confirmRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(vaultGroup));

    GtkWidget* options = adw_preferences_group_new();
    d->replaceRow = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->replaceRow),"Replace the existing vault");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->replaceRow),"Only if a vault already has this name");
    d->eraseRow = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->eraseRow),"Safe-erase the JSON file afterwards");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(d->eraseRow),"Overwrites the unencrypted file, then deletes it");
    adw_switch_row_set_active(ADW_SWITCH_ROW(d->eraseRow),TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(options),d->replaceRow);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(options),d->eraseRow);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(options));

    GtkWidget* button = NULL;
    d->dialog = cs_formDialog("Import Vault","Import",&button,page);
    adw_dialog_set_content_width(d->dialog,520);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeImportDialog);
    g_signal_connect_swapped(button,"clicked",G_CALLBACK(onImport),d);
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(choose);
}

/* ---------- Supprimer un vault (remove) ---------- */

typedef struct{
    AdwDialog* dialog;
    char* vault;
    gboolean isDefault;
    GtkWidget* pwdRow;
    GtkWidget* defaultRow;      // NULL si le vault n'est pas celui par défaut
    GtkStringList* others;      // "None" puis les autres vaults
    GtkWidget* error;
    char* pwd;
    char* newDefault;
    int notOverwritten;
    int backupsFailed;
}RemoveDialog;

static void freeRemoveDialog(gpointer p){
    RemoveDialog* d = p;
    cs_wipeAndFree(d->pwd);
    g_free(d->vault);
    g_free(d->newDefault);
    if(d->others != NULL){
        g_object_unref(d->others);
    }
    g_free(d);
}

static CsStatus removeWork(gpointer data){
    RemoveDialog* d = data;
    return cs_vaultRemove(d->vault,d->pwd,d->newDefault,&d->notOverwritten,&d->backupsFailed);
}

static void onRemoved(CsStatus status,gpointer data){
    RemoveDialog* d = data;
    cs_wipeAndFree(d->pwd);
    d->pwd = NULL;
    if(status != CS_OK){
        if(status == CS_ERR_NOT_FOUND){
            cs_setError(d->error,"This vault, or the new default vault, no longer exists.");
        }else{
            cs_setError(d->error,cs_statusMessage(status));
        }
        if(status == CS_ERR_BAD_PASSWORD){
            gtk_editable_set_text(GTK_EDITABLE(d->pwdRow),"");
            gtk_widget_grab_focus(d->pwdRow);
        }
        return;
    }
    if(G.vaultName != NULL && bt_strcmp(G.vaultName,d->vault) == 0){
        g_free(G.vaultName);
        G.vaultName = NULL;
    }
    cs_crashStep("vault '%s' deleted from the disk",d->vault);
    char* message;
    if(d->backupsFailed){
        message = g_strdup_printf("Vault “%s” deleted, but some of its backups could not be",d->vault);
    }else if(d->notOverwritten){
        message = g_strdup_printf("Vault “%s” deleted, but it could not be overwritten first",d->vault);
    }else{
        message = g_strdup_printf("Vault “%s” safe-erased",d->vault);
    }
    cs_toast(message);
    g_free(message);
    cs_refreshVaultList();
    cs_crashStep("closing the Delete Vault dialog");
    adw_dialog_close(d->dialog);
}

static void onRemove(RemoveDialog* d){
    if(G.busy){
        return;
    }
    const char* pwd = gtk_editable_get_text(GTK_EDITABLE(d->pwdRow));
    if(pwd[0] == '\0'){
        cs_setError(d->error,cs_statusMessage(CS_ERR_EMPTY_PASSWORD));
        return;
    }
    g_free(d->newDefault);
    d->newDefault = NULL;
    if(d->defaultRow != NULL){
        guint selected = adw_combo_row_get_selected(ADW_COMBO_ROW(d->defaultRow));
        if(selected == 0 || selected == GTK_INVALID_LIST_POSITION){
            d->newDefault = g_strdup("");       // ligne 0 ("None") ou rien de choisi : plus de vault par défaut
        }else{
            d->newDefault = g_strdup(gtk_string_list_get_string(d->others,selected));
        }
    }
    cs_wipeAndFree(d->pwd);
    d->pwd = g_strdup(pwd);
    cs_setError(d->error,NULL);
    cs_runWork(removeWork,onRemoved,d);
}

void cs_dialogRemoveVault(const char* vault){
    if(G.busy || vault == NULL){
        return;
    }
    RemoveDialog* d = g_new0(RemoveDialog,1);
    d->vault = g_strdup(vault);
    char* defaultVault = NULL;
    d->isDefault = getDefaultVault(&defaultVault) == 0 && defaultVault != NULL && bt_strcmp(defaultVault,vault) == 0;
    free(defaultVault);

    GtkWidget* page = adw_preferences_page_new();
    d->error = cs_addErrorGroup(page);
    char* warning = g_strdup_printf("“%s” and its backups will be overwritten, then deleted from this computer. Every "
                                    "password they hold is lost for good: there is no way to get it back.",vault);
    addNote(page,warning,TRUE);
    g_free(warning);
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),"Enter its master password to confirm.");
    d->pwdRow = cs_passwordRow("Master password");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),d->pwdRow);
    if(d->isDefault){
        d->others = gtk_string_list_new(NULL);
        gtk_string_list_append(d->others,"None");
        char** names = NULL;
        size_t* sizes = NULL;
        size_t count = 0;
        if(getAllVaultNameAndSize(&names,&sizes,&count) == 0){
            for(size_t i=0;i<count;i++){
                if(bt_strcmp(names[i],vault) != 0){
                    gtk_string_list_append(d->others,names[i]);
                }
            }
            bt_deepFree(count,(void**)names);
            free(sizes);
        }
        d->defaultRow = adw_combo_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->defaultRow),"New default vault");
        adw_action_row_set_subtitle(ADW_ACTION_ROW(d->defaultRow),"This vault is your default vault");
        adw_combo_row_set_model(ADW_COMBO_ROW(d->defaultRow),G_LIST_MODEL(d->others));
        // Proposé par défaut : le premier autre vault s'il y en a un, sinon "None"
        if(g_list_model_get_n_items(G_LIST_MODEL(d->others)) > 1){
            adw_combo_row_set_selected(ADW_COMBO_ROW(d->defaultRow),1);
        }else{
            adw_combo_row_set_selected(ADW_COMBO_ROW(d->defaultRow),0);
        }
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),d->defaultRow);
    }
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(group));

    GtkWidget* button = NULL;
    d->dialog = cs_formDialog("Delete Vault","Delete",&button,page);
    makeDestructive(button);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeRemoveDialog);
    g_signal_connect_swapped(button,"clicked",G_CALLBACK(onRemove),d);
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(d->pwdRow);
}

/* ---------- Supprimer une application entière (dlt --app <app>) ---------- */

typedef struct{
    char* app;
    int removed;
}DeleteAppJob;

static void onAppDeleted(CsStatus status,gpointer data){
    DeleteAppJob* job = data;
    if(status != CS_OK){
        cs_sessionRollback(G.session);
        cs_toast(cs_statusMessage(status));
    }else{
        cs_sessionDropSnapshot(G.session);
        bt_logAction(ACTION_DELETE,cs_sessionVault(G.session),job->removed);
        cs_viewRefresh(NULL,NULL);
        char* message;
        if(job->removed > 1){
            message = g_strdup_printf("“%s” deleted (%d IDs)",job->app,job->removed);
        }else{
            message = g_strdup_printf("“%s” deleted (%d ID)",job->app,job->removed);
        }
        cs_toast(message);
        g_free(message);
    }
    g_free(job->app);
    g_free(job);
}

static void onDeleteAppResponse(AdwAlertDialog* alert,const char* response,gpointer data){
    (void)data;
    if(g_strcmp0(response,"delete") != 0 || G.session == NULL || G.busy){
        return;
    }
    const char* app = g_object_get_data(G_OBJECT(alert),"app");
    if(cs_sessionSnapshot(G.session) != CS_OK){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    CShieldParams p = {0};
    p.app = (char*)app;            // id NULL : toutes les entrées de l'application
    int removed = 0;
    int state = removeEntry(cs_sessionRoot(G.session),&p,&removed);
    if(state != 0 && state != API_APP_REMOVED){
        cs_sessionRollback(G.session);
        if(state == API_NO_APP){
            cs_toast("This application no longer exists.");
        }else{
            cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        }
        return;
    }
    DeleteAppJob* job = g_new0(DeleteAppJob,1);
    job->app = g_strdup(app);
    job->removed = removed;
    cs_runSave(onAppDeleted,job);
}

void cs_dialogDeleteApp(const char* app){
    if(G.busy || G.session == NULL || app == NULL){
        return;
    }
    CShieldEntry* entries = NULL;
    size_t count = 0;
    CShieldParams p = {0};
    p.app = (char*)app;
    if(getAllFromApp(cs_sessionRoot(G.session),&entries,&count,&p) == 0){
        for(size_t i=0;i<count;i++){
            bt_freeCShieldEntry(&entries[i]);
        }
        free(entries);
    }
    AdwDialog* alert = adw_alert_dialog_new(NULL,NULL);
    adw_alert_dialog_format_heading(ADW_ALERT_DIALOG(alert),"Delete “%s”?",app);
    if(count > 1){
        adw_alert_dialog_format_body(ADW_ALERT_DIALOG(alert),
            "Its %zu IDs and their password history are deleted. This cannot be undone.",count);
    }else{
        adw_alert_dialog_format_body(ADW_ALERT_DIALOG(alert),
            "Its %zu ID and its password history are deleted. This cannot be undone.",count);
    }
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(alert),"cancel","Cancel","delete","Delete",NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(alert),"delete",ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(alert),"cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(alert),"cancel");
    g_object_set_data_full(G_OBJECT(alert),"app",g_strdup(app),g_free);
    g_signal_connect(alert,"response",G_CALLBACK(onDeleteAppResponse),NULL);
    cs_presentDialog(alert);
}

/* ---------- Générateur (gen), sans vault ---------- */

typedef struct{
    AdwDialog* dialog;
    GtkLabel* pwdLabel;
    GtkWidget* lengthRow;
    GtkWidget* kinds[4];        // A-Z, a-z, 0-9, symboles
    char* pwd;
}GenDialog;

static void freeGenDialog(gpointer p){
    GenDialog* d = p;
    cs_wipeAndFree(d->pwd);
    g_free(d);
}

// Affiche d->pwd en lignes de même longueur (pas un caractère seul sur la dernière ligne), en plus
// petit au-delà de 24 caractères ; le retour à la ligne par caractère reste en secours
static void showGenerated(GenDialog* d){
    GtkWidget* label = GTK_WIDGET(d->pwdLabel);
    size_t length = bt_strlen(d->pwd);
    size_t perLine = 24;
    if(length > 32){
        perLine = 30;                                       // plusieurs lignes d'au plus 30 caractères
    }else if(length > 24){
        perLine = 32;                                       // une seule ligne, en plus petit
    }
    if(length > 24){
        gtk_widget_add_css_class(label,"cs-password-medium");
    }else{
        gtk_widget_remove_css_class(label,"cs-password-medium");
    }
    size_t lines;
    if(length == 0){
        lines = 1;
    }else{
        lines = (length + perLine - 1) / perLine;
    }
    size_t chunk;
    if(length == 0){
        chunk = 1;
    }else{
        chunk = (length + lines - 1) / lines;
    }
    GString* markup = g_string_sized_new(length * 48 + lines + 1);  // assez grand : pas de realloc qui laisserait des copies
    char* part = g_malloc(chunk + 1);
    for(size_t start = 0;start < length;start += chunk){
        size_t n = 0;
        while(n < chunk && start + n < length){
            part[n] = d->pwd[start + n];
            n++;
        }
        part[n] = '\0';
        char* colored = cs_passwordMarkup(part);
        if(start > 0){
            g_string_append_c(markup,'\n');
        }
        g_string_append(markup,colored);
        cs_wipeAndFree(colored);
    }
    nukeString(part,chunk + 1);
    g_free(part);
    gtk_label_set_markup(d->pwdLabel,markup->str);
    nukeString(markup->str,markup->len);
    g_string_free(markup,TRUE);
}

static void generate(GenDialog* d){
    GenParameter p;
    p.length = (int)adw_spin_row_get_value(ADW_SPIN_ROW(d->lengthRow));
    p.uppercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[0]));
    p.lowercase = adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[1]));
    p.digits = adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[2]));
    p.symbols = adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[3]));
    cs_wipeAndFree(d->pwd);
    d->pwd = NULL;
    char* pwd = NULL;
    if(bt_pwdGen(&pwd,p) != 0 || pwd == NULL){
        free(pwd);
        gtk_label_set_text(d->pwdLabel,"");
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    d->pwd = g_strdup(pwd);
    nukeString(pwd,bt_strlen(pwd));
    free(pwd);
    showGenerated(d);
}

// Au moins un type de caractère : le dernier interrupteur allumé est bloqué
static void lockLastKind(GenDialog* d){
    int active = 0;
    for(int i=0;i<4;i++){
        active += adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[i]));
    }
    for(int i=0;i<4;i++){
        gboolean locked = active == 1 && adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[i]));
        gtk_widget_set_sensitive(d->kinds[i],!locked);
        if(locked){
            gtk_widget_set_tooltip_text(d->kinds[i],"At least one type of character is needed");
        }else{
            gtk_widget_set_tooltip_text(d->kinds[i],NULL);
        }
    }
}

static void onKindToggled(GtkWidget* row,GParamSpec* pspec,GenDialog* d){
    (void)pspec;
    int active = 0;
    for(int i=0;i<4;i++){
        active += adw_switch_row_get_active(ADW_SWITCH_ROW(d->kinds[i]));
    }
    if(active == 0){                                        // ne devrait pas arriver : l'interrupteur est bloqué
        adw_switch_row_set_active(ADW_SWITCH_ROW(row),TRUE);
        return;
    }
    lockLastKind(d);
    generate(d);
}

static void onGenCopy(GenDialog* d){
    if(d->pwd == NULL){
        return;
    }
    cs_clipboardCopySecret(d->pwd,(unsigned int)G.settings.clipboardSeconds);
    cs_toastCopied("Password");
}

static GtkWidget* pillButton(const char* icon,const char* label,gboolean suggested){
    GtkWidget* button = gtk_button_new();
    GtkWidget* content = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(content),icon);
    adw_button_content_set_label(ADW_BUTTON_CONTENT(content),label);
    gtk_button_set_child(GTK_BUTTON(button),content);
    gtk_widget_add_css_class(button,"pill");
    if(suggested){
        gtk_widget_add_css_class(button,"suggested-action");
    }
    return button;
}

void cs_dialogGenerator(void){
    if(G.busy){
        return;
    }
    GenDialog* d = g_new0(GenDialog,1);
    GenParameter defaults = {20,1,1,1,1};
    if(getGenParam(&defaults) != 0 || defaults.length < 4){
        defaults = (GenParameter){20,1,1,1,1};
    }

    GtkWidget* page = adw_preferences_page_new();

    GtkWidget* top = adw_preferences_group_new();
    GtkWidget* card = gtk_box_new(GTK_ORIENTATION_VERTICAL,16);
    gtk_widget_add_css_class(card,"cs-card");
    d->pwdLabel = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_wrap(d->pwdLabel,TRUE);
    gtk_label_set_wrap_mode(d->pwdLabel,PANGO_WRAP_CHAR);
    gtk_label_set_justify(d->pwdLabel,GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(d->pwdLabel),"cs-password");
    gtk_box_append(GTK_BOX(card),GTK_WIDGET(d->pwdLabel));
    GtkWidget* buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    gtk_widget_set_halign(buttons,GTK_ALIGN_CENTER);
    GtkWidget* copy = pillButton("edit-copy-symbolic","Copy",TRUE);
    g_signal_connect_swapped(copy,"clicked",G_CALLBACK(onGenCopy),d);
    GtkWidget* again = pillButton("view-refresh-symbolic","Generate Again",FALSE);
    g_signal_connect_swapped(again,"clicked",G_CALLBACK(generate),d);
    gtk_box_append(GTK_BOX(buttons),copy);
    gtk_box_append(GTK_BOX(buttons),again);
    gtk_box_append(GTK_BOX(card),buttons);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(top),card);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(top));

    GtkWidget* options = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(options),"Options");
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(options),
        "For this password only. The defaults are in Preferences › Password Generator.");
    d->lengthRow = adw_spin_row_new_with_range(4,256,1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->lengthRow),"Length");
    adw_spin_row_set_value(ADW_SPIN_ROW(d->lengthRow),defaults.length);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(options),d->lengthRow);
    const char* titles[] = {"Uppercase","Lowercase","Digits","Symbols"};
    const char* subtitles[] = {"A–Z","a–z","0–9","! @ # $ % …"};
    int values[] = {defaults.uppercase,defaults.lowercase,defaults.digits,defaults.symbols};
    if(!values[0] && !values[1] && !values[2] && !values[3]){
        values[0] = values[1] = values[2] = values[3] = 1;
    }
    for(int i=0;i<4;i++){
        d->kinds[i] = adw_switch_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(d->kinds[i]),titles[i]);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(d->kinds[i]),subtitles[i]);
        adw_switch_row_set_active(ADW_SWITCH_ROW(d->kinds[i]),values[i] != 0);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(options),d->kinds[i]);
    }
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),ADW_PREFERENCES_GROUP(options));

    d->dialog = adw_dialog_new();
    adw_dialog_set_title(d->dialog,"Password Generator");
    adw_dialog_set_content_width(d->dialog,480);
    adw_dialog_set_content_height(d->dialog,620);
    GtkWidget* view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),page);
    adw_dialog_set_child(d->dialog,view);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeGenDialog);

    lockLastKind(d);
    generate(d);
    g_signal_connect_swapped(d->lengthRow,"notify::value",G_CALLBACK(generate),d);
    for(int i=0;i<4;i++){
        g_signal_connect(d->kinds[i],"notify::active",G_CALLBACK(onKindToggled),d);
    }
    cs_presentDialog(d->dialog);
    gtk_widget_grab_focus(copy);
}

/* ---------- Journal (log) ---------- */

// Actions du journal : symbole écrit dans le fichier, libellé de cshield log --help, icône
typedef struct{
    char symbol;
    const char* label;
    const char* icon;
}LogActionKind;

static const LogActionKind logKinds[] = {
    {'v',"Vault created","document-new-symbolic"},
    {'+',"Entry added","list-add-symbolic"},
    {'*',"Entry modified","document-edit-symbolic"},
    {'-',"Entries removed","user-trash-symbolic"},
    {'!',"Master password set","dialog-password-symbolic"},
    {'@',"Wrong password","dialog-warning-symbolic"},
    {'>',"Written in clear (export)","document-save-symbolic"},
    {'<',"Made from a JSON (import)","document-open-symbolic"},
    {'x',"Vault erased","edit-delete-symbolic"},
    {'~',"Vault renamed","document-edit-symbolic"},
    {'=',"Vault copied","edit-copy-symbolic"},
};

static const int logLengths[] = {20,50,100,-1};      // "Last 20", "Last 50", "Last 100", "All"

typedef struct{
    AdwDialog* dialog;
    AdwViewStack* pages;        // "actions", "errors"
    AdwBanner* banner;          // journal des actions désactivé
    GtkDropDown* vaultFilter;   // "All vaults" puis les vaults vus dans le journal
    GtkStringList* vaultNames;
    GtkDropDown* actionFilter;  // "All actions" puis logKinds
    GtkDropDown* lengthFilter;
    GtkMenuButton* sinceButton;
    GtkCalendar* calendar;
    char* since;                // "AAAA-MM-JJ" ou NULL
    GtkListBox* actionsList;
    GtkStack* actionsStack;     // "list", "empty"
    AdwStatusPage* actionsEmpty;
    GtkListBox* errorsList;
    GtkStack* errorsStack;
    gboolean filling;           // listes en cours de remplissage : ignorer les changements de filtre
    gboolean namesLoaded;       // noms du filtre "vault" chargés une seule fois : changer le modèle d'un
                                // GtkDropDown pendant que sa liste est ouverte fait boucler GTK
}LogDialog;

static void freeLogDialog(gpointer p){
    LogDialog* d = p;
    g_free(d->since);
    g_object_unref(d->vaultNames);
    g_free(d);
}

static const LogActionKind* kindOf(char symbol){
    for(size_t i=0;i<G_N_ELEMENTS(logKinds);i++){
        if(logKinds[i].symbol == symbol){
            return &logKinds[i];
        }
    }
    return NULL;
}

// "2026-12-12 15:27:19" -> "Dec 12, 2026 · 15:27"
static char* logDate(const char* date){
    if(date == NULL || strlen(date) < 16){
        if(date == NULL){
            return g_strdup("");
        }
        return g_strdup(date);
    }
    char iso[32];
    g_snprintf(iso,sizeof iso,"%.10sT00:00:00",date);
    char* day = cs_formatDate(iso,TRUE);
    char* result = g_strdup_printf("%s · %.5s",day,date + 11);
    g_free(day);
    return result;
}

static GtkWidget* logRow(const char* title,const char* subtitle,const char* icon,gboolean alert){
    GtkWidget* row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row),FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),title);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row),subtitle);
    adw_action_row_set_title_lines(ADW_ACTION_ROW(row),0);
    if(icon != NULL){
        GtkWidget* image = gtk_image_new_from_icon_name(icon);
        if(alert){
            gtk_widget_add_css_class(image,"error");
        }
        adw_action_row_add_prefix(ADW_ACTION_ROW(row),image);
    }
    return row;
}

static CShieldLogFilter currentFilter(LogDialog* d,int error,char** vault){
    CShieldLogFilter filter;
    memset(&filter,0,sizeof filter);
    filter.error = error;
    guint length = gtk_drop_down_get_selected(d->lengthFilter);
    filter.length = -1;
    if(length < G_N_ELEMENTS(logLengths)){
        filter.length = logLengths[length];
    }
    filter.since = d->since;
    guint v = gtk_drop_down_get_selected(d->vaultFilter);
    if(!error && v != 0 && v != GTK_INVALID_LIST_POSITION){
        *vault = (char*)gtk_string_list_get_string(d->vaultNames,v);
        filter.vaults = vault;
        filter.nbOfVaults = 1;
    }
    guint a = gtk_drop_down_get_selected(d->actionFilter);
    if(!error && a != 0 && a != GTK_INVALID_LIST_POSITION && a - 1 < G_N_ELEMENTS(logKinds)){
        filter.actions[0] = logKinds[a - 1].symbol;
    }
    return filter;
}

// Noms de vaults présents dans le journal (même les vaults supprimés depuis), pour le filtre ;
// appelée une seule fois, avant que la liste du filtre puisse être ouverte
static void fillVaultNames(LogDialog* d,CShieldLogAction* actions,size_t count){
    GHashTable* seen = g_hash_table_new(g_str_hash,g_str_equal);
    GPtrArray* names = g_ptr_array_new();
    for(size_t i=0;i<count;i++){
        if(actions[i].vault != NULL && !g_hash_table_contains(seen,actions[i].vault)){
            g_hash_table_add(seen,actions[i].vault);
            g_ptr_array_add(names,actions[i].vault);
        }
    }
    g_ptr_array_sort_values(names,(GCompareFunc)g_utf8_collate);
    for(guint i=0;i<names->len;i++){
        gtk_string_list_append(d->vaultNames,g_ptr_array_index(names,i));
    }
    g_ptr_array_free(names,TRUE);
    g_hash_table_destroy(seen);
}

static void fillLog(LogDialog* d){
    d->filling = TRUE;
    gtk_list_box_remove_all(d->actionsList);
    gtk_list_box_remove_all(d->errorsList);
    gtk_widget_set_visible(GTK_WIDGET(d->banner),isActionLoggerActivated() != 1);

    // Actions
    CShieldLogAction* actions = NULL;
    size_t nbOfActions = 0;
    int state = getAllActionLog(&actions,&nbOfActions);
    if(state == 1){
        adw_status_page_set_title(d->actionsEmpty,"The action log cannot be read");
        adw_status_page_set_description(d->actionsEmpty,"Details are in log/error.log.");
    }else{
        if(!d->namesLoaded){
            fillVaultNames(d,actions,nbOfActions);
            d->namesLoaded = TRUE;
        }
        char* vault = NULL;
        CShieldLogFilter filter = currentFilter(d,0,&vault);
        CShieldLogAction* shown = NULL;
        size_t nbShown = 0;
        if(applyFilterActionLog(filter,actions,nbOfActions,&shown,&nbShown) == 0){
            for(size_t i=0;i<nbShown;i++){
                const LogActionKind* kind = kindOf(shown[i].symbol);
                char* date = logDate(shown[i].date);
                const char* vaultText = "?";
                if(shown[i].vault != NULL){
                    vaultText = shown[i].vault;
                }
                const char* action = "";
                if(shown[i].action != NULL){
                    action = shown[i].action;
                }
                const char* icon = NULL;
                if(kind != NULL){
                    icon = kind->icon;
                }
                char* subtitle = g_strdup_printf("%s · %s",date,vaultText);
                gtk_list_box_append(d->actionsList,logRow(action,subtitle,icon,shown[i].symbol == '@'));
                g_free(subtitle);
                g_free(date);
            }
            free(shown);
        }
        if(nbOfActions == 0){
            adw_status_page_set_title(d->actionsEmpty,"No activity recorded yet");
        }else{
            adw_status_page_set_title(d->actionsEmpty,"Nothing matches these filters");
        }
        if(nbOfActions == 0 && isActionLoggerActivated() != 1){
            adw_status_page_set_description(d->actionsEmpty,"Turn on the action log to keep track of what happens to your vaults.");
        }else{
            adw_status_page_set_description(d->actionsEmpty,NULL);
        }
        if(nbShown > 0){
            gtk_stack_set_visible_child_name(d->actionsStack,"list");
        }else{
            gtk_stack_set_visible_child_name(d->actionsStack,"empty");
        }
    }
    for(size_t i=0;i<nbOfActions;i++){
        bt_multiFree(3,actions[i].date,actions[i].vault,actions[i].action);
    }
    free(actions);

    // Erreurs (log/error.log) : seuls la date et le nombre de lignes filtrent
    CShieldLogError* errors = NULL;
    size_t nbOfErrors = 0;
    size_t nbErrorsShown = 0;
    if(getAllErrorLog(&errors,&nbOfErrors) != 1){
        char* unused = NULL;
        CShieldLogFilter filter = currentFilter(d,1,&unused);
        CShieldLogError* shown = NULL;
        if(applyFilterErrorLog(filter,errors,nbOfErrors,&shown,&nbErrorsShown) == 0){
            for(size_t i=0;i<nbErrorsShown;i++){
                char* date = logDate(shown[i].date);
                const char* where = "?";
                if(shown[i].where != NULL){
                    where = shown[i].where;
                }
                const char* reason = "";
                if(shown[i].reason != NULL){
                    reason = shown[i].reason;
                }
                char* subtitle = g_strdup_printf("%s · %s",date,where);
                gtk_list_box_append(d->errorsList,logRow(reason,subtitle,NULL,FALSE));
                g_free(subtitle);
                g_free(date);
            }
            free(shown);
        }
    }
    for(size_t i=0;i<nbOfErrors;i++){
        bt_multiFree(3,errors[i].date,errors[i].where,errors[i].reason);
    }
    free(errors);
    if(nbErrorsShown > 0){
        gtk_stack_set_visible_child_name(d->errorsStack,"list");
    }else{
        gtk_stack_set_visible_child_name(d->errorsStack,"empty");
    }
    d->filling = FALSE;
}

static void onFilterChanged(LogDialog* d){
    if(!d->filling){
        fillLog(d);
    }
}

// Les filtres "vault" et "action" ne valent que pour le journal des actions (comme cshield log --type error)
static void onPageChanged(LogDialog* d){
    gboolean actions = g_strcmp0(adw_view_stack_get_visible_child_name(d->pages),"actions") == 0;
    gtk_widget_set_sensitive(GTK_WIDGET(d->vaultFilter),actions);
    gtk_widget_set_sensitive(GTK_WIDGET(d->actionFilter),actions);
}

static void setSince(LogDialog* d,const char* since){
    g_free(d->since);
    d->since = g_strdup(since);
    if(since == NULL){
        gtk_menu_button_set_label(d->sinceButton,"Any date");
    }else{
        char iso[32];
        g_snprintf(iso,sizeof iso,"%sT00:00:00",since);
        char* day = cs_formatDate(iso,TRUE);
        char* label = g_strdup_printf("Since %s",day);
        gtk_menu_button_set_label(d->sinceButton,label);
        g_free(label);
        g_free(day);
    }
    onFilterChanged(d);
}

static void onDaySelected(LogDialog* d){
    GDateTime* date = gtk_calendar_get_date(d->calendar);
    char* since = g_date_time_format(date,"%Y-%m-%d");
    g_date_time_unref(date);
    gtk_menu_button_popdown(d->sinceButton);
    setSince(d,since);
    g_free(since);
}

static void onAnyDate(LogDialog* d){
    gtk_menu_button_popdown(d->sinceButton);
    setSince(d,NULL);
}

static void onTurnLogOn(LogDialog* d){
    CShieldConf conf;
    if(readConfStruct(&conf) != 0){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    conf.log_action = 1;
    int state = setUpNewConf(conf);
    bt_freeCShieldConf(&conf);
    if(state != 0){
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
        return;
    }
    cs_toast("The action log is on");
    fillLog(d);
}

static GtkWidget* logListPage(GtkListBox** list,GtkStack** stack,AdwStatusPage** empty,const char* emptyTitle,const char* emptyIcon){
    *list = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(*list,GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(*list),"boxed-list");
    gtk_widget_set_valign(GTK_WIDGET(*list),GTK_ALIGN_START);
    GtkWidget* clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp),760);
    gtk_widget_set_margin_start(clamp,12);
    gtk_widget_set_margin_end(clamp,12);
    gtk_widget_set_margin_top(clamp,12);
    gtk_widget_set_margin_bottom(clamp,18);
    adw_clamp_set_child(ADW_CLAMP(clamp),GTK_WIDGET(*list));
    GtkWidget* scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),clamp);

    GtkWidget* status = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(status),emptyIcon);
    adw_status_page_set_title(ADW_STATUS_PAGE(status),emptyTitle);
    gtk_widget_add_css_class(status,"compact");
    if(empty != NULL){
        *empty = ADW_STATUS_PAGE(status);
    }

    *stack = GTK_STACK(gtk_stack_new());
    gtk_stack_add_named(*stack,scroll,"list");
    gtk_stack_add_named(*stack,status,"empty");
    return GTK_WIDGET(*stack);
}

static void openLog(gboolean errors){
    if(G.busy){
        return;
    }
    LogDialog* d = g_new0(LogDialog,1);

    d->pages = ADW_VIEW_STACK(adw_view_stack_new());
    adw_view_stack_add_titled_with_icon(d->pages,
        logListPage(&d->actionsList,&d->actionsStack,&d->actionsEmpty,"No activity recorded yet","document-open-recent-symbolic"),
        "actions","Actions","document-open-recent-symbolic");
    adw_view_stack_add_titled_with_icon(d->pages,
        logListPage(&d->errorsList,&d->errorsStack,NULL,"No errors","emblem-ok-symbolic"),
        "errors","Errors","dialog-warning-symbolic");

    GtkWidget* header = adw_header_bar_new();
    GtkWidget* switcher = adw_view_switcher_new();
    adw_view_switcher_set_policy(ADW_VIEW_SWITCHER(switcher),ADW_VIEW_SWITCHER_POLICY_WIDE);
    adw_view_switcher_set_stack(ADW_VIEW_SWITCHER(switcher),d->pages);
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),switcher);

    d->banner = ADW_BANNER(adw_banner_new("The action log is off: what you do is not recorded."));
    adw_banner_set_button_label(d->banner,"Turn On");
    adw_banner_set_revealed(d->banner,TRUE);
    g_signal_connect_swapped(d->banner,"button-clicked",G_CALLBACK(onTurnLogOn),d);

    // Filtres : ceux de cshield log (--vault, --action, --since, --length)
    GtkWidget* filters = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_widget_set_margin_start(filters,12);
    gtk_widget_set_margin_end(filters,12);
    gtk_widget_set_margin_top(filters,8);
    gtk_widget_set_margin_bottom(filters,4);
    gtk_widget_set_halign(filters,GTK_ALIGN_CENTER);
    d->vaultNames = gtk_string_list_new(NULL);
    gtk_string_list_append(d->vaultNames,"All vaults");
    d->vaultFilter = GTK_DROP_DOWN(gtk_drop_down_new(G_LIST_MODEL(g_object_ref(d->vaultNames)),NULL));
    gtk_widget_set_tooltip_text(GTK_WIDGET(d->vaultFilter),"Vault");
    GtkStringList* kinds = gtk_string_list_new(NULL);
    gtk_string_list_append(kinds,"All actions");
    for(size_t i=0;i<G_N_ELEMENTS(logKinds);i++){
        gtk_string_list_append(kinds,logKinds[i].label);
    }
    d->actionFilter = GTK_DROP_DOWN(gtk_drop_down_new(G_LIST_MODEL(kinds),NULL));
    gtk_widget_set_tooltip_text(GTK_WIDGET(d->actionFilter),"Action");
    d->sinceButton = GTK_MENU_BUTTON(gtk_menu_button_new());
    gtk_menu_button_set_label(d->sinceButton,"Any date");
    gtk_widget_set_tooltip_text(GTK_WIDGET(d->sinceButton),"From this day (included)");
    GtkWidget* popoverBox = gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
    d->calendar = GTK_CALENDAR(gtk_calendar_new());
    g_signal_connect_swapped(d->calendar,"day-selected",G_CALLBACK(onDaySelected),d);
    GtkWidget* anyDate = gtk_button_new_with_label("Any Date");
    g_signal_connect_swapped(anyDate,"clicked",G_CALLBACK(onAnyDate),d);
    gtk_box_append(GTK_BOX(popoverBox),GTK_WIDGET(d->calendar));
    gtk_box_append(GTK_BOX(popoverBox),anyDate);
    GtkWidget* popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(popover),popoverBox);
    gtk_menu_button_set_popover(d->sinceButton,popover);
    const char* lengths[] = {"Last 20","Last 50","Last 100","All",NULL};      // même ordre que logLengths
    d->lengthFilter = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(lengths));
    gtk_drop_down_set_selected(d->lengthFilter,1);
    gtk_widget_set_tooltip_text(GTK_WIDGET(d->lengthFilter),"Number of lines, most recent first");
    gtk_box_append(GTK_BOX(filters),GTK_WIDGET(d->vaultFilter));
    gtk_box_append(GTK_BOX(filters),GTK_WIDGET(d->actionFilter));
    gtk_box_append(GTK_BOX(filters),GTK_WIDGET(d->sinceButton));
    gtk_box_append(GTK_BOX(filters),GTK_WIDGET(d->lengthFilter));

    GtkWidget* view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),GTK_WIDGET(d->banner));
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),filters);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),GTK_WIDGET(d->pages));

    d->dialog = adw_dialog_new();
    adw_dialog_set_title(d->dialog,"Activity Log");
    adw_dialog_set_content_width(d->dialog,760);
    adw_dialog_set_content_height(d->dialog,620);
    adw_dialog_set_child(d->dialog,view);
    g_object_set_data_full(G_OBJECT(d->dialog),"cs-data",d,freeLogDialog);

    fillLog(d);
    onPageChanged(d);
    g_signal_connect_swapped(d->vaultFilter,"notify::selected",G_CALLBACK(onFilterChanged),d);
    g_signal_connect_swapped(d->actionFilter,"notify::selected",G_CALLBACK(onFilterChanged),d);
    g_signal_connect_swapped(d->lengthFilter,"notify::selected",G_CALLBACK(onFilterChanged),d);
    g_signal_connect_swapped(d->pages,"notify::visible-child",G_CALLBACK(onPageChanged),d);
    if(errors){
        adw_view_stack_set_visible_child_name(d->pages,"errors");
    }
    cs_presentDialog(d->dialog);
}

void cs_dialogLog(void){
    openLog(FALSE);
}

void cs_dialogLogErrors(void){
    openLog(TRUE);
}
