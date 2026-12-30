// Écran principal (direction B) : trois colonnes.
//   1. les apps du vault (ou celles qui ont un résultat de recherche), avec leur nombre d'identifiants
//   2. les identifiants de l'app choisie
//   3. la fiche de l'entrée : mot de passe, identifiant, lien, tags, note, historique
// Tout est relu depuis le vault ouvert (bt_api.h) à chaque changement : pas de copie des données à tenir à jour.
// Les mots de passe ne sont lus (show = 1) qu'au moment de les copier ou de les afficher, puis effacés.

#include <stdlib.h>
#include <string.h>

#include "gui.h"
#include "gui_clipboard.h"
#include "bt_api.h"
#include "bt_log.h"
#include "bt_utils.h"

#define MASK "••••••••••••"

static GtkWidget* emptyNewEntryButton = NULL;

/* ---------- Outils ---------- */

static const char* MONTHS[] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};

char* cs_formatDate(const char* iso,gboolean withYear){
    if(iso == NULL){
        return NULL;
    }
    GTimeZone* here = g_time_zone_new_local();
    GDateTime* utc = g_date_time_new_from_iso8601(iso,here);
    g_time_zone_unref(here);
    if(utc == NULL){
        return g_strdup(iso);
    }
    GDateTime* local = g_date_time_to_local(utc);
    int month = g_date_time_get_month(local);
    char* text;
    if(withYear){
        text = g_strdup_printf("%s %d, %d",MONTHS[month - 1],g_date_time_get_day_of_month(local),g_date_time_get_year(local));
    }else{
        text = g_strdup_printf("%s %d",MONTHS[month - 1],g_date_time_get_day_of_month(local));
    }
    g_date_time_unref(local);
    g_date_time_unref(utc);
    return text;
}

// Ordre alphabétique sans tenir compte des majuscules ni des accents (à peu près)
static int compareNames(const char* a,const char* b){
    char* fa = g_utf8_casefold(a,-1);
    char* fb = g_utf8_casefold(b,-1);
    int result = g_utf8_collate(fa,fb);
    g_free(fa);
    g_free(fb);
    return result;
}

static gboolean isSearching(void){
    const char* text = gtk_editable_get_text(GTK_EDITABLE(G.search));
    for(const char* c = text;c != NULL && *c != '\0';c++){
        if(!g_ascii_isspace(*c)){
            return TRUE;
        }
    }
    return FALSE;
}

static void freeResults(void){
    for(size_t i=0;i<G.nbOfResults;i++){
        bt_freeCShieldEntry(&G.results[i]);
    }
    free(G.results);
    G.results = NULL;
    G.nbOfResults = 0;
}

// Recherche les mots de la barre de recherche dans app, id, lien, tags et note (tous les mots doivent être trouvés)
/* Modes de recherche : les mots partout (shw --search) ou les tags (shw --tags), tous (--and) ou l'un d'eux (--or) */
enum{ SEARCH_ALL_WORDS, SEARCH_ANY_WORD, SEARCH_ALL_TAGS, SEARCH_ANY_TAG };
static GtkDropDown* searchMode = NULL;
static GtkWidget* idsMenu = NULL;            // menu de l'application sélectionnée (colonne du milieu)

static void runSearch(void){
    freeResults();
    if(G.session == NULL || !isSearching()){
        return;
    }
    char** words = g_strsplit_set(gtk_editable_get_text(GTK_EDITABLE(G.search))," \t",-1);
    GPtrArray* kept = g_ptr_array_new();
    for(char** w = words;*w != NULL;w++){
        if(**w != '\0'){
            g_ptr_array_add(kept,*w);
        }
    }
    guint mode;
    if(searchMode != NULL){
        mode = gtk_drop_down_get_selected(searchMode);
    }else{
        mode = SEARCH_ALL_WORDS;
    }
    CShieldParams p = {0};
    p.show = 0;
    char op;
    if(mode == SEARCH_ANY_WORD || mode == SEARCH_ANY_TAG){
        op = '|';
    }else{
        op = '&';
    }
    int state = 1;
    if(kept->len > 0 && (mode == SEARCH_ALL_TAGS || mode == SEARCH_ANY_TAG)){
        p.tags.items = (char**)kept->pdata;
        p.tags.count = kept->len;
        p.tags.op = op;
        state = getMatchingTags(cs_sessionRoot(G.session),&G.results,&G.nbOfResults,&p);
    }else if(kept->len > 0){
        p.searchedWords.items = (char**)kept->pdata;
        p.searchedWords.count = kept->len;
        p.searchedWords.op = op;
        state = getMatchingWord(cs_sessionRoot(G.session),&G.results,&G.nbOfResults,&p);
    }
    if(state != 0){
        G.results = NULL;
        G.nbOfResults = 0;
    }
    g_ptr_array_free(kept,TRUE);
    g_strfreev(words);
}

static void toastCopied(const char* what){
    char* message = g_strdup_printf("%s copied, cleared in %d s",what,G.settings.clipboardSeconds);
    AdwToast* toast = cs_toastNew(message);
    adw_toast_set_button_label(toast,"Clear Now");
    adw_toast_set_action_name(toast,"app.clear-clipboard");
    adw_toast_overlay_add_toast(G.toasts,toast);
    g_free(message);
}

/* ---------- Colonne 1 : apps ---------- */

typedef struct{
    char* name;
    guint count;
}AppItem;

static int compareAppItems(const void* a,const void* b){
    return compareNames(((const AppItem*)a)->name,((const AppItem*)b)->name);
}

static GtkWidget* appRow(const char* name,guint count){
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10);
    gtk_widget_set_margin_top(box,8);
    gtk_widget_set_margin_bottom(box,8);
    gtk_widget_set_margin_start(box,6);
    gtk_widget_set_margin_end(box,6);
    GtkWidget* label = gtk_label_new(name);
    gtk_label_set_xalign(GTK_LABEL(label),0);
    gtk_label_set_ellipsize(GTK_LABEL(label),PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(label,TRUE);
    gtk_box_append(GTK_BOX(box),label);
    char* text = g_strdup_printf("%u",count);
    GtkWidget* number = gtk_label_new(text);
    g_free(text);
    gtk_widget_add_css_class(number,"dim-label");
    gtk_widget_add_css_class(number,"caption");
    gtk_box_append(GTK_BOX(box),number);

    GtkWidget* row = gtk_list_box_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row),box);
    g_object_set_data_full(G_OBJECT(row),"app",g_strdup(name),g_free);
    return row;
}

static void fillApps(void){
    gtk_list_box_remove_all(G.appsList);
    GArray* items = g_array_new(FALSE,TRUE,sizeof(AppItem));
    gboolean searching = isSearching();
    size_t total = 0;

    if(searching){
        for(size_t i=0;i<G.nbOfResults;i++){
            guint j = 0;
            while(j < items->len && bt_strcmp(g_array_index(items,AppItem,j).name,G.results[i].app) != 0){
                j++;
            }
            if(j == items->len){
                AppItem item = {g_strdup(G.results[i].app),0};
                g_array_append_val(items,item);
            }
            g_array_index(items,AppItem,j).count++;
        }
        total = G.nbOfResults;
    }else{
        CShieldAppInfo* apps = NULL;
        size_t n = 0;
        if(getCShieldAllAppsInfo(cs_sessionRoot(G.session),&apps,&n) == 0){
            for(size_t i=0;i<n;i++){
                AppItem item = {g_strdup(apps[i].app),(guint)apps[i].nbOfEntries};
                g_array_append_val(items,item);
                bt_freeCShieldAppInfo(&apps[i]);
            }
            free(apps);
        }
        total = items->len;
    }
    qsort(items->data,items->len,sizeof(AppItem),compareAppItems);

    GtkListBoxRow* toSelect = NULL;
    for(guint i=0;i<items->len;i++){
        AppItem* item = &g_array_index(items,AppItem,i);
        GtkWidget* row = appRow(item->name,item->count);
        gtk_list_box_append(G.appsList,row);
        if(toSelect == NULL && G.selApp != NULL && bt_strcmp(G.selApp,item->name) == 0){
            toSelect = GTK_LIST_BOX_ROW(row);
        }
        g_free(item->name);
    }
    if(toSelect == NULL && items->len > 0){
        toSelect = gtk_list_box_get_row_at_index(G.appsList,0);
    }
    g_free(G.selApp);
    G.selApp = NULL;
    if(toSelect != NULL){
        G.selApp = g_strdup(g_object_get_data(G_OBJECT(toSelect),"app"));
    }
    gtk_list_box_select_row(G.appsList,toSelect);

    char* heading;
    if(searching){
        heading = g_strdup_printf("RESULTS · %zu",total);
    }else{
        heading = g_strdup_printf("APPLICATIONS · %zu",total);
    }
    gtk_label_set_text(G.appsHeading,heading);
    g_free(heading);
    gtk_widget_set_visible(GTK_WIDGET(searchMode),searching);
    GtkWidget* empty = gtk_stack_get_child_by_name(G.appsStack,"empty");
    if(searching){
        gtk_label_set_text(GTK_LABEL(empty),"No results.");
    }else{
        gtk_label_set_text(GTK_LABEL(empty),"No entries yet.");
    }
    if(items->len > 0){
        gtk_stack_set_visible_child_name(G.appsStack,"list");
    }else{
        gtk_stack_set_visible_child_name(G.appsStack,"empty");
    }
    g_array_free(items,TRUE);
}

/* ---------- Colonne 2 : identifiants ---------- */

static int compareEntries(const void* a,const void* b){
    return compareNames(((const CShieldEntry*)a)->id,((const CShieldEntry*)b)->id);
}

static GtkWidget* idRow(const CShieldEntry* e){
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL,3);
    gtk_widget_set_margin_top(box,8);
    gtk_widget_set_margin_bottom(box,8);
    gtk_widget_set_margin_start(box,6);
    gtk_widget_set_margin_end(box,6);
    GtkWidget* id = gtk_label_new(e->id);
    gtk_label_set_xalign(GTK_LABEL(id),0);
    gtk_label_set_ellipsize(GTK_LABEL(id),PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(id,"heading");
    gtk_box_append(GTK_BOX(box),id);

    GString* sub = g_string_new(NULL);
    char* date = cs_formatDate(e->updated,TRUE);
    if(date != NULL){
        g_string_append_printf(sub,"Modified %s",date);
        g_free(date);
    }
    for(size_t i=0;i<e->nbOfTags;i++){
        if(i > 0){
            g_string_append(sub,", ");
        }else if(sub->len > 0){
            g_string_append(sub," · ");
        }
        g_string_append(sub,e->tags[i]);
    }
    GtkWidget* subtitle = gtk_label_new(sub->str);
    g_string_free(sub,TRUE);
    gtk_label_set_xalign(GTK_LABEL(subtitle),0);
    gtk_label_set_ellipsize(GTK_LABEL(subtitle),PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(subtitle,"dim-label");
    gtk_widget_add_css_class(subtitle,"caption");
    gtk_box_append(GTK_BOX(box),subtitle);

    GtkWidget* row = gtk_list_box_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row),box);
    g_object_set_data_full(G_OBJECT(row),"id",g_strdup(e->id),g_free);
    return row;
}

static void fillIds(void){
    gtk_list_box_remove_all(G.idsList);
    gtk_widget_set_visible(idsMenu,G.selApp != NULL);
    if(G.selApp == NULL){
        adw_window_title_set_title(G.idsTitle,"");
        adw_window_title_set_subtitle(G.idsTitle,"");
        GtkWidget* empty = gtk_stack_get_child_by_name(G.idsStack,"empty");
        if(isSearching()){
            gtk_label_set_text(GTK_LABEL(empty),"");
        }else{
            gtk_label_set_text(GTK_LABEL(empty),"No application");
        }
        gtk_stack_set_visible_child_name(G.idsStack,"empty");
        g_free(G.selId);
        G.selId = NULL;
        return;
    }

    CShieldEntry* entries = NULL;
    size_t n = 0;
    gboolean own = FALSE;           // entries à libérer (sinon : pointe dans G.results)
    CShieldEntry* filtered = NULL;
    if(isSearching()){
        size_t nbToAllocate = G.nbOfResults;
        if(nbToAllocate == 0){
            nbToAllocate = 1;       // au moins un élément : g_new0 renvoie NULL pour 0
        }
        filtered = g_new0(CShieldEntry,nbToAllocate);
        for(size_t i=0;i<G.nbOfResults;i++){
            if(bt_strcmp(G.results[i].app,G.selApp) == 0){
                filtered[n++] = G.results[i];       // copie de surface : rien à libérer dedans
            }
        }
        entries = filtered;
    }else{
        CShieldParams p = {0};
        p.app = G.selApp;
        p.show = 0;
        if(getAllFromApp(cs_sessionRoot(G.session),&entries,&n,&p) != 0){
            entries = NULL;
            n = 0;
        }
        own = TRUE;
    }
    qsort(entries,n,sizeof(CShieldEntry),compareEntries);

    GtkListBoxRow* toSelect = NULL;
    for(size_t i=0;i<n;i++){
        GtkWidget* row = idRow(&entries[i]);
        gtk_list_box_append(G.idsList,row);
        if(toSelect == NULL && G.selId != NULL && bt_strcmp(G.selId,entries[i].id) == 0){
            toSelect = GTK_LIST_BOX_ROW(row);
        }
    }
    if(toSelect == NULL && n > 0){
        toSelect = gtk_list_box_get_row_at_index(G.idsList,0);
    }
    g_free(G.selId);
    G.selId = NULL;
    if(toSelect != NULL){
        G.selId = g_strdup(g_object_get_data(G_OBJECT(toSelect),"id"));
    }
    gtk_list_box_select_row(G.idsList,toSelect);

    adw_window_title_set_title(G.idsTitle,G.selApp);
    char* count;
    if(n > 1){
        count = g_strdup_printf("%zu IDs",n);
    }else{
        count = g_strdup_printf("%zu ID",n);
    }
    adw_window_title_set_subtitle(G.idsTitle,count);
    g_free(count);
    if(n > 0){
        gtk_stack_set_visible_child_name(G.idsStack,"list");
    }else{
        gtk_stack_set_visible_child_name(G.idsStack,"empty");
    }

    if(own){
        for(size_t i=0;i<n;i++){
            bt_freeCShieldEntry(&entries[i]);
        }
        free(entries);
    }
    g_free(filtered);
}

/* ---------- Colonne 3 : la fiche ---------- */

// Mot de passe en Pango markup : chiffres en couleur d'accent, symboles en orange (pour ne pas confondre O et 0, l et 1...)
static char* passwordMarkup(const char* pwd){
    gboolean dark = adw_style_manager_get_dark(adw_style_manager_get_default());
    const char* digit = "#16654f";      // thème clair
    const char* symbol = "#a34d00";
    if(dark){
        digit = "#4fd1b4";
        symbol = "#ffb86b";
    }
    size_t length = bt_strlen(pwd);
    GString* s = g_string_sized_new(length * 48 + 1);      // assez grand : pas de realloc qui laisserait des copies
    for(const char* c = pwd;*c != '\0';c++){
        unsigned char u = (unsigned char)*c;
        const char* escaped = NULL;
        switch(u){
            case '&':  escaped = "&amp;"; break;
            case '<':  escaped = "&lt;"; break;
            case '>':  escaped = "&gt;"; break;
            case '"':  escaped = "&quot;"; break;
            case '\'': escaped = "&apos;"; break;
            default: break;
        }
        if(g_ascii_isdigit(u)){
            g_string_append_printf(s,"<span foreground=\"%s\">%c</span>",digit,u);
        }else if(u < 0x80 && g_ascii_ispunct(u)){
            g_string_append_printf(s,"<span foreground=\"%s\">",symbol);
            if(escaped != NULL){
                g_string_append(s,escaped);
            }else{
                g_string_append_c(s,(char)u);
            }
            g_string_append(s,"</span>");
        }else{
            g_string_append_c(s,(char)u);
        }
    }
    return g_string_free(s,FALSE);
}

static void setMasked(void){
    if(G.pwdLabel == NULL){
        return;
    }
    gtk_label_set_text(G.pwdLabel,MASK);
    gtk_widget_add_css_class(GTK_WIDGET(G.pwdLabel),"cs-masked");
    gtk_button_set_label(GTK_BUTTON(G.revealButton),"Show");
    G.revealed = FALSE;
}

static void onRevealClicked(void){
    if(G.busy || G.session == NULL || G.selApp == NULL || G.selId == NULL){
        return;
    }
    if(G.revealed){
        setMasked();
        return;
    }
    CShieldEntry e = {0};
    CShieldParams p = {0};
    p.app = G.selApp;
    p.id = G.selId;
    p.show = 1;
    if(getSingleEntry(cs_sessionRoot(G.session),&e,&p) == 0 && e.pwd != NULL){
        char* markup = passwordMarkup(e.pwd);
        gtk_label_set_markup(G.pwdLabel,markup);
        cs_wipeAndFree(markup);
        gtk_widget_remove_css_class(GTK_WIDGET(G.pwdLabel),"cs-masked");
        gtk_button_set_label(GTK_BUTTON(G.revealButton),"Hide");
        G.revealed = TRUE;
    }else{
        LOG_ERROR("The selected entry cannot be read to show its password (getSingleEntry)");
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
    }
    bt_freeCShieldEntry(&e);
}

void cs_viewCopySelectedPassword(void){
    if(G.busy || G.session == NULL || G.selApp == NULL || G.selId == NULL){
        return;
    }
    CShieldEntry e = {0};
    CShieldParams p = {0};
    p.app = G.selApp;
    p.id = G.selId;
    p.show = 1;
    if(getSingleEntry(cs_sessionRoot(G.session),&e,&p) == 0 && e.pwd != NULL){
        cs_clipboardCopySecret(e.pwd,(unsigned int)G.settings.clipboardSeconds);
        toastCopied("Password");
    }else{
        LOG_ERROR("The selected entry cannot be read to copy its password (getSingleEntry)");
        cs_toast(cs_statusMessage(CS_ERR_SYSTEM));
    }
    bt_freeCShieldEntry(&e);
}

static void onCopyId(void){
    if(G.selId != NULL){
        cs_clipboardCopyPlain(G.selId);
        cs_toast("ID copied");
    }
}

static void onCopyLink(GtkButton* button,gpointer data){
    (void)data;
    cs_clipboardCopyPlain(g_object_get_data(G_OBJECT(button),"link"));
    cs_toast("Link copied");
}

// Ouvre le lien dans le navigateur. Tout ce qui n'est pas http(s) reçoit "https://" devant :
// "youtube.com" s'ouvre, et un lien vers un fichier ou un programme ne peut pas être lancé.
static void onOpenLink(GtkButton* button,gpointer data){
    (void)data;
    const char* link = g_object_get_data(G_OBJECT(button),"link");
    char* url = NULL;
    if(g_ascii_strncasecmp(link,"http://",7) == 0 || g_ascii_strncasecmp(link,"https://",8) == 0){
        url = g_strdup(link);
    }else{
        url = g_strconcat("https://",link,NULL);
    }
    GtkUriLauncher* launcher = gtk_uri_launcher_new(url);
    gtk_uri_launcher_launch(launcher,GTK_WINDOW(G.window),NULL,NULL,NULL);
    g_object_unref(launcher);
    g_free(url);
}

static void onCopyHistory(GtkButton* button,gpointer data){
    (void)data;
    if(G.busy || G.session == NULL || G.selApp == NULL || G.selId == NULL){
        return;
    }
    size_t index = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button),"index"));
    CShieldEntry h = {0};
    CShieldParams p = {0};
    p.app = G.selApp;
    p.id = G.selId;
    if(getCShieldPasswordHistory(cs_sessionRoot(G.session),&h,&p) == 0 && index < h.nbOfOldPassword){
        cs_clipboardCopySecret(h.password_history[index],(unsigned int)G.settings.clipboardSeconds);
        toastCopied("Old password");
    }
    bt_freeCShieldEntry(&h);
}

static GtkWidget* iconButton(const char* icon,const char* tooltip){
    GtkWidget* button = gtk_button_new_from_icon_name(icon);
    gtk_widget_set_tooltip_text(button,tooltip);
    gtk_widget_set_valign(button,GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(button,"flat");
    return button;
}

static GtkWidget* capsLabel(const char* text){
    GtkWidget* label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label),0);
    gtk_widget_add_css_class(label,"cs-caps");
    gtk_widget_add_css_class(label,"dim-label");
    return label;
}

// Ligne d'une liste "boxed-list" : petit titre gris, puis le contenu
static GtkWidget* fieldRow(const char* title,GtkWidget* content,GtkWidget* suffix){
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    gtk_widget_add_css_class(box,"cs-field");
    GtkWidget* column = gtk_box_new(GTK_ORIENTATION_VERTICAL,4);
    gtk_widget_set_hexpand(column,TRUE);
    GtkWidget* caption = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(caption),0);
    gtk_widget_add_css_class(caption,"caption");
    gtk_widget_add_css_class(caption,"dim-label");
    gtk_box_append(GTK_BOX(column),caption);
    gtk_box_append(GTK_BOX(column),content);
    gtk_box_append(GTK_BOX(box),column);
    if(suffix != NULL){
        gtk_box_append(GTK_BOX(box),suffix);
    }
    GtkWidget* row = gtk_list_box_row_new();
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row),FALSE);
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row),box);
    return row;
}

static GtkWidget* textLabel(const char* text){
    GtkWidget* label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label),0);
    gtk_label_set_wrap(GTK_LABEL(label),TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label),PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(label),TRUE);
    return label;
}

// Easter egg : chercher "sudo" ne donne aucun pouvoir sur un coffre
static gboolean searchIsSudo(void){
    char* text = g_strstrip(g_utf8_strdown(gtk_editable_get_text(GTK_EDITABLE(G.search)),-1));
    gboolean sudo = g_strcmp0(text,"sudo") == 0 || g_str_has_prefix(text,"sudo ");
    g_free(text);
    return sudo;
}

static void showEmptyDetail(void){
    gboolean searching = isSearching();
    gboolean vaultEmpty = !searching && gtk_list_box_get_row_at_index(G.appsList,0) == NULL;
    if(vaultEmpty){
        adw_status_page_set_icon_name(G.detailEmpty,"dialog-password-symbolic");
        adw_status_page_set_title(G.detailEmpty,"Your vault is empty");
        adw_status_page_set_description(G.detailEmpty,"Add your first password with “New Entry”.");
    }else if(searching && G.nbOfResults == 0){
        adw_status_page_set_icon_name(G.detailEmpty,"system-search-symbolic");
        adw_status_page_set_title(G.detailEmpty,"No results");
        guint mode;
        if(searchMode != NULL){
            mode = gtk_drop_down_get_selected(searchMode);
        }else{
            mode = SEARCH_ALL_WORDS;
        }
        if(searchIsSudo()){
            adw_status_page_set_title(G.detailEmpty,"Nice try.");
            adw_status_page_set_description(G.detailEmpty,"sudo has no power here: this vault only obeys its master password.");
        }else if(mode == SEARCH_ALL_TAGS || mode == SEARCH_ANY_TAG){
            if(mode == SEARCH_ALL_TAGS){
                adw_status_page_set_description(G.detailEmpty,
                    "No entry has all of these tags. Try “Any tag”, or search every field.");
            }else{
                adw_status_page_set_description(G.detailEmpty,
                    "No entry has any of these tags. Try other tags, or search every field.");
            }
        }else{
            adw_status_page_set_description(G.detailEmpty,"Search looks in applications, IDs, links, tags and notes. Try other words.");
        }
    }else{
        adw_status_page_set_icon_name(G.detailEmpty,"dialog-password-symbolic");
        adw_status_page_set_title(G.detailEmpty,"No entry selected");
        adw_status_page_set_description(G.detailEmpty,"Choose an application, then an ID.");
    }
    gtk_widget_set_visible(emptyNewEntryButton,vaultEmpty);
    gtk_stack_set_visible_child_name(G.detailStack,"empty");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(G.detailScroll),NULL);
    G.pwdLabel = NULL;
    G.revealButton = NULL;
    G.revealed = FALSE;
    gtk_widget_set_sensitive(G.editButton,FALSE);
    gtk_widget_set_sensitive(G.deleteButton,FALSE);
}

// Un tag de la fiche : on cherche toutes les entrées qui l'ont (shw --tags <tag>)
static void onTagClicked(GtkButton* button,gpointer data){
    (void)data;
    const char* tag = g_object_get_data(G_OBJECT(button),"tag");
    if(tag == NULL || G.busy){
        return;
    }
    char* copy = g_strdup(tag);                  // le bouton disparaît pendant le rafraîchissement
    gtk_drop_down_set_selected(searchMode,SEARCH_ALL_TAGS);
    gtk_editable_set_text(GTK_EDITABLE(G.search),copy);
    gtk_editable_set_position(GTK_EDITABLE(G.search),-1);
    g_free(copy);
}

static void showDetail(void){
    if(G.session == NULL || G.selApp == NULL || G.selId == NULL){
        showEmptyDetail();
        return;
    }
    CShieldEntry e = {0};
    CShieldParams p = {0};
    p.app = G.selApp;
    p.id = G.selId;
    p.show = 0;
    if(getSingleEntry(cs_sessionRoot(G.session),&e,&p) != 0){
        bt_freeCShieldEntry(&e);
        showEmptyDetail();
        return;
    }

    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL,20);
    gtk_widget_set_margin_top(box,14);
    gtk_widget_set_margin_bottom(box,32);
    gtk_widget_set_margin_start(box,28);
    gtk_widget_set_margin_end(box,28);

    // Titre : app (petit) puis identifiant (grand)
    GtkWidget* titles = gtk_box_new(GTK_ORIENTATION_VERTICAL,2);
    GtkWidget* app = gtk_label_new(G.selApp);
    gtk_label_set_xalign(GTK_LABEL(app),0);
    gtk_label_set_ellipsize(GTK_LABEL(app),PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(app,"dim-label");
    gtk_box_append(GTK_BOX(titles),app);
    GtkWidget* id = gtk_label_new(G.selId);
    gtk_label_set_xalign(GTK_LABEL(id),0);
    gtk_label_set_wrap(GTK_LABEL(id),TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(id),PANGO_WRAP_WORD_CHAR);
    gtk_widget_add_css_class(id,"cs-title");
    gtk_box_append(GTK_BOX(titles),id);
    gtk_box_append(GTK_BOX(box),titles);

    // Carte du mot de passe
    GtkWidget* card = gtk_box_new(GTK_ORIENTATION_VERTICAL,14);
    gtk_widget_add_css_class(card,"card");
    gtk_widget_add_css_class(card,"cs-card");
    gtk_box_append(GTK_BOX(card),capsLabel("PASSWORD"));
    G.pwdLabel = GTK_LABEL(gtk_label_new(MASK));
    gtk_label_set_xalign(G.pwdLabel,0);
    gtk_label_set_wrap(G.pwdLabel,TRUE);
    gtk_label_set_wrap_mode(G.pwdLabel,PANGO_WRAP_CHAR);
    gtk_widget_add_css_class(GTK_WIDGET(G.pwdLabel),"cs-password");
    gtk_widget_add_css_class(GTK_WIDGET(G.pwdLabel),"cs-masked");
    gtk_box_append(GTK_BOX(card),GTK_WIDGET(G.pwdLabel));
    GtkWidget* actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    GtkWidget* copy = gtk_button_new();
    GtkWidget* copyContent = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(copyContent),"edit-copy-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(copyContent),"Copy");
    gtk_button_set_child(GTK_BUTTON(copy),copyContent);
    gtk_widget_add_css_class(copy,"pill");
    gtk_widget_add_css_class(copy,"suggested-action");
    gtk_widget_add_css_class(copy,"cs-small-pill");
    gtk_widget_set_tooltip_text(copy,"Copy the password (Ctrl+Shift+C)");
    g_signal_connect_swapped(copy,"clicked",G_CALLBACK(cs_viewCopySelectedPassword),NULL);
    gtk_box_append(GTK_BOX(actions),copy);
    G.revealButton = gtk_button_new_with_label("Show");
    gtk_widget_add_css_class(G.revealButton,"pill");
    gtk_widget_add_css_class(G.revealButton,"cs-small-pill");
    g_signal_connect_swapped(G.revealButton,"clicked",G_CALLBACK(onRevealClicked),NULL);
    gtk_box_append(GTK_BOX(actions),G.revealButton);
    gtk_box_append(GTK_BOX(card),actions);
    gtk_box_append(GTK_BOX(box),card);
    G.revealed = FALSE;

    // Identifiant, lien, tags, note
    GtkWidget* list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list),GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list,"boxed-list");
    GtkWidget* copyId = iconButton("edit-copy-symbolic","Copy the ID");
    g_signal_connect_swapped(copyId,"clicked",G_CALLBACK(onCopyId),NULL);
    gtk_list_box_append(GTK_LIST_BOX(list),fieldRow("ID",textLabel(G.selId),copyId));
    if(e.link != NULL && e.link[0] != '\0'){
        GtkWidget* openLink = iconButton("web-browser-symbolic","Open in the browser");
        g_object_set_data_full(G_OBJECT(openLink),"link",g_strdup(e.link),g_free);
        g_signal_connect(openLink,"clicked",G_CALLBACK(onOpenLink),NULL);
        GtkWidget* copyLink = iconButton("edit-copy-symbolic","Copy the link");
        g_object_set_data_full(G_OBJECT(copyLink),"link",g_strdup(e.link),g_free);
        g_signal_connect(copyLink,"clicked",G_CALLBACK(onCopyLink),NULL);
        GtkWidget* buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,0);
        gtk_box_append(GTK_BOX(buttons),openLink);
        gtk_box_append(GTK_BOX(buttons),copyLink);
        gtk_list_box_append(GTK_LIST_BOX(list),fieldRow("Link",textLabel(e.link),buttons));
    }
    if(e.nbOfTags > 0){
        GtkWidget* tags = gtk_flow_box_new();
        gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(tags),GTK_SELECTION_NONE);
        gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(tags),6);
        gtk_flow_box_set_row_spacing(GTK_FLOW_BOX(tags),6);
        gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(tags),30);
        for(size_t i=0;i<e.nbOfTags;i++){
            GtkWidget* tag = gtk_button_new_with_label(e.tags[i]);
            gtk_widget_add_css_class(tag,"cs-tag");
            gtk_widget_set_tooltip_text(tag,"Show every entry with this tag");
            g_object_set_data_full(G_OBJECT(tag),"tag",g_strdup(e.tags[i]),g_free);
            g_signal_connect(tag,"clicked",G_CALLBACK(onTagClicked),NULL);
            gtk_flow_box_append(GTK_FLOW_BOX(tags),tag);
        }
        gtk_list_box_append(GTK_LIST_BOX(list),fieldRow("Tags",tags,NULL));
    }
    if(e.note != NULL && e.note[0] != '\0'){
        gtk_list_box_append(GTK_LIST_BOX(list),fieldRow("Note",textLabel(e.note),NULL));
    }
    gtk_box_append(GTK_BOX(box),list);

    // Historique (les anciens mots de passe ne sont jamais affichés, seulement copiés)
    CShieldEntry h = {0};
    if(getCShieldPasswordHistory(cs_sessionRoot(G.session),&h,&p) == 0 && h.nbOfOldPassword > 0){
        GtkWidget* section = gtk_box_new(GTK_ORIENTATION_VERTICAL,8);
        char* heading = g_strdup_printf("HISTORY · %zu",h.nbOfOldPassword);
        gtk_box_append(GTK_BOX(section),capsLabel(heading));
        g_free(heading);
        GtkWidget* history = gtk_list_box_new();
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(history),GTK_SELECTION_NONE);
        gtk_widget_add_css_class(history,"boxed-list");
        for(size_t i=0;i<h.nbOfOldPassword;i++){
            GtkWidget* row = adw_action_row_new();
            adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row),FALSE);
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),"••••••••••");
            char* date = NULL;
            if(h.password_history_dates != NULL){
                date = cs_formatDate(h.password_history_dates[i],TRUE);
            }
            char* subtitle;
            if(date != NULL){
                subtitle = g_strdup_printf("Replaced on %s",date);
            }else{
                subtitle = g_strdup("Replaced on ?");
            }
            adw_action_row_set_subtitle(ADW_ACTION_ROW(row),subtitle);
            g_free(subtitle);
            g_free(date);
            GtkWidget* button = iconButton("edit-copy-symbolic","Copy this old password");
            g_object_set_data(G_OBJECT(button),"index",GSIZE_TO_POINTER(i));
            g_signal_connect(button,"clicked",G_CALLBACK(onCopyHistory),NULL);
            adw_action_row_add_suffix(ADW_ACTION_ROW(row),button);
            gtk_list_box_append(GTK_LIST_BOX(history),row);
        }
        gtk_box_append(GTK_BOX(section),history);
        gtk_box_append(GTK_BOX(box),section);
    }
    bt_freeCShieldEntry(&h);

    // Dates
    char* created = cs_formatDate(e.created,TRUE);
    char* updated = cs_formatDate(e.updated,TRUE);
    const char* createdText = "?";
    if(created != NULL){
        createdText = created;
    }
    const char* updatedText = "?";
    if(updated != NULL){
        updatedText = updated;
    }
    char* dates = g_strdup_printf("Created %s · Modified %s",createdText,updatedText);
    GtkWidget* footer = gtk_label_new(dates);
    gtk_label_set_xalign(GTK_LABEL(footer),0);
    gtk_widget_add_css_class(footer,"dim-label");
    gtk_widget_add_css_class(footer,"caption");
    gtk_box_append(GTK_BOX(box),footer);
    g_free(dates);
    g_free(created);
    g_free(updated);
    bt_freeCShieldEntry(&e);

    GtkWidget* clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp),720);
    adw_clamp_set_tightening_threshold(ADW_CLAMP(clamp),600);
    adw_clamp_set_child(ADW_CLAMP(clamp),box);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(G.detailScroll),clamp);
    gtk_stack_set_visible_child_name(G.detailStack,"detail");
    gtk_widget_set_sensitive(G.editButton,TRUE);
    gtk_widget_set_sensitive(G.deleteButton,TRUE);
}

/* ---------- Sélection, recherche, rafraîchissement ---------- */

static void onAppSelected(GtkListBox* list,GtkListBoxRow* row,gpointer data){
    (void)list;
    (void)data;
    if(G.rebuilding || row == NULL || G.session == NULL){
        return;
    }
    const char* app = g_object_get_data(G_OBJECT(row),"app");
    if(G.selApp != NULL && bt_strcmp(G.selApp,app) == 0){
        return;
    }
    G.rebuilding = TRUE;
    g_free(G.selApp);
    G.selApp = g_strdup(app);
    g_free(G.selId);
    G.selId = NULL;
    fillIds();
    G.rebuilding = FALSE;
    showDetail();
}

static void onIdSelected(GtkListBox* list,GtkListBoxRow* row,gpointer data){
    (void)list;
    (void)data;
    if(G.rebuilding || row == NULL || G.session == NULL){
        return;
    }
    const char* id = g_object_get_data(G_OBJECT(row),"id");
    if(G.selId != NULL && bt_strcmp(G.selId,id) == 0){
        return;
    }
    g_free(G.selId);
    G.selId = g_strdup(id);
    showDetail();
}

void cs_viewRefresh(const char* app,const char* id){
    if(G.session == NULL){
        return;
    }
    if(app != NULL){
        char* newApp = g_strdup(app);
        char* newId = g_strdup(id);
        g_free(G.selApp);
        g_free(G.selId);
        G.selApp = newApp;
        G.selId = newId;
    }
    G.rebuilding = TRUE;
    runSearch();
    fillApps();
    fillIds();
    G.rebuilding = FALSE;
    showDetail();
    cs_restoreFocus();
}

static void onSearchChanged(void){
    if(G.session == NULL){
        return;
    }
    cs_viewRefresh(NULL,NULL);
}

static void onStopSearch(void){
    gtk_editable_set_text(GTK_EDITABLE(G.search),"");
}

void cs_viewFocusSearch(void){
    gtk_widget_grab_focus(GTK_WIDGET(G.search));
}

void cs_viewFocusDefault(void){
    GtkListBoxRow* row = gtk_list_box_get_selected_row(G.appsList);
    if(row != NULL && gtk_widget_grab_focus(GTK_WIDGET(row))){
        return;
    }
    gtk_widget_grab_focus(GTK_WIDGET(G.search));
}

void cs_viewReset(void){
    G.rebuilding = TRUE;
    freeResults();
    gtk_list_box_remove_all(G.appsList);
    gtk_list_box_remove_all(G.idsList);
    g_free(G.selApp);
    g_free(G.selId);
    G.selApp = NULL;
    G.selId = NULL;
    gtk_editable_set_text(GTK_EDITABLE(G.search),"");
    adw_window_title_set_title(G.idsTitle,"");
    adw_window_title_set_subtitle(G.idsTitle,"");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(G.detailScroll),NULL);
    gtk_stack_set_visible_child_name(G.detailStack,"empty");
    G.pwdLabel = NULL;
    G.revealButton = NULL;
    G.revealed = FALSE;
    G.rebuilding = FALSE;
}

/* ---------- Construction des colonnes ---------- */

static GtkWidget* buildAppsColumn(void){
    GtkWidget* view = adw_toolbar_view_new();
    gtk_widget_add_css_class(view,"cs-col-apps");
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_show_end_title_buttons(ADW_HEADER_BAR(header),FALSE);
    G.vaultTitle = ADW_WINDOW_TITLE(adw_window_title_new("",NULL));
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),GTK_WIDGET(G.vaultTitle));

    GtkWidget* lock = gtk_button_new_from_icon_name("system-lock-screen-symbolic");
    gtk_widget_set_tooltip_text(lock,"Lock the vault (Ctrl+L)");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(lock),"app.lock");
    adw_header_bar_pack_start(ADW_HEADER_BAR(header),lock);

    GMenu* menu = g_menu_new();
    GMenu* vault = g_menu_new();
    g_menu_append(vault,"Change Master Password…","app.change-password");
    g_menu_append(vault,"Switch Vault","app.switch-vault");
    g_menu_append(vault,"Lock","app.lock");
    g_menu_append_section(menu,NULL,G_MENU_MODEL(vault));
    GMenu* tools = g_menu_new();
    g_menu_append(tools,"Password Generator","app.generator");
    g_menu_append(tools,"Activity Log","app.activity-log");
    g_menu_append_section(menu,NULL,G_MENU_MODEL(tools));
    g_object_unref(tools);
    GMenu* app = g_menu_new();
    g_menu_append(app,"Preferences","app.preferences");
    g_menu_append(app,"About CShield","app.about");
    g_menu_append_section(menu,NULL,G_MENU_MODEL(app));
    GtkWidget* menuButton = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(menuButton),"open-menu-symbolic");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(menuButton),G_MENU_MODEL(menu));
    gtk_widget_set_tooltip_text(menuButton,"Main Menu");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),menuButton);
    g_object_unref(vault);
    g_object_unref(app);
    g_object_unref(menu);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);

    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL,0);
    G.search = GTK_SEARCH_ENTRY(gtk_search_entry_new());
    gtk_search_entry_set_placeholder_text(G.search,"Search");
    gtk_widget_set_margin_start(GTK_WIDGET(G.search),10);
    gtk_widget_set_margin_end(GTK_WIDGET(G.search),10);
    gtk_widget_set_margin_top(GTK_WIDGET(G.search),4);
    gtk_widget_set_margin_bottom(GTK_WIDGET(G.search),12);
    g_signal_connect_swapped(G.search,"search-changed",G_CALLBACK(onSearchChanged),NULL);
    g_signal_connect_swapped(G.search,"stop-search",G_CALLBACK(onStopSearch),NULL);
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(G.search));

    G.appsHeading = GTK_LABEL(capsLabel("APPLICATIONS"));
    gtk_widget_set_hexpand(GTK_WIDGET(G.appsHeading),TRUE);
    const char* modes[] = {"All words","Any word","All tags","Any tag",NULL};    // ordre de l'enum SEARCH_*
    searchMode = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(modes));
    gtk_widget_add_css_class(GTK_WIDGET(searchMode),"flat");
    gtk_widget_add_css_class(GTK_WIDGET(searchMode),"cs-search-mode");
    gtk_widget_set_tooltip_text(GTK_WIDGET(searchMode),"Search in every field, or only in tags");
    gtk_widget_set_visible(GTK_WIDGET(searchMode),FALSE);
    g_signal_connect_swapped(searchMode,"notify::selected",G_CALLBACK(onSearchChanged),NULL);
    GtkWidget* headingRow = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
    gtk_widget_set_margin_start(headingRow,18);
    gtk_widget_set_margin_end(headingRow,10);
    gtk_widget_set_margin_bottom(headingRow,6);
    gtk_box_append(GTK_BOX(headingRow),GTK_WIDGET(G.appsHeading));
    gtk_box_append(GTK_BOX(headingRow),GTK_WIDGET(searchMode));
    gtk_box_append(GTK_BOX(box),headingRow);

    G.appsStack = GTK_STACK(gtk_stack_new());
    gtk_widget_set_vexpand(GTK_WIDGET(G.appsStack),TRUE);
    G.appsList = GTK_LIST_BOX(gtk_list_box_new());
    gtk_widget_add_css_class(GTK_WIDGET(G.appsList),"navigation-sidebar");
    g_signal_connect(G.appsList,"row-selected",G_CALLBACK(onAppSelected),NULL);
    GtkWidget* scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(G.appsList));
    gtk_stack_add_named(G.appsStack,scroll,"list");
    GtkWidget* empty = gtk_label_new("No entries yet.");
    gtk_widget_add_css_class(empty,"dim-label");
    gtk_stack_add_named(G.appsStack,empty,"empty");
    gtk_box_append(GTK_BOX(box),GTK_WIDGET(G.appsStack));

    GtkWidget* newEntry = gtk_button_new();
    GtkWidget* content = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(content),"list-add-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(content),"New Entry");
    gtk_button_set_child(GTK_BUTTON(newEntry),content);
    gtk_widget_add_css_class(newEntry,"suggested-action");
    gtk_widget_set_tooltip_text(newEntry,"New entry (Ctrl+N)");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(newEntry),"app.new-entry");
    gtk_widget_set_margin_start(newEntry,12);
    gtk_widget_set_margin_end(newEntry,12);
    gtk_widget_set_margin_top(newEntry,12);
    gtk_widget_set_margin_bottom(newEntry,12);
    gtk_box_append(GTK_BOX(box),newEntry);

    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),box);
    gtk_widget_set_size_request(view,250,-1);
    return view;
}

static GtkWidget* buildIdsColumn(void){
    GtkWidget* view = adw_toolbar_view_new();
    gtk_widget_add_css_class(view,"cs-col-ids");
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_show_start_title_buttons(ADW_HEADER_BAR(header),FALSE);
    adw_header_bar_set_show_end_title_buttons(ADW_HEADER_BAR(header),FALSE);
    G.idsTitle = ADW_WINDOW_TITLE(adw_window_title_new("",NULL));
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),GTK_WIDGET(G.idsTitle));
    GMenu* appMenu = g_menu_new();
    g_menu_append(appMenu,"New ID in This Application","app.new-entry");
    GMenu* danger = g_menu_new();
    g_menu_append(danger,"Delete Application…","app.delete-app");
    g_menu_append_section(appMenu,NULL,G_MENU_MODEL(danger));
    idsMenu = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(idsMenu),"view-more-symbolic");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(idsMenu),G_MENU_MODEL(appMenu));
    gtk_widget_set_tooltip_text(idsMenu,"Application Menu");
    gtk_widget_set_visible(idsMenu,FALSE);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),idsMenu);
    g_object_unref(danger);
    g_object_unref(appMenu);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);

    G.idsStack = GTK_STACK(gtk_stack_new());
    G.idsList = GTK_LIST_BOX(gtk_list_box_new());
    gtk_widget_add_css_class(GTK_WIDGET(G.idsList),"navigation-sidebar");
    g_signal_connect(G.idsList,"row-selected",G_CALLBACK(onIdSelected),NULL);
    GtkWidget* scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(G.idsList));
    gtk_stack_add_named(G.idsStack,scroll,"list");
    GtkWidget* empty = gtk_label_new("No application");
    gtk_widget_add_css_class(empty,"dim-label");
    gtk_stack_add_named(G.idsStack,empty,"empty");
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),GTK_WIDGET(G.idsStack));
    gtk_widget_set_size_request(view,280,-1);
    return view;
}

static void onEdit(void){
    if(!G.busy && G.selApp != NULL && G.selId != NULL){
        cs_dialogEntry(G.selApp,G.selId);
    }
}

static void onDelete(void){
    if(!G.busy && G.selApp != NULL && G.selId != NULL){
        cs_dialogDelete(G.selApp,G.selId);
    }
}

static GtkWidget* buildDetailColumn(void){
    GtkWidget* view = adw_toolbar_view_new();
    gtk_widget_add_css_class(view,"cs-col-detail");
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_show_start_title_buttons(ADW_HEADER_BAR(header),FALSE);
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header),gtk_label_new(NULL));

    G.busySpinner = gtk_spinner_new();
    gtk_widget_set_visible(G.busySpinner,FALSE);
    gtk_widget_set_tooltip_text(G.busySpinner,"Saving…");
    adw_header_bar_pack_start(ADW_HEADER_BAR(header),G.busySpinner);

    G.deleteButton = gtk_button_new_from_icon_name("user-trash-symbolic");
    gtk_widget_set_tooltip_text(G.deleteButton,"Delete the entry");
    gtk_widget_add_css_class(G.deleteButton,"cs-danger");
    g_signal_connect_swapped(G.deleteButton,"clicked",G_CALLBACK(onDelete),NULL);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),G.deleteButton);
    G.editButton = gtk_button_new();
    GtkWidget* content = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(content),"document-edit-symbolic");
    adw_button_content_set_label(ADW_BUTTON_CONTENT(content),"Edit");
    gtk_button_set_child(GTK_BUTTON(G.editButton),content);
    gtk_widget_set_tooltip_text(G.editButton,"Edit the entry");
    g_signal_connect_swapped(G.editButton,"clicked",G_CALLBACK(onEdit),NULL);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header),G.editButton);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view),header);

    G.detailStack = GTK_STACK(gtk_stack_new());
    G.detailEmpty = ADW_STATUS_PAGE(adw_status_page_new());
    emptyNewEntryButton = gtk_button_new_with_label("New Entry");
    gtk_widget_add_css_class(emptyNewEntryButton,"pill");
    gtk_widget_add_css_class(emptyNewEntryButton,"suggested-action");
    gtk_widget_set_halign(emptyNewEntryButton,GTK_ALIGN_CENTER);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(emptyNewEntryButton),"app.new-entry");
    adw_status_page_set_child(G.detailEmpty,emptyNewEntryButton);
    gtk_stack_add_named(G.detailStack,GTK_WIDGET(G.detailEmpty),"empty");
    G.detailScroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(G.detailScroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_stack_add_named(G.detailStack,G.detailScroll,"detail");
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view),GTK_WIDGET(G.detailStack));
    gtk_widget_set_hexpand(view,TRUE);
    gtk_widget_set_sensitive(G.editButton,FALSE);
    gtk_widget_set_sensitive(G.deleteButton,FALSE);
    return view;
}

GtkWidget* cs_buildMainPage(void){
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,0);
    gtk_box_append(GTK_BOX(box),buildAppsColumn());
    gtk_box_append(GTK_BOX(box),gtk_separator_new(GTK_ORIENTATION_VERTICAL));
    gtk_box_append(GTK_BOX(box),buildIdsColumn());
    gtk_box_append(GTK_BOX(box),gtk_separator_new(GTK_ORIENTATION_VERTICAL));
    gtk_box_append(GTK_BOX(box),buildDetailColumn());
    G.mainContent = box;
    return box;
}

/* Pour gui_manage.c (générateur) */
char* cs_passwordMarkup(const char* pwd){
    return passwordMarkup(pwd);
}
void cs_toastCopied(const char* what){
    toastCopied(what);
}
