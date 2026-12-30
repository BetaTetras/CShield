#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <time.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <sys/ioctl.h>
    #include <unistd.h>
#endif

#include "bt_box.h"
#include "bt_printf.h"
#include "bt_utils.h"
#include "bt_log.h"

///////////////////////////// Boîtes d'affichage de shw (bt_boxSingleEntry, bt_boxMultiEntry, bt_boxTagsMatching, bt_boxWordMatching)

#define BOX_MAX_COLS      7
#define BOX_MIN_COL       6      // largeur en dessous de laquelle on ne réduit pas une colonne
#define BOX_DEFAULT_TERM  80
#define BOX_BULLETS       bt_sym("••••••••","********")
#define BOX_BULLETS_COLS  8
#define BOX_HINT          bt_sym("••••••••  (--show to reveal)","********  (--show to reveal)")
#define BOX_HINT_COLS     28
#define BOX_LABEL_COLS    8      // "Password"
#define BOX_DATE_COLS     19     // "2026-09-18 14:02:11"

typedef struct {
    int r;
    int g;
    int b;
} BoxRgb;

// Cadre et titres (communs à toutes les boîtes)
static const BoxRgb BOX_FRAME    = {200,205,215};   // gris clair
static const BoxRgb BOX_TITLE    = {245,246,250};   // blanc
static const BoxRgb BOX_SUBTITLE = {170,176,190};
static const BoxRgb BOX_ID       = {200,206,220};

// Fiche : dégradé chaud de l'ambre au mauve, une teinte par ligne (la valeur est la même teinte, un peu plus sombre)
static const BoxRgb BOX_FICHE_LABEL[6] = {
    {255,190,100},   // Password : ambre
    {253,178,105},   // Link : miel
    {250,165,110},   // Tags : abricot
    {240,140,120},   // Note : corail
    {230,125,140},   // Created : rose
    {205,120,165}    // Updated : mauve
};

typedef enum {
    BOX_COL_APP,
    BOX_COL_ID,
    BOX_COL_PWD,
    BOX_COL_LINK,
    BOX_COL_TAGS,
    BOX_COL_UPDATED,
    BOX_COL_MATCH
} BoxColKind;

typedef struct {
    BoxColKind kind;
    const char* header;
    size_t w;        // largeur du texte de la colonne (sans les marges)
    size_t minW;     // plus petite largeur possible (= w si la colonne ne peut pas être coupée)
    BoxRgb tint;
} BoxColumn;

typedef struct {
    const CShieldEntry* entries;
    size_t nbOfEntries;
    int show;
    char head[512];          // début du titre (gras)
    char tail[64];           // fin du titre : " - 3 entries"
    BoxColumn cols[BOX_MAX_COLS];
    size_t nbOfCols;
    BoxRgb gradStart;        // teinte de la première colonne
    BoxRgb gradEnd;          // teinte de la dernière colonne
} BoxTable;

///////////////////////////// Couleurs

static void boxFg(BoxRgb c,int bold){
    if(!bt_isFancy()){
        return;
    }
    if(bold){
        printf("\033[0;1;38;2;%d;%d;%dm",c.r,c.g,c.b);
    }else{
        printf("\033[0;38;2;%d;%d;%dm",c.r,c.g,c.b);
    }
}

static void boxReset(void){
    if(!bt_isFancy()){
        return;
    }
    fputs("\033[0m",stdout);
}

static int boxClamp(int v){
    if(v < 0){
        return 0;
    }
    if(v > 255){
        return 255;
    }
    return v;
}

static BoxRgb boxScale(BoxRgb c,int percent){
    return (BoxRgb){boxClamp(c.r * percent / 100),boxClamp(c.g * percent / 100),boxClamp(c.b * percent / 100)};
}

static BoxRgb boxLighten(BoxRgb c,int add){
    return (BoxRgb){boxClamp(c.r + add),boxClamp(c.g + add),boxClamp(c.b + add)};
}

// Teinte numéro i sur n, du dégradé a -> b
static BoxRgb boxMix(BoxRgb a,BoxRgb b,size_t i,size_t n){
    if(n <= 1){
        return a;
    }
    int steps = (int)(n - 1);
    int k = (int)i;
    return (BoxRgb){a.r + (b.r - a.r) * k / steps,a.g + (b.g - a.g) * k / steps,a.b + (b.b - a.b) * k / steps};
}

///////////////////////////// Terminal

// Nombre de colonnes utilisables : celles du terminal moins une (une ligne pleine fait sauter une ligne sur certains terminaux).
static size_t boxMaxWidth(void){
    size_t cols = 0;
    #ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO info;
        if(GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE),&info)){
            int w = info.srWindow.Right - info.srWindow.Left + 1;
            if(w > 0){
                cols = (size_t)w;
            }
        }
    #else
        struct winsize ws;
        if(ioctl(STDOUT_FILENO,TIOCGWINSZ,&ws) == 0 && ws.ws_col > 0){
            cols = ws.ws_col;
        }
    #endif
    if(cols == 0){
        const char* env = getenv("COLUMNS");
        if(env != NULL){
            long v = strtol(env,NULL,10);
            if(v > 0 && v < 1000){
                cols = (size_t)v;
            }
        }
    }
    if(cols == 0){
        cols = BOX_DEFAULT_TERM;
    }
    if(cols < 21){
        cols = 21;
    }
    return cols - 1;
}

///////////////////////////// Texte UTF-8

// Octets du caractère UTF-8 qui commence en s (1 si la séquence est invalide).
// *blank vaut 1 si ce caractère doit s'afficher comme un espace : contrôle ASCII, contrôle C1 ou séquence invalide.
static size_t boxCharLen(const char* s,int* blank){
    unsigned char c = (unsigned char)s[0];
    *blank = 0;
    if(c < 0x20 || c == 0x7F){
        *blank = 1;
        return 1;
    }
    if(c < 0x80){
        return 1;
    }
    size_t n = 0;
    if((c & 0xE0) == 0xC0){
        n = 2;
    }else if((c & 0xF0) == 0xE0){
        n = 3;
    }else if((c & 0xF8) == 0xF0){
        n = 4;
    }else{
        *blank = 1;
        return 1;
    }
    for(size_t k=1;k<n;k++){
        if(((unsigned char)s[k] & 0xC0) != 0x80){
            *blank = 1;
            return 1;
        }
    }
    if(n == 2 && c == 0xC2 && (unsigned char)s[1] < 0xA0){
        *blank = 1;
    }
    return n;
}

// Largeur affichée : une colonne par caractère.
static size_t boxCols(const char* s){
    if(s == NULL){
        return 0;
    }
    size_t n = 0;
    while(*s != '\0'){
        int blank;
        s += boxCharLen(s,&blank);
        n++;
    }
    return n;
}

// Pointeur après les n premiers caractères de s (ou la fin de s)
static const char* boxSkipChars(const char* s,size_t n){
    while(n > 0 && *s != '\0'){
        int blank;
        s += boxCharLen(s,&blank);
        n--;
    }
    return s;
}

static void boxPutSpaces(size_t n){
    for(size_t i=0;i<n;i++){
        fputc(' ',stdout);
    }
}

static void boxPutRepeat(const char* s,size_t n){
    for(size_t i=0;i<n;i++){
        fputs(s,stdout);
    }
}

// Écrit les caractères de [s,end), les contrôles remplacés par des espaces.
static void boxPutRange(const char* s,const char* end){
    while(s < end){
        int blank;
        size_t n = boxCharLen(s,&blank);
        if(blank){
            fputc(' ',stdout);
        }else{
            fwrite(s,1,n,stdout);
        }
        s += n;
    }
}

// Écrit au plus maxCols caractères de s. Renvoie le nombre de colonnes écrites.
static size_t boxPutClip(const char* s,size_t maxCols){
    size_t cols = 0;
    if(s == NULL){
        return 0;
    }
    while(*s != '\0' && cols < maxCols){
        int blank;
        size_t n = boxCharLen(s,&blank);
        if(blank){
            fputc(' ',stdout);
        }else{
            fwrite(s,1,n,stdout);
        }
        s += n;
        cols++;
    }
    return cols;
}

// Écrit s dans exactement w colonnes : coupé avec « … » s'il est trop long, complété d'espaces sinon.
static void boxPutCell(const char* s,size_t w){
    size_t used = 0;
    if(boxCols(s) <= w){
        used = boxPutClip(s,w);
    }else if(w > 0){
        used = boxPutClip(s,w - 1);
        fputs(bt_sym("…","~"),stdout);
        used++;
    }
    boxPutSpaces(w - used);
}

// Séparateur d'espacement du texte libre : l'espace, les contrôles ASCII (mais pas la fin de chaîne)
static int boxIsSep(char c){
    unsigned char u = (unsigned char)c;
    return u != 0 && (u == ' ' || u < 0x20 || u == 0x7F);
}

// Écrit les mots de [p,end) séparés par un seul espace (largeur = mots + espaces simples).
static void boxPutWords(const char* p,const char* end){
    int first = 1;
    while(p < end){
        while(p < end && boxIsSep(*p)){
            p++;
        }
        if(p >= end){
            break;
        }
        const char* e = p;
        while(e < end && !boxIsSep(*e)){
            int blank;
            e += boxCharLen(e,&blank);
        }
        if(!first){
            fputc(' ',stdout);
        }
        boxPutRange(p,e);
        first = 0;
        p = e;
    }
}

// Texte aligné à droite dans w colonnes (w >= largeur du texte)
static void boxPutRight(const char* s,size_t w){
    boxPutSpaces(w - boxCols(s));
    fputs(s,stdout);
}

// Écrit la prochaine ligne de *p dans exactement w colonnes, coupée aux espaces comme la Note de la fiche (un mot plus
// large que w est coupé net et continue à la ligne suivante), puis avance *p sur la suite. *p vaut "" quand tout est écrit.
static void boxPutWrapLine(const char** p,size_t w){
    const char* start = *p;
    while(boxIsSep(*start)){
        start++;
    }
    const char* end = start;     // fin (exclue) du texte de cette ligne
    size_t used = 0;             // largeur affichée de start..end
    const char* q = start;       // début du mot en cours
    while(*q != '\0' && w > 0){
        const char* e = q;
        size_t ww = 0;
        while(*e != '\0' && !boxIsSep(*e)){
            int blank;
            e += boxCharLen(e,&blank);
            ww++;
        }
        if(end == start && ww > w){
            e = boxSkipChars(q,w);                                  // premier mot trop large : coupé à w colonnes
            ww = w;
        }
        size_t needed;
        if(end == start){
            needed = ww;
        }else{
            needed = used + 1 + ww;
        }
        if(needed > w){
            break;
        }
        used = needed;
        end = e;
        q = e;
        while(boxIsSep(*q)){
            q++;
        }
    }
    boxPutWords(start,end);
    boxPutSpaces(w - used);
    while(boxIsSep(*end)){
        end++;
    }
    if(w > 0){
        *p = end;
    }else{
        *p = "";        // w = 0 : rien ne peut s'écrire, on abandonne la suite
    }
}

// *w devient candidate si candidate est plus large (mesure de la colonne la plus large)
static void boxWiden(size_t* w,size_t candidate){
    if(candidate > *w){
        *w = candidate;
    }
}

static long boxDayNumber(const char* iso);

// "2026-09-18T14:02:11Z" -> "2026-09-18 14:02:11" (withTime) ou "2026-09-18". out : 20 octets au moins.
// Les vaults gardent l'heure UTC, l'affichage est en heure locale. Une date illisible est affichée telle quelle.
static void boxFormatDate(const char* iso,int withTime,char* out,size_t outSize){
    int h;
    int m;
    int s;
    long day = boxDayNumber(iso);
    if(day >= 0 && sscanf(iso,"%*d-%*d-%*d%*c%d:%d:%d",&h,&m,&s) == 3){
        time_t utc = (time_t)day * 86400 + h * 3600 + m * 60 + s;
        struct tm* local = localtime(&utc);
        size_t written = 0;
        if(local != NULL){
            if(withTime){
                written = strftime(out,outSize,"%Y-%m-%d %H:%M:%S",local);
            }else{
                written = strftime(out,outSize,"%Y-%m-%d",local);
            }
        }
        if(written > 0){
            return;
        }
    }
    size_t want = 10;       // "2026-09-18"
    if(withTime){
        want = 19;          // "2026-09-18 14:02:11"
    }
    size_t i = 0;
    if(iso != NULL){
        for(;i<want && iso[i] != '\0' && i + 1 < outSize;i++){
            if(iso[i] == 'T'){
                out[i] = ' ';
            }else{
                out[i] = iso[i];
            }
        }
    }
    out[i] = '\0';
    if(i == 0 && outSize > 1){
        out[0] = '-';
        out[1] = '\0';
    }
}

///////////////////////////// Cadre (commun à toutes les boîtes)

// Bord gauche d'une ligne : "│ "
static void boxRowStart(void){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym("│ ","| "),stdout);
}

// Séparateur entre deux cases : " │ "
static void boxRowSep(void){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym(" │ "," | "),stdout);
}

// Bord droit et fin de ligne : " │"
static void boxRowEnd(void){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym(" │"," |"),stdout);
    boxReset();
    fputc('\n',stdout);
}

// Une ligne sur deux légèrement plus sombre
static BoxRgb boxRowTint(BoxRgb c,size_t row){
    if(row % 2 == 1){
        return boxScale(c,84);
    }
    return c;
}

// Haut du cadre, total colonnes de large
static void boxPutTop(size_t total){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym("┌","+"),stdout);
    boxPutRepeat(bt_sym("─","-"),total - 2);
    fputs(bt_sym("┐","+"),stdout);
    boxReset();
    fputc('\n',stdout);
}

// Ligne de titre : head en gras, tail plus discret, le tout coupé avec « … » s'il dépasse avail colonnes
static void boxPutTitleRow(const char* head,const char* tail,size_t avail){
    size_t titleCols = boxCols(head) + boxCols(tail);
    size_t limit;
    if(titleCols <= avail){
        limit = avail;
    }else{
        limit = avail - 1;
    }
    size_t used = 0;
    boxRowStart();
    boxFg(BOX_TITLE,1);
    used += boxPutClip(head,limit - used);
    boxFg(BOX_SUBTITLE,0);
    used += boxPutClip(tail,limit - used);
    if(titleCols > avail){
        fputs(bt_sym("…","~"),stdout);
        used++;
    }
    boxPutSpaces(avail - used);
    boxRowEnd();
}

///////////////////////////// Fiche (une entrée)

// Début d'une ligne de la fiche : "│ label │ "
static void boxFicheStart(const char* label,BoxRgb labelColor){
    boxRowStart();
    boxFg(labelColor,0);
    printf("%-*s",BOX_LABEL_COLS,label);
    boxRowSep();
}

// Ligne complète de la fiche : label et text (coupé avec « … » s'il dépasse valueW)
static void boxFicheLine(const char* label,BoxRgb labelColor,BoxRgb valueColor,const char* text,size_t valueW){
    boxFicheStart(label,labelColor);
    boxFg(valueColor,0);
    boxPutCell(text,valueW);
    boxRowEnd();
}

static void boxFicheRule(const char* left,const char* mid,const char* right,size_t valueW){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym(left,"+"),stdout);
    boxPutRepeat(bt_sym("─","-"),BOX_LABEL_COLS + 2);
    fputs(bt_sym(mid,"+"),stdout);
    boxPutRepeat(bt_sym("─","-"),valueW + 2);
    fputs(bt_sym(right,"+"),stdout);
    boxReset();
    fputc('\n',stdout);
}

int bt_boxSingleEntry(const CShieldEntry* entry,int show){
    if(entry == NULL){
        LOG_ERROR("Corrupted pointer (entry == NULL)");
        return 1;
    }
    initConsole();
    show = (show != 0);

    BoxRgb label[6];
    BoxRgb value[6];
    for(size_t i=0;i<6;i++){
        label[i] = BOX_FICHE_LABEL[i];
        value[i] = boxScale(BOX_FICHE_LABEL[i],86);
    }

    // Largeur de la colonne des valeurs : le plus large entre dates, mot de passe, lien et titre, sans dépasser le terminal.
    // Les tags et la note ne comptent pas : ils passent à la ligne.
    size_t appW = boxCols(entry->app);
    size_t idW = boxCols(entry->id);
    size_t valueW = BOX_DATE_COLS;
    if(show){
        boxWiden(&valueW,boxCols(entry->pwd));
    }else{
        boxWiden(&valueW,BOX_HINT_COLS);
    }
    boxWiden(&valueW,boxCols(entry->link));
    size_t need = appW + 3 + idW;          // "app › id" tient dans valueW + 11 colonnes
    if(need > 11){
        boxWiden(&valueW,need - 11);
    }
    size_t maxW = boxMaxWidth();
    size_t capW;
    if(maxW > 15 + BOX_DATE_COLS){
        capW = maxW - 15;
    }else{
        capW = BOX_DATE_COLS;
    }
    if(valueW > capW){
        valueW = capW;
    }

    // Haut + titre : app en gras, id d'une autre teinte
    boxPutTop(valueW + 15);
    size_t avail = valueW + 11;
    size_t limit;
    if(appW + 3 + idW <= avail){
        limit = avail;
    }else{
        limit = avail - 1;
    }
    size_t used = 0;
    boxRowStart();
    boxFg(BOX_TITLE,1);
    used += boxPutClip(entry->app,limit - used);
    boxFg(BOX_FRAME,0);
    used += boxPutClip(bt_sym(" › "," / "),limit - used);
    boxFg(BOX_ID,1);
    used += boxPutClip(entry->id,limit - used);
    if(appW + 3 + idW > avail){
        fputs(bt_sym("…","~"),stdout);
        used++;
    }
    boxPutSpaces(avail - used);
    boxRowEnd();
    boxFicheRule("├","┬","┤",valueW);

    // Password : masqué, ou en clair coupé net toutes les valueW colonnes (jamais tronqué)
    if(show){
        const char* p = "";
        if(entry->pwd != NULL){
            p = entry->pwd;
        }
        int firstLine = 1;
        do{
            if(firstLine){
                boxFicheStart("Password",label[0]);
            }else{
                boxFicheStart("",label[0]);
            }
            boxFg(value[0],0);
            size_t n = boxPutClip(p,valueW);
            p = boxSkipChars(p,n);
            boxPutSpaces(valueW - n);
            boxRowEnd();
            firstLine = 0;
        }while(*p != '\0');
    }else{
        if(valueW >= BOX_HINT_COLS){
            boxFicheLine("Password",label[0],value[0],BOX_HINT,valueW);
        }else{
            boxFicheLine("Password",label[0],value[0],BOX_BULLETS,valueW);
        }
    }

    // Link : coupé net toutes les valueW colonnes (jamais tronqué, pour pouvoir le copier)
    if(entry->link == NULL || entry->link[0] == '\0'){
        boxFicheLine("Link",label[1],value[1],"-",valueW);
    }else{
        const char* link = entry->link;
        int firstLine = 1;
        do{
            if(firstLine){
                boxFicheStart("Link",label[1]);
            }else{
                boxFicheStart("",label[1]);
            }
            boxFg(value[1],0);
            size_t n = boxPutClip(link,valueW);
            link = boxSkipChars(link,n);
            boxPutSpaces(valueW - n);
            boxRowEnd();
            firstLine = 0;
        }while(*link != '\0');
    }

    // Tags : séparés par ", ", à la ligne dès que le suivant ne tient plus (virgule en fin de ligne).
    // Un tag plus large que la colonne est coupé et sa suite passe à la ligne suivante.
    if(entry->tags == NULL || entry->nbOfTags == 0){
        boxFicheLine("Tags",label[2],value[2],"-",valueW);
    }else{
        size_t nbLines = 0;
        size_t t = 0;                                  // tag en cours
        const char* rest = entry->tags[0];             // partie du tag pas encore affichée
        do{
            if(nbLines == 0){
                boxFicheStart("Tags",label[2]);
            }else{
                boxFicheStart("",label[2]);
            }
            boxFg(value[2],0);
            size_t w = 0;
            int cut = 0;
            while(t < entry->nbOfTags){
                size_t tagW = boxCols(rest);
                size_t reserve = 0;
                if(t + 1 < entry->nbOfTags){
                    reserve = 1;        // place pour la virgule si un tag suit
                }
                size_t sep = 2;         // ", " avant le tag
                if(w == 0){
                    sep = 0;            // premier tag de la ligne
                }
                if(w + sep + tagW + reserve > valueW){
                    if(w != 0){
                        break;                                          // ne tient pas : ligne suivante
                    }
                    w += boxPutClip(rest,valueW - reserve);             // seul sur sa ligne et trop large : on le coupe
                    rest = boxSkipChars(rest,valueW - reserve);
                    cut = 1;
                    break;
                }
                if(w != 0){
                    fputs(", ",stdout);
                }
                boxPutClip(rest,tagW);
                w += sep + tagW;
                t++;
                if(t < entry->nbOfTags){
                    rest = entry->tags[t];
                }else{
                    rest = "";
                }
            }
            if(t < entry->nbOfTags && !cut){
                fputc(',',stdout);
                w++;
            }
            boxPutSpaces(valueW - w);
            boxRowEnd();
            nbLines++;
        }while(t < entry->nbOfTags);
    }

    // Note : coupée aux espaces pour tenir dans valueW colonnes (un mot trop long est coupé net)
    const char* note = "";
    if(entry->note != NULL){
        note = entry->note;
    }
    while(boxIsSep(*note)){
        note++;
    }
    if(*note == '\0'){
        boxFicheLine("Note",label[3],value[3],"-",valueW);
    }else{
        int firstLine = 1;
        do{
            if(firstLine){
                boxFicheStart("Note",label[3]);
            }else{
                boxFicheStart("",label[3]);
            }
            boxFg(value[3],0);
            boxPutWrapLine(&note,valueW);
            boxRowEnd();
            firstLine = 0;
        }while(*note != '\0');
    }

    // Dates + bas
    char date[24];
    boxFormatDate(entry->created,1,date,sizeof(date));
    boxFicheLine("Created",label[4],value[4],date,valueW);
    boxFormatDate(entry->updated,1,date,sizeof(date));
    boxFicheLine("Updated",label[5],value[5],date,valueW);
    boxFicheRule("└","┴","┘",valueW);
    return 0;
}

///////////////////////////// Tableaux (plusieurs entrées)

static void boxAddColumn(BoxTable* t,BoxColKind kind,const char* header){
    BoxColumn* c = &t->cols[t->nbOfCols];
    t->nbOfCols++;
    c->kind = kind;
    c->header = header;
    c->w = 0;
    c->minW = 0;
}

static size_t boxTagsCols(const CShieldEntry* e){
    if(e->tags == NULL || e->nbOfTags == 0){
        return 1;                                       // "-"
    }
    size_t w = 2 * (e->nbOfTags - 1);
    for(size_t i=0;i<e->nbOfTags;i++){
        w += boxCols(e->tags[i]);
    }
    return w;
}

// Largeur du texte de la cellule (colonne c, entrée e)
static size_t boxCellCols(const BoxTable* t,const BoxColumn* c,const CShieldEntry* e){
    switch(c->kind){
        case BOX_COL_APP:
            return boxCols(e->app);
        case BOX_COL_ID:
            return boxCols(e->id);
        case BOX_COL_PWD:
            if(t->show){
                return boxCols(e->pwd);
            }
            return BOX_BULLETS_COLS;
        case BOX_COL_LINK:
            if(e->link != NULL && e->link[0] != '\0'){
                return boxCols(e->link);
            }
            return 1;
        case BOX_COL_TAGS:
            return boxTagsCols(e);
        case BOX_COL_UPDATED:
            return 10;
        case BOX_COL_MATCH:
            if(e->matchingSrc != NULL && e->matchingSrc[0] != '\0'){
                return boxCols(e->matchingSrc);
            }
            return 1;
    }
    return 0;
}

// Largeur naturelle de chaque colonne : la plus large de son en-tête et de ses cellules
static void boxMeasure(BoxTable* t){
    for(size_t k=0;k<t->nbOfCols;k++){
        BoxColumn* c = &t->cols[k];
        size_t headerW = boxCols(c->header);
        size_t w = headerW;
        for(size_t i=0;i<t->nbOfEntries;i++){
            size_t cw = boxCellCols(t,c,&t->entries[i]);
            if(cw > w){
                w = cw;
            }
        }
        c->w = w;
        int shrinkable = (c->kind == BOX_COL_APP || c->kind == BOX_COL_ID || c->kind == BOX_COL_LINK || c->kind == BOX_COL_TAGS || c->kind == BOX_COL_MATCH);
        size_t floorW = BOX_MIN_COL;
        boxWiden(&floorW,headerW);          // le plus grand des deux
        if(shrinkable && floorW < w){
            c->minW = floorW;
        }else{
            c->minW = w;
        }
    }
}

// Largeur totale du tableau : texte + 2 marges par colonne + les barres verticales
static size_t boxTableWidth(const BoxTable* t){
    size_t total = t->nbOfCols + 1;
    for(size_t k=0;k<t->nbOfCols;k++){
        total += t->cols[k].w + 2;
    }
    return total;
}

// Réduit, un caractère à la fois, la colonne coupable la plus large. Renvoie 1 si le tableau tient dans maxW.
static int boxShrinkToFit(BoxTable* t,size_t maxW){
    while(boxTableWidth(t) > maxW){
        size_t best = t->nbOfCols;
        for(size_t k=0;k<t->nbOfCols;k++){
            if(t->cols[k].w > t->cols[k].minW && (best == t->nbOfCols || t->cols[k].w > t->cols[best].w)){
                best = k;
            }
        }
        if(best == t->nbOfCols){
            return 0;
        }
        t->cols[best].w--;
    }
    return 1;
}

// Retire la colonne kind du tableau. Renvoie 1 si elle y était, 0 sinon.
static int boxDropColumn(BoxTable* t,BoxColKind kind){
    for(size_t k=0;k<t->nbOfCols;k++){
        if(t->cols[k].kind == kind){
            for(size_t j=k;j+1<t->nbOfCols;j++){
                t->cols[j] = t->cols[j + 1];
            }
            t->nbOfCols--;
            return 1;
        }
    }
    return 0;
}

// Écrit les tags d'une entrée dans w colonnes, tous de la même teinte.
static void boxPutTagsCell(const CShieldEntry* e,size_t w,BoxRgb color){
    boxFg(color,0);
    if(e->tags == NULL || e->nbOfTags == 0){
        boxPutCell("-",w);
        return;
    }
    size_t total = boxTagsCols(e);
    size_t limit;
    if(total <= w){
        limit = w;
    }else if(w > 0){
        limit = w - 1;
    }else{
        limit = 0;
    }
    size_t used = 0;
    for(size_t i=0;i<e->nbOfTags && used < limit;i++){
        if(i > 0){
            used += boxPutClip(", ",limit - used);
            if(used >= limit){
                break;
            }
        }
        used += boxPutClip(e->tags[i],limit - used);
    }
    if(total > w && w > 0){
        fputs(bt_sym("…","~"),stdout);
        used++;
    }
    boxPutSpaces(w - used);
}

static void boxPutRowCell(const BoxTable* t,const BoxColumn* c,const CShieldEntry* e,size_t row){
    BoxRgb color = boxRowTint(c->tint,row);
    char date[24];
    switch(c->kind){
        case BOX_COL_APP:
            boxFg(color,0);
            boxPutCell(e->app,c->w);
            break;
        case BOX_COL_ID:
            boxFg(color,0);
            boxPutCell(e->id,c->w);
            break;
        case BOX_COL_PWD:
            boxFg(color,0);
            if(t->show){
                boxPutCell(e->pwd,c->w);
            }else{
                boxPutCell(BOX_BULLETS,c->w);
            }
            break;
        case BOX_COL_LINK:
            boxFg(color,0);
            if(e->link != NULL && e->link[0] != '\0'){
                boxPutCell(e->link,c->w);
            }else{
                boxPutCell("-",c->w);
            }
            break;
        case BOX_COL_TAGS:
            boxPutTagsCell(e,c->w,color);
            break;
        case BOX_COL_UPDATED:
            boxFormatDate(e->updated,0,date,sizeof(date));
            boxFg(color,0);
            boxPutCell(date,c->w);
            break;
        case BOX_COL_MATCH:
            boxFg(color,0);
            if(e->matchingSrc != NULL && e->matchingSrc[0] != '\0'){
                boxPutCell(e->matchingSrc,c->w);
            }else{
                boxPutCell("-",c->w);
            }
            break;
    }
}

// Ligne horizontale avec les jonctions des colonnes : ├──┬──┤, ├──┼──┤ ou └──┴──┘
static void boxTableRule(const BoxTable* t,const char* left,const char* mid,const char* right){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym(left,"+"),stdout);
    for(size_t k=0;k<t->nbOfCols;k++){
        boxPutRepeat(bt_sym("─","-"),t->cols[k].w + 2);
        if(k + 1 < t->nbOfCols){
            fputs(bt_sym(mid,"+"),stdout);
        }else{
            fputs(bt_sym(right,"+"),stdout);
        }
    }
    boxReset();
    fputc('\n',stdout);
}

// En-têtes : la teinte de la colonne éclaircie, en gras. rightCol = colonne alignée à droite (-1 si aucune)
static void boxPutHeaderRow(const BoxTable* t,int rightCol){
    boxFg(BOX_FRAME,0);
    fputs(bt_sym("│","|"),stdout);
    for(size_t k=0;k<t->nbOfCols;k++){
        fputc(' ',stdout);
        boxFg(boxLighten(t->cols[k].tint,40),1);
        if((int)k == rightCol){
            boxPutRight(t->cols[k].header,t->cols[k].w);
        }else{
            boxPutCell(t->cols[k].header,t->cols[k].w);
        }
        fputc(' ',stdout);
        boxFg(BOX_FRAME,0);
        fputs(bt_sym("│","|"),stdout);
    }
    boxReset();
    fputc('\n',stdout);
}

// Dégradé de start à end réparti sur les colonnes
static void boxSetGradient(BoxTable* t,BoxRgb start,BoxRgb end){
    for(size_t k=0;k<t->nbOfCols;k++){
        t->cols[k].tint = boxMix(start,end,k,t->nbOfCols);
    }
}

// Place pour le titre (titleCols colonnes) : si le titre est plus large que le tableau, la dernière colonne est élargie
// tant que le tableau tient dans maxW. Renvoie la largeur disponible pour le titre.
static size_t boxFitTitle(BoxTable* t,size_t titleCols,size_t maxW){
    size_t avail = boxTableWidth(t) - 4;
    if(titleCols > avail && boxTableWidth(t) + (titleCols - avail) <= maxW){
        t->cols[t->nbOfCols - 1].w += titleCols - avail;
        avail = titleCols;
    }
    return avail;
}

// Haut, titre et en-têtes d'un tableau. rightCol : colonne alignée à droite (-1 si aucune)
static void boxPutTableHead(BoxTable* t,const char* head,const char* tail,size_t avail,int rightCol){
    boxPutTop(boxTableWidth(t));
    boxPutTitleRow(head,tail,avail);
    boxTableRule(t,"├","┬","┤");
    boxPutHeaderRow(t,rightCol);
    boxTableRule(t,"├","┼","┤");
}

static void boxPrintTable(BoxTable* t){
    // La colonne Link n'est là que si au moins une entrée a un lien
    int hasLink = 0;
    for(size_t i=0;i<t->nbOfEntries;i++){
        if(t->entries[i].link != NULL && t->entries[i].link[0] != '\0'){
            hasLink = 1;
        }
    }
    if(!hasLink){
        boxDropColumn(t,BOX_COL_LINK);
    }

    boxMeasure(t);
    size_t maxW = boxMaxWidth();
    if(!boxShrinkToFit(t,maxW) && !t->show){
        // Toujours trop large : sans mot de passe en clair, la colonne Password ne sert à rien, on la retire
        if(boxDropColumn(t,BOX_COL_PWD)){
            boxShrinkToFit(t,maxW);
        }
    }
    // Encore trop large : on retire aussi le lien (il reste visible dans la fiche de l'entrée)
    if(boxTableWidth(t) > maxW && boxDropColumn(t,BOX_COL_LINK)){
        boxMeasure(t);
        boxShrinkToFit(t,maxW);
    }
    size_t avail = boxFitTitle(t,boxCols(t->head) + boxCols(t->tail),maxW);
    boxSetGradient(t,t->gradStart,t->gradEnd);
    boxPutTableHead(t,t->head,t->tail,avail,-1);

    // Lignes
    for(size_t i=0;i<t->nbOfEntries;i++){
        boxFg(BOX_FRAME,0);
        fputs(bt_sym("│","|"),stdout);
        for(size_t k=0;k<t->nbOfCols;k++){
            fputc(' ',stdout);
            boxPutRowCell(t,&t->cols[k],&t->entries[i],i);
            fputc(' ',stdout);
            boxFg(BOX_FRAME,0);
            fputs(bt_sym("│","|"),stdout);
        }
        boxReset();
        fputc('\n',stdout);
    }
    boxTableRule(t,"└","┴","┘");
}

// one si n vaut 1, many sinon ("1 entry", "3 entries")
static const char* boxPlural(unsigned long long n,const char* one,const char* many){
    if(n == 1){
        return one;
    }
    return many;
}

// " - 3 entries" / " - 1 entry"
static void boxSetCount(BoxTable* t){
    snprintf(t->tail,sizeof(t->tail)," - %llu %s",(unsigned long long)t->nbOfEntries,boxPlural(t->nbOfEntries,"entry","entries"));
}

// prefix + termes séparés par " AND " ou " OR " ("Tags: gaming AND perso")
static void boxJoinTerms(char* out,size_t outSize,const char* prefix,char** terms,size_t n,char op){
    int r = snprintf(out,outSize,"%s",prefix);
    size_t len = 0;
    if(r > 0){
        len = (size_t)r;
    }
    for(size_t i=0;i<n;i++){
        if(len >= outSize){
            break;
        }
        const char* sep = "";
        if(i > 0 && op == '&'){
            sep = " AND ";
        }else if(i > 0){
            sep = " OR ";
        }
        const char* term = "";
        if(terms[i] != NULL){
            term = terms[i];
        }
        r = snprintf(out + len,outSize - len,"%s%s",sep,term);
        if(r < 0){
            break;
        }
        len += (size_t)r;
    }
}

int bt_boxMultiEntry(const CShieldEntry* entries,size_t nbOfEntries,int show){
    if(entries == NULL && nbOfEntries > 0){
        LOG_ERROR("Corrupted pointer (entries == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfEntries == 0){
        print_INF("No entry");
        return 0;
    }

    BoxTable t = {0};
    t.entries = entries;
    t.nbOfEntries = nbOfEntries;
    t.show = (show != 0);
    boxAddColumn(&t,BOX_COL_ID,"ID");
    boxAddColumn(&t,BOX_COL_PWD,"Password");
    boxAddColumn(&t,BOX_COL_LINK,"Link");
    boxAddColumn(&t,BOX_COL_TAGS,"Tags");
    boxAddColumn(&t,BOX_COL_UPDATED,"Updated");
    if(entries[0].app != NULL){
        snprintf(t.head,sizeof(t.head),"%s",entries[0].app);
    }else{
        t.head[0] = '\0';
    }
    boxSetCount(&t);
    t.gradStart = (BoxRgb){100,215,215};     // turquoise
    t.gradEnd = (BoxRgb){150,130,240};       // indigo
    boxPrintTable(&t);
    return 0;
}

int bt_boxTagsMatching(const CShieldEntry* entries,size_t nbOfEntries,int show,char** tags,size_t nbOfTags,char logicalOperator){
    if((entries == NULL && nbOfEntries > 0) || tags == NULL || nbOfTags == 0){
        LOG_ERROR("Corrupted pointer or no tag (entries == NULL, tags == NULL or nbOfTags == 0)");
        return 1;
    }
    initConsole();

    BoxTable t = {0};
    boxJoinTerms(t.head,sizeof(t.head),"Tags: ",tags,nbOfTags,logicalOperator);
    if(nbOfEntries == 0){
        boxJoinTerms(t.head,sizeof(t.head),"",tags,nbOfTags,logicalOperator);
        print_INF("No match for tags \"%s\"",t.head);
        return 0;
    }
    t.entries = entries;
    t.nbOfEntries = nbOfEntries;
    t.show = (show != 0);
    boxAddColumn(&t,BOX_COL_APP,"App");
    boxAddColumn(&t,BOX_COL_ID,"ID");
    boxAddColumn(&t,BOX_COL_PWD,"Password");
    boxAddColumn(&t,BOX_COL_LINK,"Link");
    boxAddColumn(&t,BOX_COL_TAGS,"Tags");
    boxAddColumn(&t,BOX_COL_UPDATED,"Updated");
    boxSetCount(&t);
    t.gradStart = (BoxRgb){110,225,150};     // menthe
    t.gradEnd = (BoxRgb){215,230,110};       // citron
    boxPrintTable(&t);
    return 0;
}

int bt_boxWordMatching(const CShieldEntry* entries,size_t nbOfEntries,int show,char** words,size_t nbOfWords,char logicalOperator){
    if((entries == NULL && nbOfEntries > 0) || words == NULL || nbOfWords == 0){
        LOG_ERROR("Corrupted pointer or no word (entries == NULL, words == NULL or nbOfWords == 0)");
        return 1;
    }
    initConsole();

    BoxTable t = {0};
    boxJoinTerms(t.head,sizeof(t.head),"Search: ",words,nbOfWords,logicalOperator);
    if(nbOfEntries == 0){
        boxJoinTerms(t.head,sizeof(t.head),"",words,nbOfWords,logicalOperator);
        print_INF("No match for \"%s\"",t.head);
        return 0;
    }
    t.entries = entries;
    t.nbOfEntries = nbOfEntries;
    t.show = (show != 0);
    boxAddColumn(&t,BOX_COL_APP,"App");
    boxAddColumn(&t,BOX_COL_ID,"ID");
    boxAddColumn(&t,BOX_COL_PWD,"Password");
    boxAddColumn(&t,BOX_COL_LINK,"Link");
    boxAddColumn(&t,BOX_COL_TAGS,"Tags");
    boxAddColumn(&t,BOX_COL_UPDATED,"Updated");
    boxAddColumn(&t,BOX_COL_MATCH,"Match");
    boxSetCount(&t);
    t.gradStart = (BoxRgb){170,140,255};     // violet
    t.gradEnd = (BoxRgb){240,125,200};       // magenta
    boxPrintTable(&t);
    return 0;
}

///////////////////////////// Liste des vaults (CShield vaults)

#define BOX_VAULT_BAR_COLS  20     // largeur voulue de la barre de comparaison
#define BOX_VAULT_BAR_MIN   4
#define BOX_VAULT_NAME_MIN  6

// 512 -> "512 B", 1536 -> "1.5 KB", 3145728 -> "3.0 MB"
static void boxFormatSize(size_t bytes,char* out,size_t outSize){
    const char* units[] = {"B","KB","MB","GB"};
    double v = (double)bytes;
    size_t u = 0;
    while(v >= 1023.95 && u < 3){
        v /= 1024.0;
        u++;
    }
    if(u == 0){
        snprintf(out,outSize,"%llu B",(unsigned long long)bytes);
    }else{
        snprintf(out,outSize,"%.1f %s",v,units[u]);
    }
}

// Barre de w cases remplie à eighths/8 de case : cases pleines (█), une case partielle (▏ à ▉), le reste en plus sombre (░)
static void boxPutBar(size_t eighths,size_t w,BoxRgb color){
    const char* partial[] = {"▏","▎","▍","▌","▋","▊","▉"};
    size_t full = eighths / 8;
    size_t rest = eighths % 8;
    if(!bt_isFancy()){
        // Pas de case partielle en ASCII : arrondi en dessous, au moins une case pour un vault non vide
        if(full == 0 && rest > 0){
            full = 1;
        }
        rest = 0;
    }
    boxFg(color,0);
    boxPutRepeat(bt_sym("█","#"),full);
    if(rest > 0){
        fputs(partial[rest - 1],stdout);
    }
    size_t partialCell = 0;     // la case partielle déjà affichée
    if(rest > 0){
        partialCell = 1;
    }
    boxFg(boxScale(color,40),0);
    boxPutRepeat(bt_sym("░","."),w - full - partialCell);
}

int bt_boxVaults(char** names,const size_t* sizes,size_t nbOfVaults){
    if((names == NULL || sizes == NULL) && nbOfVaults > 0){
        LOG_ERROR("Corrupted pointer (names == NULL or sizes == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfVaults == 0){
        print_INF("No vault");
        return 0;
    }

    // Mesures : nom le plus large, taille la plus large, plus gros vault (= barre pleine) et total
    char text[32];
    size_t nameW = boxCols("Vault");
    size_t sizeW = boxCols("Size");
    size_t biggest = 0;
    size_t total = 0;
    for(size_t i=0;i<nbOfVaults;i++){
        boxWiden(&nameW,boxCols(names[i]));
        boxFormatSize(sizes[i],text,sizeof(text));
        boxWiden(&sizeW,boxCols(text));
        boxWiden(&biggest,sizes[i]);
        total += sizes[i];
    }

    // Largeur totale = largeurs + 2 marges par colonne + les barres verticales (10 avec 3 colonnes, 7 avec 2)
    size_t barW = BOX_VAULT_BAR_COLS;
    size_t maxW = boxMaxWidth();
    while(nameW + sizeW + barW + 10 > maxW){
        if(nameW > BOX_VAULT_NAME_MIN && nameW >= barW){
            nameW--;
        }else if(barW > BOX_VAULT_BAR_MIN){
            barW--;
        }else if(nameW > BOX_VAULT_NAME_MIN){
            nameW--;
        }else{
            break;
        }
    }
    size_t nbCols = 3;
    if(nameW + sizeW + barW + 10 > maxW){
        // Toujours trop large : on retire la barre et on garde Vault et Size
        nbCols = 2;
        while(nameW + sizeW + 7 > maxW && nameW > 3){
            nameW--;
        }
    }

    BoxTable t = {0};
    t.nbOfCols = nbCols;
    t.cols[0].header = "Vault";
    t.cols[0].w = nameW;
    t.cols[1].header = "Size";
    t.cols[1].w = sizeW;
    t.cols[2].header = "Compare";
    t.cols[2].w = barW;
    boxSetGradient(&t,(BoxRgb){250,135,125},(BoxRgb){235,200,105});     // corail -> or

    // Titre : « Vaults » en gras, le reste (nombre et poids total) plus discret. Size aligné à droite comme ses valeurs.
    char tail[96];
    boxFormatSize(total,text,sizeof(text));
    snprintf(tail,sizeof(tail)," - %llu %s - %s",(unsigned long long)nbOfVaults,boxPlural(nbOfVaults,"vault","vaults"),text);
    size_t avail = boxFitTitle(&t,boxCols("Vaults") + boxCols(tail),maxW);
    boxPutTableHead(&t,"Vaults",tail,avail,1);

    // Lignes : une sur deux légèrement plus sombre. La barre est proportionnelle au plus gros vault.
    for(size_t i=0;i<nbOfVaults;i++){
        boxRowStart();
        boxFg(boxRowTint(t.cols[0].tint,i),0);
        boxPutCell(names[i],t.cols[0].w);
        boxRowSep();
        boxFg(boxRowTint(t.cols[1].tint,i),0);
        boxFormatSize(sizes[i],text,sizeof(text));
        boxPutRight(text,t.cols[1].w);
        if(nbCols == 3){
            size_t eighths = 0;
            if(biggest > 0){
                eighths = (size_t)((double)sizes[i] / (double)biggest * (double)(t.cols[2].w * 8) + 0.5);
                if(eighths == 0 && sizes[i] > 0){
                    eighths = 1;
                }
                if(eighths > t.cols[2].w * 8){
                    eighths = t.cols[2].w * 8;
                }
            }
            boxRowSep();
            boxPutBar(eighths,t.cols[2].w,boxRowTint(t.cols[2].tint,i));
        }
        boxRowEnd();
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}

///////////////////////////// Sauvegardes d'un vault (cshield backups)

int bt_boxBackups(const char* vault,char** names,const size_t* sizes,size_t nbOfBackups){
    if(vault == NULL || ((names == NULL || sizes == NULL) && nbOfBackups > 0)){
        LOG_ERROR("Corrupted pointer (vault == NULL or names == NULL or sizes == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfBackups == 0){
        print_INF("No backup of '%s'",vault);
        return 0;
    }

    char text[32];
    size_t sizeW = boxCols("Size");
    size_t total = 0;
    for(size_t i=0;i<nbOfBackups;i++){
        boxFormatSize(sizes[i],text,sizeof(text));
        boxWiden(&sizeW,boxCols(text));
        total += sizes[i];
    }

    BoxTable t = {0};
    t.nbOfCols = 3;
    t.cols[0].header = "Date";
    t.cols[0].w = 10;           // "2026-12-30"
    t.cols[1].header = "Age";
    t.cols[1].w = 9;            // "9999 days"
    t.cols[2].header = "Size";
    t.cols[2].w = sizeW;
    boxSetGradient(&t,(BoxRgb){95,195,235},(BoxRgb){165,160,245});      // bleu ciel -> lavande

    char tail[96];
    boxFormatSize(total,text,sizeof(text));
    snprintf(tail,sizeof(tail)," - %llu %s - %s",(unsigned long long)nbOfBackups,boxPlural(nbOfBackups,"backup","backups"),text);
    size_t avail = boxFitTitle(&t,boxCols(vault) + boxCols(tail),boxMaxWidth());
    boxPutTableHead(&t,vault,tail,avail,2);

    // Les noms des sauvegardes sont en date locale : aujourd'hui aussi
    char today[11] = "";
    time_t now = time(NULL);
    struct tm* local = localtime(&now);
    if(local != NULL){
        strftime(today,sizeof(today),"%Y-%m-%d",local);
    }

    for(size_t i=0;i<nbOfBackups;i++){
        boxRowStart();
        boxFg(boxRowTint(t.cols[0].tint,i),0);
        snprintf(text,sizeof(text),"%.10s",names[i]);       // sans ".cshield"
        boxPutCell(text,t.cols[0].w);

        long age = boxDayNumber(today) - boxDayNumber(names[i]);
        if(boxDayNumber(names[i]) < 0 || age < 0){
            snprintf(text,sizeof(text),"-");                // date impossible ou dans le futur
        }else if(age == 0){
            snprintf(text,sizeof(text),"today");
        }else{
            snprintf(text,sizeof(text),"%ld %s",age,boxPlural((unsigned long long)age,"day","days"));
        }
        boxRowSep();
        boxFg(boxRowTint(t.cols[1].tint,i),0);
        boxPutCell(text,t.cols[1].w);

        boxRowSep();
        boxFg(boxRowTint(t.cols[2].tint,i),0);
        boxFormatSize(sizes[i],text,sizeof(text));
        boxPutRight(text,t.cols[2].w);
        boxRowEnd();
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}

///////////////////////////// Liste des apps (bt_boxApps) et historique des mots de passe (bt_boxPwdHistory)

int bt_boxApps(const CShieldAppInfo* apps,size_t nbOfApps){
    if(apps == NULL && nbOfApps > 0){
        LOG_ERROR("Corrupted pointer (apps == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfApps == 0){
        print_INF("No app");
        return 0;
    }

    // Les ID d'une app sont mesurés et écrits comme les tags d'une entrée (séparés par ", ", coupés avec « … »)
    char text[32];
    char date[24];
    size_t totalEntries = 0;
    BoxTable t = {0};
    t.nbOfCols = 4;
    t.cols[0].header = "App";
    t.cols[1].header = "Entries";
    t.cols[2].header = "IDs";
    t.cols[3].header = "Updated";
    for(size_t k=0;k<4;k++){
        t.cols[k].w = boxCols(t.cols[k].header);
    }
    t.cols[3].w = 10;                        // "2026-11-10"
    for(size_t i=0;i<nbOfApps;i++){
        CShieldEntry ids = {0};
        ids.tags = apps[i].ids;
        ids.nbOfTags = apps[i].nbOfEntries;

        boxWiden(&t.cols[0].w,boxCols(apps[i].app));
        snprintf(text,sizeof(text),"%llu",(unsigned long long)apps[i].nbOfEntries);
        boxWiden(&t.cols[1].w,boxCols(text));
        boxWiden(&t.cols[2].w,boxTagsCols(&ids));
        totalEntries += apps[i].nbOfEntries;
    }
    for(size_t k=0;k<4;k++){
        size_t floorW = BOX_MIN_COL;
        boxWiden(&floorW,boxCols(t.cols[k].header));    // le plus grand des deux
        int shrinkable = (k == 0 || k == 2);
        if(shrinkable && floorW < t.cols[k].w){
            t.cols[k].minW = floorW;
        }else{
            t.cols[k].minW = t.cols[k].w;
        }
    }

    size_t maxW = boxMaxWidth();
    size_t appNaturalW = t.cols[0].w;
    int withIds = 1;
    if(!boxShrinkToFit(&t,maxW)){
        // Toujours trop large : on retire la colonne IDs (et les apps retrouvent leur largeur avant de rétrécir de nouveau)
        t.cols[2] = t.cols[3];
        t.nbOfCols = 3;
        t.cols[0].w = appNaturalW;
        withIds = 0;
        boxShrinkToFit(&t,maxW);
    }

    boxSetGradient(&t,(BoxRgb){70,200,110},(BoxRgb){90,205,175});       // émeraude -> vert d'eau

    char tail[96];
    snprintf(tail,sizeof(tail)," - %llu %s - %llu %s",(unsigned long long)nbOfApps,boxPlural(nbOfApps,"app","apps"),
             (unsigned long long)totalEntries,boxPlural(totalEntries,"entry","entries"));
    size_t avail = boxFitTitle(&t,boxCols("Apps") + boxCols(tail),maxW);
    boxPutTableHead(&t,"Apps",tail,avail,1);

    // Lignes : une sur deux légèrement plus sombre. Une app vide affiche 0, « - » et « - ».
    for(size_t i=0;i<nbOfApps;i++){
        boxRowStart();
        boxFg(boxRowTint(t.cols[0].tint,i),0);
        boxPutCell(apps[i].app,t.cols[0].w);
        boxRowSep();
        boxFg(boxRowTint(t.cols[1].tint,i),0);
        snprintf(text,sizeof(text),"%llu",(unsigned long long)apps[i].nbOfEntries);
        boxPutRight(text,t.cols[1].w);
        boxRowSep();
        size_t last = 2;
        if(withIds){
            CShieldEntry ids = {0};
            ids.tags = apps[i].ids;
            ids.nbOfTags = apps[i].nbOfEntries;
            boxPutTagsCell(&ids,t.cols[2].w,boxRowTint(t.cols[2].tint,i));
            boxRowSep();
            last = 3;
        }
        boxFormatDate(apps[i].updated,0,date,sizeof(date));
        boxFg(boxRowTint(t.cols[last].tint,i),0);
        boxPutCell(date,t.cols[last].w);
        boxRowEnd();
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}

// Journal des actions : colonnes symbole, Date, Vault et Action. actions : du plus récent au plus ancien (applyFilterActionLog).
int bt_boxActionLog(const CShieldLogAction* actions,size_t nbOfActions,size_t total){
    if(actions == NULL && nbOfActions > 0){
        LOG_ERROR("Corrupted pointer (actions == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfActions == 0){
        print_INF("No action");
        return 0;
    }

    // Sans fancy : une ligne par action, comme dans le fichier
    if(!bt_isFancy()){
        printf("Action log - %llu of %llu actions\n",(unsigned long long)nbOfActions,(unsigned long long)total);
        for(size_t i=0;i<nbOfActions;i++){
            printf("[%c] %s \"%s\" %s\n",actions[i].symbol,actions[i].date,actions[i].vault,actions[i].action);
        }
        return 0;
    }

    BoxTable t = {0};
    t.nbOfCols = 4;
    t.cols[0].header = "";
    t.cols[1].header = "Date";
    t.cols[2].header = "Vault";
    t.cols[3].header = "Action";
    t.cols[0].w = 1;                         // le symbole
    t.cols[1].w = BOX_DATE_COLS;             // "2026-12-05 14:00:00"
    t.cols[2].w = boxCols(t.cols[2].header);
    t.cols[3].w = boxCols(t.cols[3].header);
    for(size_t i=0;i<nbOfActions;i++){
        boxWiden(&t.cols[2].w,boxCols(actions[i].vault));
        boxWiden(&t.cols[3].w,boxCols(actions[i].action));
    }
    // Seuls Vault et Action peuvent être réduits (leur texte continue alors à la ligne)
    for(size_t k=0;k<4;k++){
        t.cols[k].minW = t.cols[k].w;
    }
    for(size_t k=2;k<4;k++){
        t.cols[k].minW = BOX_MIN_COL;           // le plus petit des deux
        if(t.cols[k].w < BOX_MIN_COL){
            t.cols[k].minW = t.cols[k].w;
        }
    }
    size_t maxW = boxMaxWidth();
    boxShrinkToFit(&t,maxW);

    // Texte neutre : seul le symbole est en couleur. Date plus discrète, Vault et Action en gris clair.
    t.cols[0].tint = BOX_SUBTITLE;
    t.cols[1].tint = BOX_SUBTITLE;
    t.cols[2].tint = (BoxRgb){225,228,236};
    t.cols[3].tint = (BoxRgb){225,228,236};

    char tail[96];
    if(nbOfActions == total){
        snprintf(tail,sizeof(tail)," - %llu %s",(unsigned long long)total,boxPlural(total,"action","actions"));
    }else{
        snprintf(tail,sizeof(tail)," - %llu of %llu actions",(unsigned long long)nbOfActions,(unsigned long long)total);
    }
    size_t avail = boxFitTitle(&t,boxCols("Action log") + boxCols(tail),maxW);
    boxPutTableHead(&t,"Action log",tail,avail,-1);

    // Lignes : une sur deux légèrement plus sombre. Le symbole a sa propre couleur selon le type d'action.
    for(size_t i=0;i<nbOfActions;i++){
        BoxRgb symColor = {170,176,190};                     // inconnu : gris
        char c = actions[i].symbol;
        if(c == '+' || c == 'v'){
            symColor = (BoxRgb){90,210,120};                 // ajout, création : vert
        }else if(c == '-' || c == 'x' || c == '@'){
            symColor = (BoxRgb){240,95,95};                  // suppression, mauvais mot de passe : rouge
        }else if(c == '*' || c == '!'){
            symColor = (BoxRgb){245,175,80};                 // modification : orange
        }else if(c == '>' || c == '<' || c == '~' || c == '='){
            symColor = (BoxRgb){110,180,245};                // decrypt, encrypt, rename, copy : bleu
        }
        char sym[2] = {c,'\0'};

        // Vault et Action trop longs continuent sur les lignes suivantes de la même case (symbole et date vides)
        const char* vault = "";
        if(actions[i].vault != NULL){
            vault = actions[i].vault;
        }
        const char* action = "";
        if(actions[i].action != NULL){
            action = actions[i].action;
        }
        int first = 1;
        do{
            boxRowStart();
            boxFg(symColor,1);
            if(first){
                boxPutCell(sym,t.cols[0].w);
            }else{
                boxPutCell("",t.cols[0].w);
            }
            boxRowSep();
            boxFg(boxRowTint(t.cols[1].tint,i),0);
            if(first){
                boxPutCell(actions[i].date,t.cols[1].w);
            }else{
                boxPutCell("",t.cols[1].w);
            }
            boxRowSep();
            boxFg(boxRowTint(t.cols[2].tint,i),1);
            boxPutWrapLine(&vault,t.cols[2].w);
            boxRowSep();
            boxFg(boxRowTint(t.cols[3].tint,i),0);
            boxPutWrapLine(&action,t.cols[3].w);
            boxRowEnd();
            first = 0;
        }while(*vault != '\0' || *action != '\0');
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}

// Where sans le dossier : "include/common/bt_vault.c:316 eraseVault()" -> "bt_vault.c:316 eraseVault()" ("" si where est NULL)
static const char* boxShortWhere(const char* where){
    if(where == NULL){
        return "";
    }
    const char* start = where;
    for(const char* p = where;*p != '\0' && *p != ' ';p++){
        if(*p == '/' || *p == '\\'){
            start = p + 1;
        }
    }
    return start;
}

// Journal des erreurs : colonnes Date, Where et Reason. errors : du plus récent au plus ancien (applyFilterErrorLog).
int bt_boxErrorLog(const CShieldLogError* errors,size_t nbOfErrors,size_t total){
    if(errors == NULL && nbOfErrors > 0){
        LOG_ERROR("Corrupted pointer (errors == NULL)");
        return 1;
    }
    initConsole();
    if(nbOfErrors == 0){
        print_INF("No error");
        return 0;
    }

    // Sans fancy : une ligne par erreur, comme dans le fichier
    if(!bt_isFancy()){
        printf("Error log - %llu of %llu errors\n",(unsigned long long)nbOfErrors,(unsigned long long)total);
        for(size_t i=0;i<nbOfErrors;i++){
            printf("[%s] %s - %s\n",errors[i].date,errors[i].where,errors[i].reason);
        }
        return 0;
    }

    BoxTable t = {0};
    t.nbOfCols = 3;
    t.cols[0].header = "Date";
    t.cols[1].header = "Where";
    t.cols[2].header = "Reason";
    t.cols[0].w = BOX_DATE_COLS;
    t.cols[1].w = boxCols(t.cols[1].header);
    t.cols[2].w = boxCols(t.cols[2].header);
    for(size_t i=0;i<nbOfErrors;i++){
        boxWiden(&t.cols[1].w,boxCols(boxShortWhere(errors[i].where)));
        boxWiden(&t.cols[2].w,boxCols(errors[i].reason));
    }
    // Seuls Where et Reason peuvent être réduits (leur texte continue alors à la ligne)
    t.cols[0].minW = t.cols[0].w;
    for(size_t k=1;k<3;k++){
        t.cols[k].minW = BOX_MIN_COL;           // le plus petit des deux
        if(t.cols[k].w < BOX_MIN_COL){
            t.cols[k].minW = t.cols[k].w;
        }
    }
    size_t maxW = boxMaxWidth();
    boxShrinkToFit(&t,maxW);

    boxSetGradient(&t,(BoxRgb){240,110,110},(BoxRgb){245,160,120});     // rouge -> saumon

    char tail[96];
    if(nbOfErrors == total){
        snprintf(tail,sizeof(tail)," - %llu %s",(unsigned long long)total,boxPlural(total,"error","errors"));
    }else{
        snprintf(tail,sizeof(tail)," - %llu of %llu errors",(unsigned long long)nbOfErrors,(unsigned long long)total);
    }
    size_t avail = boxFitTitle(&t,boxCols("Error log") + boxCols(tail),maxW);
    boxPutTableHead(&t,"Error log",tail,avail,-1);

    for(size_t i=0;i<nbOfErrors;i++){
        // Where et Reason trop longs continuent sur les lignes suivantes de la même case (date vide)
        const char* where = boxShortWhere(errors[i].where);
        const char* reason = "";
        if(errors[i].reason != NULL){
            reason = errors[i].reason;
        }
        int first = 1;
        do{
            boxRowStart();
            boxFg(boxRowTint(t.cols[0].tint,i),0);
            if(first){
                boxPutCell(errors[i].date,t.cols[0].w);
            }else{
                boxPutCell("",t.cols[0].w);
            }
            boxRowSep();
            boxFg(boxRowTint(t.cols[1].tint,i),0);
            boxPutWrapLine(&where,t.cols[1].w);
            boxRowSep();
            boxFg(boxRowTint(t.cols[2].tint,i),1);
            boxPutWrapLine(&reason,t.cols[2].w);
            boxRowEnd();
            first = 0;
        }while(*where != '\0' || *reason != '\0');
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}

// Numéro du jour (depuis le 1970-01-01) de "AAAA-MM-JJ..." ou -1 si la date est invalide
static long boxDayNumber(const char* iso){
    int y;
    int m;
    int d;
    if(iso == NULL || sscanf(iso,"%d-%d-%d",&y,&m,&d) != 3){
        return -1;
    }
    if(y < 1970 || m < 1 || m > 12 || d < 1 || d > 31){
        return -1;
    }
    if(m <= 2){
        y--;
    }
    long era = y / 400;
    long yoe = y - era * 400;
    long monthShift = 9;        // l'année commence en mars : janvier et février sont les mois 10 et 11
    if(m > 2){
        monthShift = -3;
    }
    long doy = (153 * (m + monthShift) + 2) / 5 + d - 1;
    long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

// L'historique d'une entrée a nbOfOldPassword + 1 lignes : la ligne 0 est le mot de passe actuel (entry->pwd),
// la ligne i >= 1 est entry->password_history[i - 1].
static const char* boxHistPwd(const CShieldEntry* e,size_t row){
    if(row == 0){
        return e->pwd;
    }
    return e->password_history[row - 1];
}

// Date à laquelle le mot de passe de la ligne row a été défini. password_history_dates[row] est la date où password_history[row] (la ligne
// row + 1, plus ancienne) a été remplacé, donc celle où la ligne row a été définie. Le plus ancien n'a jamais été remplacé
// par rien : il date de la création de l'entrée.
static const char* boxHistSetOn(const CShieldEntry* e,size_t row){
    if(row < e->nbOfOldPassword){
        return e->password_history_dates[row];
    }
    return e->created;
}

// Durée d'usage du mot de passe de la ligne row : « current » pour le plus récent, sinon l'écart avec le suivant plus récent
static void boxUsedFor(const CShieldEntry* e,size_t i,char* out,size_t outSize){
    if(i == 0){
        snprintf(out,outSize,"current");
        return;
    }
    // Jours comptés sur les dates locales, comme celles affichées dans « Set on »
    char date[24];
    boxFormatDate(boxHistSetOn(e,i - 1),0,date,sizeof(date));
    long newer = boxDayNumber(date);
    boxFormatDate(boxHistSetOn(e,i),0,date,sizeof(date));
    long older = boxDayNumber(date);
    if(newer < 0 || older < 0 || newer < older){
        snprintf(out,outSize,"-");
    }else if(newer == older){
        snprintf(out,outSize,"< 1 day");
    }else if(newer - older == 1){
        snprintf(out,outSize,"1 day");
    }else{
        snprintf(out,outSize,"%ld days",newer - older);
    }
}

int bt_boxPwdHistory(const CShieldEntry* entry,int show){
    if(entry == NULL || (entry->nbOfOldPassword > 0 && (entry->password_history == NULL || entry->password_history_dates == NULL))){
        LOG_ERROR("Corrupted pointer (entry == NULL or password_history == NULL or password_history_dates == NULL)");
        return 1;
    }
    initConsole();
    if(bt_strlen(entry->pwd) == 0 && entry->nbOfOldPassword == 0){
        print_INF("No password history");
        return 0;
    }
    size_t nbOfPasswords = entry->nbOfOldPassword + 1;     // le mot de passe actuel + les anciens
    show = (show != 0);

    char text[32];
    char date[24];
    BoxTable t = {0};
    t.nbOfCols = 5;
    t.cols[0].header = "";
    t.cols[1].header = "Set on";
    t.cols[2].header = "Used for";
    t.cols[3].header = "Length";
    t.cols[4].header = "Password";
    for(size_t k=0;k<5;k++){
        t.cols[k].w = boxCols(t.cols[k].header);
    }
    t.cols[0].w = 1;                         // le marqueur ● du mot de passe actuel
    t.cols[1].w = BOX_DATE_COLS;
    for(size_t i=0;i<nbOfPasswords;i++){
        boxUsedFor(entry,i,text,sizeof(text));
        boxWiden(&t.cols[2].w,boxCols(text));
        snprintf(text,sizeof(text),"%llu",(unsigned long long)boxCols(boxHistPwd(entry,i)));
        boxWiden(&t.cols[3].w,boxCols(text));
        if(show){
            boxWiden(&t.cols[4].w,boxCols(boxHistPwd(entry,i)));
        }else{
            boxWiden(&t.cols[4].w,BOX_BULLETS_COLS);
        }
    }
    for(size_t k=0;k<5;k++){
        t.cols[k].minW = t.cols[k].w;
    }

    // Trop large avec les mots de passe masqués : la colonne Password ne sert à rien, on la retire
    size_t maxW = boxMaxWidth();
    int withPwd = 1;
    if(!show && boxTableWidth(&t) > maxW){
        t.nbOfCols = 4;
        withPwd = 0;
    }

    // Dégradé vertical : bleu ciel pour le plus récent, ardoise pour le plus ancien
    BoxRgb gradStart = {140,200,255};        // bleu ciel
    BoxRgb gradEnd = {105,120,150};          // ardoise
    for(size_t k=0;k<t.nbOfCols;k++){
        t.cols[k].tint = gradStart;
    }

    char head[512];
    const char* app = "";
    if(entry->app != NULL){
        app = entry->app;
    }
    const char* id = "";
    if(entry->id != NULL){
        id = entry->id;
    }
    snprintf(head,sizeof(head),"%s%s%s",app,bt_sym(" › "," / "),id);
    char tail[64];
    snprintf(tail,sizeof(tail)," - history - %llu %s",(unsigned long long)nbOfPasswords,boxPlural(nbOfPasswords,"password","passwords"));
    size_t avail = boxFitTitle(&t,boxCols(head) + boxCols(tail),maxW);
    boxPutTableHead(&t,head,tail,avail,3);

    // Lignes : la teinte descend avec l'âge, le mot de passe actuel porte le marqueur ● en gras
    for(size_t i=0;i<nbOfPasswords;i++){
        BoxRgb tint = boxMix(gradStart,gradEnd,i,nbOfPasswords);
        boxRowStart();
        if(i == 0){
            boxFg(tint,1);                      // mot de passe actuel : gras et marqué
            fputs(bt_sym("●","*"),stdout);
        }else{
            boxFg(tint,0);
            fputs(" ",stdout);
        }
        boxRowSep();
        boxFg(tint,0);
        boxFormatDate(boxHistSetOn(entry,i),1,date,sizeof(date));
        boxPutCell(date,t.cols[1].w);
        boxRowSep();
        boxFg(tint,0);
        boxUsedFor(entry,i,text,sizeof(text));
        boxPutCell(text,t.cols[2].w);
        boxRowSep();
        boxFg(tint,0);
        snprintf(text,sizeof(text),"%llu",(unsigned long long)boxCols(boxHistPwd(entry,i)));
        boxPutRight(text,t.cols[3].w);
        if(withPwd){
            boxRowSep();
            boxFg(tint,0);
            if(show){
                boxPutCell(boxHistPwd(entry,i),t.cols[4].w);
            }else{
                boxPutCell(BOX_BULLETS,t.cols[4].w);
            }
        }
        boxRowEnd();
    }
    boxTableRule(&t,"└","┴","┘");
    return 0;
}
