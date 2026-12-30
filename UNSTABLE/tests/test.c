/* Tous les tests de CShield, en un seul fichier (Windows et Linux). Depuis UNSTABLE ou STABLE :
 *     gcc -o tests/test tests/test.c
 *     ./tests/test
 *   Windows : gcc de MSYS2 UCRT64 dans le PATH
 *   Linux / WSL : gcc et make (et libssl-dev pour STABLE)
 *
 * Ce fichier est le même, à l'octet près, dans UNSTABLE et dans STABLE : les deux versions passent les mêmes tests.
 * Après une modification, le recopier dans l'autre dossier (un test de COMPILATION vérifie qu'ils sont identiques).
 *
 * Le programme est un LANCEUR (fin du fichier). Il compile le code de CShield et ce même fichier avec -DTESTS (avec
 * AddressSanitizer sous Linux), lance les sections (4 à la fois) et affiche le bilan. Tout est écrit dans un dossier
 * temporaire supprimé à la fin. Un test propre à un seul système affiche (skip) sur l'autre.
 *
 * Pour ajouter un test : une fonction qui renvoie 0 si tout va bien (voir CHECK), et une ligne dans LIST.
 * Chaque test commence avec une configuration neuve et aucun vault. Il doit avoir tout libéré et tout fermé à la fin.
 * Si un test plante ou se bloque, il est compté KO et le lanceur reprend au suivant.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <limits.h>
#include <errno.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#endif

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))

// Heure en millisecondes
static double now(void){
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

#ifdef TESTS
//////////////////////////////////////////// TESTS ////////////////////////////////////////////
// Affiche une ligne par test :  numéro <TAB> section <TAB> nom <TAB> OK|KO|SKIP <TAB> ms <TAB> détail

#if __has_include("../include/yyJSON/bt_yyJSON_usage.h")
#define STABLE
#include "../include/yyJSON/bt_yyJSON_usage.h"
#include "../include/OpenSSL/bt_OpenSSL_usage.h"
#else
#include "../include/CSON/cson.h"
#include "../include/AES-256-GCM/AES.h"
#endif
#include "../include/common/bt_api.h"
#include "../include/common/bt_box.h"
#include "../include/common/bt_help.h"
#include "../include/common/bt_log.h"
#include "../include/common/bt_printf.h"
#include "../include/common/bt_utils.h"
#include "../src/GUI/gui_session.h"
#ifdef _WIN32
#include <bcrypt.h>
#else
#include <signal.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#endif

//////////////////////////////////////////// pannes simulées ////////////////////////////////////////////
// Le programme de tests est lié avec -Wl,--wrap=malloc, --wrap=fopen... : tout CShield et ses bibliothèques passent par
// les fonctions __wrap_ ci-dessous (__real_ est la vraie fonction). Elles peuvent :
//  - compter les blocs jamais libérés et les fichiers jamais fermés ;
//  - chercher un secret dans les blocs au moment où ils sont libérés ;
//  - faire échouer l'appel numéro N : mémoire pleine, disque plein, fichier bloqué, pas de hasard...

void* __real_malloc(size_t size);
void* __real_calloc(size_t count, size_t size);
void* __real_realloc(void* ptr, size_t size);
void  __real_free(void* ptr);
FILE* __real_fopen(const char* path, const char* mode);
int   __real_fclose(FILE* f);
size_t __real_fread(void* dest, size_t size, size_t count, FILE* f);
size_t __real_fwrite(const void* src, size_t size, size_t count, FILE* f);

void* __wrap_malloc(size_t size);
void* __wrap_calloc(size_t count, size_t size);
void* __wrap_realloc(void* ptr, size_t size);
void  __wrap_free(void* ptr);
FILE* __wrap_fopen(const char* path, const char* mode);
int   __wrap_fclose(FILE* f);
size_t __wrap_fread(void* dest, size_t size, size_t count, FILE* f);
size_t __wrap_fwrite(const void* src, size_t size, size_t count, FILE* f);
int   __real_ferror(FILE* f);
int   __wrap_ferror(FILE* f);

// Ce qui peut tomber en panne
#define FAIL_NOTHING 0
#define FAIL_MEMORY  1
#define FAIL_OPEN    2
#define FAIL_READ    3
#define FAIL_WRITE   4
#define FAIL_CLOSE   5
#define FAIL_RENAME  6
#define FAIL_RANDOM  7
static const char* failNames[] = {"", "memoire pleine", "fopen", "fread", "fwrite", "fclose", "rename", "hasard"};

static int failKind = FAIL_NOTHING;
static long failAfter = 0;    // appels à laisser passer avant la panne
static int failDone = 0;      // passe à 1 quand la panne a eu lieu

static int mustFail(int kind){
    if(kind != failKind || failDone){
        return 0;   // une seule panne : les appels suivants marchent
    }
    if(failAfter-- > 0){
        return 0;
    }
    failDone = 1;
    return 1;
}

#define HEADER 16   // la taille du bloc est rangée juste avant (16 : garde l'alignement de malloc)

static long memLive = 0;       // blocs alloués et pas encore libérés
static int memAlwaysMove = 1;  // 1 : realloc déplace toujours le bloc. 0 : vrai realloc (tests de vitesse)
static int memDirty = 0;       // blocs libérés alors qu'ils contenaient encore le secret
static const char* secret = NULL;

// Secret à chercher dans chaque bloc libéré (NULL : ne plus chercher)
static void memWatch(const char* text){
    secret = text;
    memDirty = 0;
}

static void* newBlock(size_t size, int fill){
    char* raw = (char*)__real_malloc(size + HEADER);
    if(raw == NULL){
        return NULL;
    }
    memcpy(raw, &size, sizeof(size));
    memset(raw + HEADER, fill, size);
    memLive++;
    return raw + HEADER;
}

static size_t blockSize(void* ptr){
    size_t size;
    memcpy(&size, (char*)ptr - HEADER, sizeof(size));
    return size;
}

void* __wrap_malloc(size_t size){
    return mustFail(FAIL_MEMORY) ? NULL : newBlock(size, 0xA5);   // 0xA5 : un oubli d'initialisation se voit
}

void* __wrap_calloc(size_t count, size_t size){
    // Pas de panne pour 0 octet : la norme permet de renvoyer NULL, ce n'est pas une erreur
    return count * size > 0 && mustFail(FAIL_MEMORY) ? NULL : newBlock(count * size, 0);
}

void __wrap_free(void* ptr){
    if(ptr == NULL){
        return;
    }
    size_t size = blockSize(ptr);
    if(secret != NULL){
        size_t length = strlen(secret);
        for(size_t i = 0; i + length <= size; i++){
            if(memcmp((char*)ptr + i, secret, length) == 0){
                memDirty++;
                break;
            }
        }
    }
    memset(ptr, 0xDD, size);   // un pointeur gardé après free ne lira plus rien de valable
    memLive--;
    __real_free((char*)ptr - HEADER);
}

void* __wrap_realloc(void* ptr, size_t size){
    if(mustFail(FAIL_MEMORY)){
        return NULL;
    }
    if(ptr == NULL){
        return newBlock(size, 0xA5);
    }
    if(!memAlwaysMove){
        char* raw = (char*)__real_realloc((char*)ptr - HEADER, size + HEADER);
        if(raw == NULL){
            return NULL;
        }
        memcpy(raw, &size, sizeof(size));
        return raw + HEADER;
    }
    // Le pire cas, permis par la norme : le bloc est toujours déplacé
    void* moved = newBlock(size, 0xA5);
    if(moved != NULL){
        size_t old = blockSize(ptr);
        memcpy(moved, ptr, old < size ? old : size);
        __wrap_free(ptr);
    }
    return moved;
}

// Fichiers ouverts. Pas de panne sur les journaux (mode "a") : CShield ne peut pas journaliser l'échec du journal
static struct { FILE* f; int isLog; int failed; } files[64];
static int filesLive = 0;

static int isLogFile(FILE* f){
    for(size_t i = 0; i < COUNT(files); i++){
        if(files[i].f == f){
            return files[i].isLog;
        }
    }
    return 1;   // stdout, stderr : ouverts par le système
}

FILE* __wrap_fopen(const char* path, const char* mode){
    int isRandom = strcmp(path, "/dev/urandom") == 0;
    if(mode[0] != 'a' && mustFail(isRandom ? FAIL_RANDOM : FAIL_OPEN)){
        errno = EACCES;
        return NULL;
    }
    FILE* f = __real_fopen(path, mode);
    for(size_t i = 0; f != NULL && i < COUNT(files); i++){
        if(files[i].f == NULL){
            files[i].f = f;
            files[i].isLog = mode[0] == 'a';
            files[i].failed = 0;
            filesLive++;
            break;
        }
    }
    return f;
}

int __wrap_fclose(FILE* f){
    int fails = !isLogFile(f) && mustFail(FAIL_CLOSE);
    for(size_t i = 0; i < COUNT(files); i++){
        if(files[i].f == f){
            files[i].f = NULL;
            filesLive--;
        }
    }
    int state = __real_fclose(f);   // le fichier est fermé même quand fclose signale une erreur
    return fails ? EOF : state;
}

size_t __wrap_fread(void* dest, size_t size, size_t count, FILE* f){
    if(!isLogFile(f) && mustFail(FAIL_READ)){
        return 0;
    }
    return __real_fread(dest, size, count, f);
}

size_t __wrap_fwrite(const void* src, size_t size, size_t count, FILE* f){
    if(!isLogFile(f) && mustFail(FAIL_WRITE)){
        for(size_t i = 0; i < COUNT(files); i++){
            files[i].failed |= files[i].f == f;
        }
        errno = ENOSPC;
        return 0;
    }
    return __real_fwrite(src, size, count, f);
}

// Comme un vrai disque plein : après un fwrite raté, ferror le signale (gcc remplace aussi des fprintf par fwrite)
int __wrap_ferror(FILE* f){
    for(size_t i = 0; i < COUNT(files); i++){
        if(files[i].f == f && files[i].failed){
            return 1;
        }
    }
    return __real_ferror(f);
}

#ifdef _WIN32
// MoveFileExA est appelée à travers un pointeur (__imp_) : c'est lui qui est remplacé
static BOOL WINAPI testMoveFile(LPCSTR from, LPCSTR to, DWORD flags){
    typedef BOOL (WINAPI *MoveFunction)(LPCSTR, LPCSTR, DWORD);
    if(mustFail(FAIL_RENAME)){
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    MoveFunction move = (MoveFunction)(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "MoveFileExA");
    return move(from, to, flags);
}
extern BOOL (WINAPI *__wrap___imp_MoveFileExA)(LPCSTR, LPCSTR, DWORD);
BOOL (WINAPI *__wrap___imp_MoveFileExA)(LPCSTR, LPCSTR, DWORD) = testMoveFile;

NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR dest, ULONG size, ULONG flags);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR dest, ULONG size, ULONG flags);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR dest, ULONG size, ULONG flags){
    return mustFail(FAIL_RANDOM) ? (NTSTATUS)0xC0000001L : __real_BCryptGenRandom(algorithm, dest, size, flags);
}
#else
int __real_rename(const char* from, const char* to);
int __wrap_rename(const char* from, const char* to);
int __wrap_rename(const char* from, const char* to){
    if(mustFail(FAIL_RENAME)){
        errno = EACCES;
        return -1;
    }
    return __real_rename(from, to);
}

ssize_t __real_getrandom(void* dest, size_t size, unsigned int flags);
ssize_t __wrap_getrandom(void* dest, size_t size, unsigned int flags);
ssize_t __wrap_getrandom(void* dest, size_t size, unsigned int flags){
    return mustFail(FAIL_RANDOM) ? -1 : __real_getrandom(dest, size, flags);
}
#endif
#ifdef STABLE
int __real_RAND_bytes(unsigned char* dest, int size);
int __wrap_RAND_bytes(unsigned char* dest, int size);
int __wrap_RAND_bytes(unsigned char* dest, int size){
    return mustFail(FAIL_RANDOM) ? 0 : __real_RAND_bytes(dest, size);
}
#endif

//////////////////////////////////////////// vérifications ////////////////////////////////////////////

#define SKIPPED 77
#define NOT_FOUND ((size_t)-1)

static char detail[900];   // cause du premier échec, affichée par le lanceur
static char note[500];     // précision donnée par explain avant l'échec

static void explain(const char* format, ...){
    va_list args;
    va_start(args, format);
    vsnprintf(note, sizeof(note), format, args);
    va_end(args);
}

static int fail(int line, const char* condition, const char* text){
    if(detail[0] == '\0'){
        snprintf(detail, sizeof(detail), "test.c:%d: %.150s%s%.120s%s%.400s", line, condition,
                 text[0] ? ", avec " : "", text, note[0] ? ", " : "", note);
    }
    return 1;
}

#define CHECK_TEXT(condition, text) do{ if(!(condition)) return fail(__LINE__, #condition, text); }while(0)
#define CHECK(condition) CHECK_TEXT(condition, "")

static int same(const char* a, const char* b){
    int equal = a != NULL && b != NULL && strcmp(a, b) == 0;
    if(!equal){
        explain("recu \"%.180s\" au lieu de \"%.180s\"", a == NULL ? "NULL" : a, b == NULL ? "NULL" : b);
    }
    return equal;
}

//////////////////////////////////////////// outils ////////////////////////////////////////////

#define MASTER "Maître123!"   // mot de passe maître des vaults de test (avec accent)

static char base[1000];       // dossier de l'exécutable, en UTF-8 : c'est le dossier de CShield, et le dossier courant

static int exists(const char* path){
    struct stat infos;
    return stat(path, &infos) == 0;
}

static int makeFolder(const char* path){
#ifdef _WIN32
    return _mkdir(path);
#else
    return mkdir(path, 0700);
#endif
}

static int writeBytes(const char* path, const void* data, size_t size){
    FILE* f = fopen(path, "wb");
    if(f == NULL){
        return 1;
    }
    size_t written = size > 0 ? fwrite(data, 1, size, f) : 0;
    return fclose(f) != 0 || written != size;
}

static int writeText(const char* path, const char* text){
    return writeBytes(path, text, strlen(text));
}

// Contenu du fichier, terminé par un '\0' (à libérer), NULL s'il ne s'ouvre pas
static char* readBytes(const char* path, size_t* size){
    FILE* f = fopen(path, "rb");
    if(f == NULL){
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    size_t length = (size_t)ftell(f);
    rewind(f);
    char* data = (char*)malloc(length + 1);
    if(data != NULL){
        length = fread(data, 1, length, f);
        data[length] = '\0';
        if(size != NULL){
            *size = length;
        }
    }
    fclose(f);
    return data;
}

// Nombre de fichiers du dossier dont le nom contient part ("" : tous)
static int countFiles(const char* folder, const char* part){
    DIR* d = opendir(folder);
    if(d == NULL){
        return -1;
    }
    int count = 0;
    struct dirent* e;
    while((e = readdir(d)) != NULL){
        if(strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0 && strstr(e->d_name, part) != NULL){
            count++;
        }
    }
    closedir(d);
    return count;
}

// Supprime les fichiers du dossier (pas les sous-dossiers)
static void emptyFolder(const char* folder){
    DIR* d = opendir(folder);
    if(d == NULL){
        return;
    }
    struct dirent* e;
    char path[1200];
    while((e = readdir(d)) != NULL){
        snprintf(path, sizeof(path), "%s/%s", folder, e->d_name);
        remove(path);
    }
    closedir(d);
}

// conf.json neuf : affichage simple, pas de journal, 100 000 tours. Fait aussi oublier à CShield la conf déjà lue
static int resetConf(void){
    char vaults[1100], log[1100];
    snprintf(vaults, sizeof(vaults), "%s/vaults", base);
    snprintf(log, sizeof(log), "%s/log/action.log", base);
    CShieldConf conf = {0};
    conf.default_vault = "";
    conf.vaults_dir_path = vaults;
    conf.log_action_path = log;
    conf.pbkdf2_iterations = 100000;
    conf.gen = (GenParameter){20, 1, 1, 1, 1};
    return setUpNewConf(conf);
}

// Supprime vaults/.backups et les sauvegardes de tous les vaults
static void emptyBackups(void){
    DIR* d = opendir("vaults/.backups");
    if(d == NULL){
        return;
    }
    struct dirent* e;
    char path[1200];
    while((e = readdir(d)) != NULL){
        if(strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0){
            snprintf(path, sizeof(path), "vaults/.backups/%s", e->d_name);
            emptyFolder(path);
            rmdir(path);
        }
    }
    closedir(d);
    rmdir("vaults/.backups");
}

static int resetWorld(void){
    makeFolder("vaults");
    makeFolder("log");
    makeFolder(".config");
    emptyBackups();
    emptyFolder("vaults");
    emptyFolder("log");
    emptyFolder(".config");
    return resetConf();
}

static int enableLog(void){
    CShieldConf conf;
    if(readConfStruct(&conf)){
        return 1;
    }
    conf.log_action = 1;
    int state = setUpNewConf(conf);
    bt_freeCShieldConf(&conf);
    return state;
}

// Retire les codes couleur et les \r
static void cleanText(char* text){
    size_t kept = 0;
    for(size_t i = 0; text[i] != '\0'; i++){
        if(text[i] == '\033' && text[i + 1] == '['){
            while(text[i] != 'm' && text[i + 1] != '\0'){
                i++;
            }
        }else if(text[i] != '\r'){
            text[kept++] = text[i];
        }
    }
    text[kept] = '\0';
}

static char shown[1 << 20];   // dernier affichage lu, sans couleurs

static void loadShown(const char* path){
    FILE* f = __real_fopen(path, "rb");
    size_t size = 0;
    if(f != NULL){
        size = __real_fread(shown, 1, sizeof(shown) - 1, f);
        __real_fclose(f);
    }
    shown[size] = '\0';
}

// stdout est redirigé dans stdout.txt : outputStart le vide, output renvoie ce qui a été affiché depuis (sans couleurs)
static void outputStart(void){
    fflush(stdout);
    rewind(stdout);
#ifdef _WIN32
    _chsize(_fileno(stdout), 0);
#else
    if(ftruncate(fileno(stdout), 0) != 0){
        exit(2);
    }
#endif
}

static const char* output(void){
    fflush(stdout);
    loadShown("stdout.txt");
    cleanText(shown);
    explain("affiche : %.300s", shown);
    return shown;
}

// Ce que lira le programme au clavier (stdin)
static int type(const char* text){
    if(writeText("stdin.txt", text)){
        return 1;
    }
    return freopen("stdin.txt", "r", stdin) == NULL;
}

// Hasard reproductible : toujours la même suite
static unsigned int seed = 12345;
static unsigned int randomInt(unsigned int max){
    seed = seed * 1103515245u + 12345u;
    return (seed >> 16) % max;
}

static double seconds(double start){
    return (now() - start) / 1000;
}

//////////////////////////////////////////// lancer cshield ////////////////////////////////////////////

static int cliCode;   // code de sortie de la dernière commande (son affichage est dans shown)

// Lance ./cshield avec args (terminé par NULL) et input au clavier. Pas de shell : les caractères spéciaux passent tels quels
static void runCli(const char* input, const char* const* args){
    cliCode = -1;
    if(writeText("in.txt", input)){
        return;
    }
#ifdef _WIN32
    static char line[40000];
    static wchar_t wide[40000];
    size_t n = (size_t)snprintf(line, sizeof(line), "\"%s/cshield.exe\"", base);
    for(size_t i = 0; args[i] != NULL; i++){
        // Règles de Windows : les \ qui précèdent un " sont doublés, et le " devient \"
        line[n++] = ' ';
        line[n++] = '"';
        size_t slashes = 0;
        for(const char* c = args[i]; ; c++){
            if(*c == '\\'){
                slashes++;
                continue;
            }
            size_t toWrite = *c == '"' ? 2 * slashes + 1 : *c == '\0' ? 2 * slashes : slashes;
            for(size_t k = 0; k < toWrite; k++){
                line[n++] = '\\';
            }
            slashes = 0;
            if(*c == '\0'){
                break;
            }
            line[n++] = *c;
        }
        line[n++] = '"';
    }
    line[n] = '\0';
    MultiByteToWideChar(CP_UTF8, 0, line, -1, wide, (int)COUNT(wide));
    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
    HANDLE in = CreateFileA("in.txt", GENERIC_READ, FILE_SHARE_READ, &inherit, OPEN_EXISTING, 0, NULL);
    HANDLE out = CreateFileA("out.txt", GENERIC_WRITE, FILE_SHARE_READ, &inherit, CREATE_ALWAYS, 0, NULL);
    STARTUPINFOW start = {0};
    start.cb = sizeof(start);
    start.dwFlags = STARTF_USESTDHANDLES;
    start.hStdInput = in;
    start.hStdOutput = out;
    start.hStdError = out;
    PROCESS_INFORMATION process;
    if(CreateProcessW(NULL, wide, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &start, &process)){
        if(WaitForSingleObject(process.hProcess, 50000) != WAIT_OBJECT_0){
            TerminateProcess(process.hProcess, 124);
            WaitForSingleObject(process.hProcess, 5000);
        }
        DWORD code = 0;
        GetExitCodeProcess(process.hProcess, &code);
        cliCode = (int)code;
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
    }
    CloseHandle(in);
    CloseHandle(out);
#else
    const char* argv[64] = {"./cshield"};
    for(size_t i = 0; args[i] != NULL && i < 62; i++){
        argv[i + 1] = args[i];
    }
    fflush(NULL);
    pid_t child = fork();
    if(child == 0){
        int in = open("in.txt", O_RDONLY);
        int out = open("out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        dup2(in, 0);
        dup2(out, 1);
        dup2(out, 2);
        alarm(50);
        execv(argv[0], (char* const*)argv);
        _exit(127);
    }
    int status = 0;
    waitpid(child, &status, 0);
    cliCode = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
#endif
    loadShown("out.txt");
    cleanText(shown);
    if(strstr(shown, "Sanitizer") != NULL || strstr(shown, "runtime error") != NULL){
        cliCode = -99;   // erreur mémoire ou fuite dans cshield
    }
    char* error = strstr(shown, "ERROR: ");
    explain("code %d, affiche : %.350s", cliCode, cliCode == -99 && error != NULL ? error : shown);
}

#define RUN(input, ...) runCli(input, (const char*[]){__VA_ARGS__, NULL})
// Lance cshield et vérifie son code de sortie et un texte de son affichage ("" : pas de texte attendu)
#define CLI(code, text, input, ...) do{ \
    RUN(input, __VA_ARGS__); \
    CHECK_TEXT(cliCode == (code) && strstr(shown, text) != NULL, #__VA_ARGS__ " -> " text); \
}while(0)

//////////////////////////////////////////// vaults de test ////////////////////////////////////////////

// Paramètres d'une entrée. tags : liste séparée par des virgules (NULL : pas de tags). À libérer avec bt_freeCShieldParams
static CShieldParams params(const char* app, const char* id, const char* pwd, const char* noteText, const char* tags){
    int kind = failKind;
    failKind = FAIL_NOTHING;   // les pannes sont pour CShield, pas pour les tests
    CShieldParams p = {0};
    p.app = (char*)app;
    p.id = (char*)id;
    p.note = (char*)noteText;
    p.show = 1;
    if(pwd != NULL){
        bt_strcpy(&p.pwd, pwd);
    }
    if(tags != NULL){
        p.tags.op = '&';
        p.tags.items = (char**)calloc(16, sizeof(char*));
        for(const char* c = tags; ; c++){
            size_t length = strcspn(c, ",");
            char* tag = (char*)calloc(length + 1, 1);
            memcpy(tag, c, length);
            p.tags.items[p.tags.count++] = tag;
            c += length;
            if(*c == '\0'){
                break;
            }
        }
    }
    failKind = kind;
    return p;
}

static int add(JsonValue* root, const char* app, const char* id, const char* pwd, const char* noteText, const char* tags){
    CShieldParams p = params(app, id, pwd, noteText, tags);
    int state = addEntry(root, &p);
    bt_freeCShieldParams(&p);
    return state;
}

// Mot de passe et note de l'entrée : ceux attendus ? (note NULL : pas vérifiée)
static int holds(JsonValue* root, const char* app, const char* id, const char* pwd, const char* noteText){
    CShieldParams p = params(app, id, NULL, NULL, NULL);
    CShieldEntry e = {0};
    int ok = getSingleEntry(root, &e, &p) == 0;
    if(!ok){
        explain("entree %s / %s introuvable", app, id);
    }
    ok = ok && same(e.app, app) && same(e.id, id) && same(e.pwd, pwd) && (noteText == NULL || same(e.note, noteText));
    bt_freeCShieldEntry(&e);
    return ok;
}

// Tags de l'entrée dans l'ordre : ceux attendus ? (séparés par des virgules, "" : aucun)
static int tagged(JsonValue* root, const char* app, const char* id, const char* expected){
    CShieldParams p = params(app, id, NULL, NULL, NULL);
    CShieldEntry e = {0};
    char list[400] = "";
    if(getSingleEntry(root, &e, &p) == 0){
        for(size_t i = 0; i < e.nbOfTags; i++){
            snprintf(list + strlen(list), sizeof(list) - strlen(list), "%s%s", i > 0 ? "," : "", e.tags[i]);
        }
    }
    bt_freeCShieldEntry(&e);
    return same(list, expected);
}

// initCson peut modifier son texte (UNSTABLE) : on lui donne une copie
static JsonValue parse(const char* text){
    int kind = failKind;
    failKind = FAIL_NOTHING;   // les pannes sont pour CShield, pas pour les tests
    char* copy = NULL;
    bt_strcpy(&copy, text);
    failKind = kind;
    size_t size = strlen(copy);
    JsonValue v = initCson(copy);
    stringToZero(copy, size);
    free(copy);
    return v;
}

#define BLANK "{\"version\":0.1,\"apps\":{}}"

// Le contenu utilisé par la plupart des tests
static int fill(JsonValue* root){
    return add(root, "Google", "main", "mdpGoogle", "2FA phone", "mail,perso") ||
           add(root, "Google", "pro", "mdpPro", NULL, "mail") ||
           add(root, "Github", "work", "mdpGithub", "", "pro") ||
           add(root, "Société", "élodie", "pàssé", "écrit à l'été", "été");
}

// Crée le vault name chiffré avec MASTER et 1 seul tour (rapide). filled : avec le contenu de fill
static int makeVault(const char* name, int filled){
    if(cs_vaultCreate(name, MASTER, 1) != CS_OK){
        return 1;
    }
    if(!filled){
        return 0;
    }
    CsSession* s = NULL;
    int bad = cs_sessionOpen(name, MASTER, &s) != CS_OK || fill(cs_sessionRoot(s)) || cs_sessionSave(s, 1) != CS_OK;
    cs_sessionClose(s);
    return bad;
}

// Le vault name s'ouvre avec password et contient l'entrée app / id (app NULL : pas vérifiée)
static int vaultHolds(const char* name, const char* password, const char* app, const char* id, const char* pwd){
    CsSession* s = NULL;
    CsStatus state = cs_sessionOpen(name, password, &s);
    if(state != CS_OK){
        explain("%s : cs_sessionOpen renvoie %d", name, (int)state);
        return 0;
    }
    int ok = app == NULL || holds(cs_sessionRoot(s), app, id, pwd, NULL);
    cs_sessionClose(s);
    return ok;
}

// Octets écrits en hexadécimal -> octets (à libérer)
static uint8_t* fromHex(const char* hex, size_t* size){
    *size = strlen(hex) / 2;
    uint8_t* data = (uint8_t*)malloc(*size);
    for(size_t i = 0; i < *size; i++){
        char byte[3] = {hex[2 * i], hex[2 * i + 1], '\0'};
        data[i] = (uint8_t)strtol(byte, NULL, 16);
    }
    return data;
}

//////////////////////////////////////////// STRING ////////////////////////////////////////////

static int testLengthCompare(void){
    CHECK(bt_strlen(NULL) == 0 && bt_strlen("") == 0 && bt_strlen("abc") == 3 && bt_strlen("é") == 2);
    const char* list[] = {NULL, "", "A", "a", "ab", "b", "é"};   // du plus petit au plus grand
    for(size_t i = 0; i < COUNT(list); i++){
        for(size_t j = 0; j < COUNT(list); j++){
            int state = bt_strcmp(list[i], list[j]);
            CHECK(i < j ? state < 0 : i > j ? state > 0 : state == 0);
        }
    }
    return 0;
}

static int testSearchChar(void){
    CHECK(bt_strchr("abca", 'a') == 0 && bt_strchr("abca", 'c') == 2 && bt_strchr("abca", 'z') == -1);
    CHECK(bt_strchr(NULL, 'a') == -1);
    CHECK(bt_strchrxt("abca", 'a', 0) == 0 && bt_strchrxt("abca", 'a', 1) == 3 && bt_strchrxt("abca", 'a', 2) == -1);
    CHECK(bt_strpbrk("perso", "/\\:") == -1 && bt_strpbrk("a/b:c", ":/") == 1 && bt_strpbrk("", "/") == -1);
    CHECK(bt_strcoot('+', "+-") == 1 && bt_strcoot('*', "+-") == 0 && bt_strcoot('+', "") == 0);
    CHECK(isOneOfThemEqual("-i", 3, "--info", "-i", "-I") == 1);
    CHECK(isOneOfThemEqual("-x", 3, "--info", "-i", "-I") == 0);
    CHECK(isOneOfThemEqual("-I", 2, "--info", "-i", "-I") == 0);   // seulement les 2 premiers
    return 0;
}

static int testCopyText(void){
    char* text = NULL;
    CHECK(bt_strcpy(&text, "bonjour") == 0 && same(text, "bonjour"));
    CHECK(bt_strcpy(&text, "") == 0 && same(text, ""));
    CHECK(bt_strcpy(&text, NULL) == 1 && same(text, ""));
    CHECK(bt_strcpybxy(&text, "bonjour", 3, 6) == 0 && same(text, "jour"));
    CHECK(bt_strcpybxy(&text, "bonjour", 0, 0) == 0 && same(text, "b"));
    CHECK(bt_strcpybxy(&text, "bonjour", 3, 2) == 1 && same(text, "b"));
    CHECK(bt_strcpybxy(&text, NULL, 0, 1) == 1);
    free(text);
    return 0;
}

static int testConcatReplace(void){
    char* text = NULL;
    CHECK(bt_strcat(&text, "C:\\a") == 0 && bt_strcat(&text, "\\b") == 0 && bt_strcat(&text, "") == 0 && same(text, "C:\\a\\b"));
    CHECK(bt_strcat(&text, NULL) == 1 && bt_strcat(NULL, "a") == 1);
    CHECK(bt_strrc(text, '\\', '/') == 0 && same(text, "C:/a/b"));
    CHECK(bt_strrc(NULL, 'a', 'b') == 1);
    free(text);
    return 0;
}

static int testToInteger(void){
    struct { const char* text; int value; } good[] = {
        {"0", 0}, {"-0", 0}, {"7", 7}, {"0012", 12}, {"12\n", 12}, {"2147483647", INT_MAX}, {"-2147483648", INT_MIN}
    };
    int value;
    for(size_t i = 0; i < COUNT(good); i++){
        CHECK_TEXT(bt_strtoi(good[i].text, &value) == 0 && value == good[i].value, good[i].text);
    }
    struct { const char* text; int state; } bad[] = {
        {"", 1}, {"-", 1}, {"\n", 1}, {"12a", 2}, {" 1", 2}, {"+1", 2}, {"1.5", 2}, {"1\n\n", 2}, {"--1", 2},
        {"2147483648", 3}, {"-2147483649", 3}, {"99999999999999999999", 3}
    };
    value = 42;
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(bt_strtoi(bad[i].text, &value) == bad[i].state && value == 42, bad[i].text);   // value pas touchée
    }
    CHECK(bt_strtoi(NULL, &value) == 1 && bt_strtoi("1", NULL) == 1);
    return 0;
}

static int testContains(void){
    struct { char* text; char* part; int found; } list[] = {
        {"Google", "goo", 1}, {"Google", "GLE", 1}, {"Google", "Google", 1}, {"Google", "Googles", 0}, {"aab", "ab", 1},
        {"Élodie", "élo", 1}, {"été", "ÉTÉ", 1}, {"CŒUR", "cœur", 1}, {"été", "ete", 0}, {"a÷b", "a×b", 0},
        {"Google", "", 0}, {"", "a", 0}, {"abc", "x", 0}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        CHECK_TEXT(bt_strii(list[i].text, list[i].part) == list[i].found, list[i].part);
    }
    CHECK(bt_strii(NULL, "a") == -1 && bt_strii("a", NULL) == -1);
    return 0;
}

static int testCp1252RoundTrip(void){
    char* utf8 = NULL;
    char* back = NULL;
    char all[256];
    for(int i = 1; i < 256; i++){
        all[i - 1] = (char)i;
    }
    all[255] = '\0';
    CHECK(bt_cp1252ToUtf8(&utf8, all) == 0 && bt_utf8ToCp1252(&back, utf8) == 0);
    CHECK(strcmp(back, all) == 0);
    CHECK(bt_cp1252ToUtf8(&utf8, "\xE9\x80\x9C") == 0 && same(utf8, "é€œ"));
    CHECK(bt_cp1252ToUtf8(&utf8, utf8) == 0 && same(utf8, "Ã©â‚¬Å“"));   // source et destination identiques : permis
    free(utf8);
    free(back);
    return 0;
}

static int testCp1252Refused(void){
    const char* bad[] = {"日本", "😀", "Ω", "\xC3", "\xE2\x82", "\xC3z", "\x80", "\xFF"};
    char* dest = NULL;
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(bt_utf8ToCp1252(&dest, bad[i]) == 2 && dest == NULL, bad[i]);
    }
    CHECK(bt_utf8ToCp1252(NULL, "a") == 1 && bt_utf8ToCp1252(&dest, NULL) == 1);
    CHECK(bt_cp1252ToUtf8(NULL, "a") == 1 && bt_cp1252ToUtf8(&dest, NULL) == 1);
    return 0;
}

static int testConvertArgv(void){
    char* argv[] = {"cshield", "init", "caf\xE9", "a"};
    CHECK(convertARGV(argv, 4) == 0);
    CHECK(same(argv[1], "init") && same(argv[2], "café") && same(argv[3], "a"));
    free(argv[2]);
    free(argv[3]);
    return 0;
}

//////////////////////////////////////////// MEMORY ////////////////////////////////////////////

static int testNuke(void){
    char text[8] = "secret";
    nukeString(text, 3);
    CHECK(memcmp(text, "\0\0\0ret", 7) == 0);
    stringToZero(text, 7);
    CHECK(memcmp(text, "\0\0\0\0\0\0\0", 7) == 0);
    memcpy(text, "secret", 7);
    uint8_tToZero((uint8_t*)text, 7);
    CHECK(memcmp(text, "\0\0\0\0\0\0\0", 7) == 0);
    nukeString(NULL, 0);
    return 0;
}

static int testFreeNull(void){
    bt_freeCShieldParams(NULL);
    bt_freeCShieldConf(NULL);
    bt_freeCShieldTermList(NULL);
    bt_deepFree(3, NULL);
    bt_multiFree(2, NULL, NULL);
    CShieldEntry e = {0};
    bt_freeCShieldEntry(&e);
    CShieldAppInfo info = {0};
    bt_freeCShieldAppInfo(&info);
    CShieldParams p = params("a", "b", "c", NULL, "x,y");
    bt_freeCShieldParams(&p);
    bt_freeCShieldParams(&p);   // deux fois : rien à libérer la deuxième
    CHECK(p.pwd == NULL && p.tags.items == NULL && p.tags.count == 0);
    return 0;
}

static int testSecretsErasedParams(void){
    CShieldParams p = params("a", "b", "UnSecret#1", NULL, NULL);
    memWatch("UnSecret#1");
    bt_freeCShieldParams(&p);
    CHECK(memDirty == 0);
    return 0;
}

static int testSecretsErasedEntry(void){
    JsonValue root = parse(BLANK);
    CHECK(add(&root, "a", "b", "UnSecret#1", NULL, NULL) == 0);
    CShieldParams p = params("a", "b", "UnSecret#2", NULL, NULL);
    p.newPassword = 1;
    size_t bad;
    CHECK(modEntry(&root, &p, &bad) == 0);
    bt_freeCShieldParams(&p);
    memWatch("UnSecret#");
    CShieldEntry e;
    p = params("a", "b", NULL, NULL, NULL);
    CHECK(getCShieldPasswordHistory(&root, &e, &p) == 0 && same(e.pwd, "UnSecret#2") && same(e.password_history[0], "UnSecret#1"));
    bt_freeCShieldEntry(&e);
    freeValue(&root);
    CHECK(memDirty == 0);
    return 0;
}

static int testSecretsErasedSession(void){
    static const char* secrets[] = {MASTER, "mdpGoogle"};
    for(size_t i = 0; i < COUNT(secrets); i++){
        CHECK(resetWorld() == 0);
        memWatch(secrets[i]);
        CHECK(makeVault("perso", 1) == 0);
        CsSession* s = NULL;
        CHECK(cs_sessionOpen("perso", "faux", &s) == CS_ERR_BAD_PASSWORD);
        CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
        CHECK(cs_sessionSnapshot(s) == CS_OK && cs_sessionRollback(s) == CS_OK);
        CHECK(cs_sessionChangePassword(s, "Nouveau456?", 1, NULL) == CS_OK);
        cs_sessionClose(s);
        char* json = NULL;
        CHECK(cs_vaultExport("perso", "Nouveau456?", &json) == CS_OK);
        CHECK(cs_vaultImport(json, "autre", MASTER, 0, 1, NULL, NULL) == CS_OK);
        free(json);
        CHECK_TEXT(memDirty == 0, secrets[i]);
    }
    return 0;
}

//////////////////////////////////////////// PWDGEN ////////////////////////////////////////////

static int testPwdLength(void){
    char* pwd = NULL;
    int lengths[] = {1, 2, 63, 64, 65, 200, 5000};   // autour des paquets de 64 octets aléatoires
    for(size_t i = 0; i < COUNT(lengths); i++){
        CHECK(bt_pwdGen(&pwd, (GenParameter){lengths[i], 1, 1, 1, 1}) == 0 && strlen(pwd) == (size_t)lengths[i]);
    }
    free(pwd);
    return 0;
}

#define SYMBOLS "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

static int testPwdAlphabet(void){
    const char* sets[] = {"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789", SYMBOLS};
    char* pwd = NULL;
    for(int mask = 1; mask < 16; mask++){
        char alphabet[100] = "";
        for(int k = 0; k < 4; k++){
            if(mask & (1 << k)){
                strcat(alphabet, sets[k]);
            }
        }
        CHECK(bt_pwdGen(&pwd, (GenParameter){5000, mask & 1, mask & 2, mask & 4, mask & 8}) == 0);
        CHECK_TEXT(strspn(pwd, alphabet) == 5000, alphabet);       // rien d'autre que l'alphabet demandé
        for(const char* c = alphabet; *c != '\0'; c++){
            CHECK_TEXT(strchr(pwd, *c) != NULL, alphabet);          // et tous ses caractères sortent
        }
    }
    free(pwd);
    return 0;
}

static int testPwdFair(void){
    // 940 000 caractères parmi 94 : 10 000 de chaque en moyenne. Un modulo mal fait dépasserait 10 %
    static int seen[256];
    memset(seen, 0, sizeof(seen));
    char* pwd = NULL;
    CHECK(bt_pwdGen(&pwd, (GenParameter){940000, 1, 1, 1, 1}) == 0);
    for(int i = 0; i < 940000; i++){
        seen[(unsigned char)pwd[i]]++;
    }
    free(pwd);
    for(int c = 33; c < 127; c++){
        explain("caractere %c : %d fois", c, seen[c]);
        CHECK(seen[c] > 9000 && seen[c] < 11000);
    }
    return 0;
}

static int testPwdDifferent(void){
    char* list[50] = {0};
    for(int i = 0; i < 50; i++){
        CHECK(bt_pwdGen(&list[i], (GenParameter){20, 1, 1, 1, 1}) == 0);
        for(int j = 0; j < i; j++){
            CHECK(strcmp(list[i], list[j]) != 0);
        }
    }
    for(int i = 0; i < 50; i++){
        free(list[i]);
    }
    return 0;
}

static int testPwdRefused(void){
    char* pwd = NULL;
    CHECK(bt_pwdGen(NULL, (GenParameter){20, 1, 1, 1, 1}) == 1);
    CHECK(bt_pwdGen(&pwd, (GenParameter){0, 1, 1, 1, 1}) == 1 && bt_pwdGen(&pwd, (GenParameter){-5, 1, 1, 1, 1}) == 1);
    CHECK(bt_pwdGen(&pwd, (GenParameter){20, 0, 0, 0, 0}) == 1);
    CHECK(pwd == NULL);
    return 0;
}

static int testPwdNoRandom(void){
    char* pwd = NULL;
    failKind = FAIL_RANDOM;
    failAfter = 1;   // le 2e paquet de 64 octets
    CHECK(bt_pwdGen(&pwd, (GenParameter){200, 1, 1, 1, 1}) == 1 && pwd == NULL && failDone);
    return 0;
}

//////////////////////////////////////////// CONF ////////////////////////////////////////////

static int testFirstSetup(void){
    emptyFolder(".config");
    CHECK(cs_setupIfNeeded() == 0 && exists(".config/conf.json"));
    JsonValue conf;
    CHECK(getConf(&conf) == 0 && conf.type == JSON_OBJECT);
    CHECK(getVersionVault(conf) == VERSION_CSHIELD);
    freeValue(&conf);
    CHECK(writeText(".config/conf.json", "{\"version\":0.1}") == 0);
    CHECK(cs_setupIfNeeded() == 0);                       // un conf.json existant n'est jamais remplacé
    char* text = readBytes(".config/conf.json", NULL);
    CHECK(same(text, "{\"version\":0.1}"));
    free(text);
    return 0;
}

static int testConfRoundTrip(void){
    CShieldConf conf = {0};
    conf.default_vault = "caf\"é\\";
    conf.vaults_dir_path = base;
    conf.log_action_path = "/tmp/a\tb.log";
    conf.log_action = 1;
    conf.fancy = 1;
    conf.pbkdf2_iterations = 123456;
    conf.gen = (GenParameter){33, 1, 0, 1, 0};
    CHECK(setUpNewConf(conf) == 0 && isConfReadable() == 0);
    CShieldConf again;
    CHECK(readConfStruct(&again) == 0);
    CHECK(same(again.default_vault, conf.default_vault) && same(again.vaults_dir_path, base));
    CHECK(same(again.log_action_path, conf.log_action_path));
    CHECK(again.log_action == 1 && again.fancy == 1 && again.pbkdf2_iterations == 123456);
    CHECK(again.gen.length == 33 && again.gen.uppercase == 1 && again.gen.lowercase == 0 && again.gen.digits == 1 && again.gen.symbols == 0);
    bt_freeCShieldConf(&again);
    CHECK(isFancyActivated() == 1 && isActionLoggerActivated() == 1);
    CHECK(countFiles(".config", ".tmp") == 0);
    return 0;
}

static int testDefaultVault(void){
    char* name = NULL;
    CHECK(getDefaultVault(&name) == 0 && same(name, ""));
    free(name);
    name = NULL;
    CHECK(setDefaultVault("café") == 0 && getDefaultVault(&name) == 0 && same(name, "café"));
    free(name);
    int iterations = 0;
    CHECK(getPBKDF2Iterations(&iterations) == 0 && iterations == 100000);   // le reste n'a pas bougé
    return 0;
}

static int testIterationsLimits(void){
    struct { const char* value; int state; int iterations; } list[] = {
        {"100000", 0, 100000}, {"2147483647", 0, INT_MAX}, {"99999", 2, 0}, {"0", 2, 0}, {"-5", 2, 0}, {"2147483648", 3, 0},
        {"\"100000\"", 1, 7}, {"1.5", 1, 7}
    };
    char text[200];
    for(size_t i = 0; i < COUNT(list); i++){
        CHECK(resetConf() == 0);   // fait oublier la conf précédente
        snprintf(text, sizeof(text), "{\"pbkdf2_iterations\":%s}", list[i].value);
        CHECK(writeText(".config/conf.json", text) == 0);
        int iterations = 7;
        CHECK_TEXT(getPBKDF2Iterations(&iterations) == list[i].state && iterations == list[i].iterations, list[i].value);
    }
    CShieldConf conf = {0};
    conf.default_vault = conf.vaults_dir_path = conf.log_action_path = "";
    conf.pbkdf2_iterations = 5;   // trop peu : la valeur recommandée est écrite à la place
    int iterations = 0;
    CHECK(setUpNewConf(conf) == 0 && getPBKDF2Iterations(&iterations) == 0 && iterations == 600000);
    return 0;
}

static int testDamagedConf(void){
    const char* bad[] = {"", "{", "[]", "{}", "null", "{\"default_vault\":1,\"vaults_dir_path\":null,\"log_action\":\"true\",\"fancy\":0,"
                         "\"log_action_path\":[],\"pbkdf2_iterations\":true,\"generator\":{\"length\":\"20\"}}"};
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK(resetConf() == 0 && writeText(".config/conf.json", bad[i]) == 0);
        char* text = NULL;
        int iterations;
        GenParameter gen;
        CShieldConf conf;
        CHECK_TEXT(getDefaultVault(&text) == 1 && getVaultsPath(&text) == 1 && getActionLoggerPath(&text) == 1 && text == NULL, bad[i]);
        CHECK_TEXT(isActionLoggerActivated() == -1 && isFancyActivated() == -1, bad[i]);
        CHECK_TEXT(getPBKDF2Iterations(&iterations) == 1 && getGenParam(&gen) == 1 && readConfStruct(&conf) == 1, bad[i]);
        CHECK_TEXT(vaultAlreadyCreated("perso", NULL) == -1, bad[i]);
    }
    CHECK(resetConf() == 0);
    remove(".config/conf.json");
    CHECK(isConfReadable() == 1);
    return 0;
}

static int testGeneratorConf(void){
    const char* bad[] = {"{\"length\":20}", "{\"length\":3000000000,\"uppercase\":true,\"lowercase\":true,\"digits\":true,\"symbols\":true}",
                         "{\"length\":20,\"uppercase\":1,\"lowercase\":true,\"digits\":true,\"symbols\":true}", "[]"};
    GenParameter gen;
    CHECK(getGenParam(&gen) == 0 && gen.length == 20 && gen.uppercase && gen.lowercase && gen.digits && gen.symbols);
    char text[300];
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK(resetConf() == 0);
        snprintf(text, sizeof(text), "{\"generator\":%s}", bad[i]);
        CHECK(writeText(".config/conf.json", text) == 0);
        CHECK_TEXT(getGenParam(&gen) == 1, bad[i]);
    }
    return 0;
}

static int testConfArguments(void){
    CShieldConf conf;
#define FILL_CONF(...) fillUpConfFromARGV(&conf, (char*[]){"cshield", "config", __VA_ARGS__}, \
                                          (int)COUNT(((char*[]){"cshield", "config", __VA_ARGS__})))
    CHECK(FILL_CONF("--default_vault", "a", "--log_action", "true", "--pbkdf2_iterations", "200000", "--fancy", "true",
                    "--length", "12", "--symbols", "false") == 0);
    CHECK(same(conf.default_vault, "a") && conf.log_action == 1 && conf.pbkdf2_iterations == 200000 && conf.fancy == 1);
    CHECK(conf.gen.length == 12 && conf.gen.symbols == 0 && conf.gen.digits == 1);
    bt_freeCShieldConf(&conf);
    CHECK(FILL_CONF("--default_vault", "") == 0 && same(conf.default_vault, ""));
    bt_freeCShieldConf(&conf);
    outputStart();
    CHECK(FILL_CONF("--default_vault", "a/b") == 1);
    CHECK(FILL_CONF("--fancy", "1") == 1);
    CHECK(FILL_CONF("--fancy") == 1);
    CHECK(FILL_CONF("--fancy", "--length") == 1);
    CHECK(FILL_CONF("--fancy", "true", "--fancy", "true") == 1);
    CHECK(FILL_CONF("--length", "0") == 1);
    CHECK(FILL_CONF("--length", "99999999999") == 1);
    CHECK(FILL_CONF("--pbkdf2_iterations", "99999") == 1);
    CHECK(FILL_CONF("--uppercase", "false", "--lowercase", "false", "--digits", "false", "--symbols", "false") == 1);
    CHECK(FILL_CONF("--nope", "1") == 1);
    CHECK(fillUpConfFromARGV(&conf, (char*[]){"cshield", "config"}, 2) == 1);
    CHECK(strstr(output(), "Unknown parameter '--nope'") != NULL);
    return 0;
}

static int testPathForm(void){
    CHECK(isValidPath(NULL) == 1 && isValidPath("") == 3 && isValidPath("relatif/x") == 4 && isValidPath("./x") == 4);
    CHECK(isValidPath(base) == 0);
    return 0;
}

static int testPathFormWindows(void){
#ifndef _WIN32
    return SKIPPED;
#else
    CHECK(isValidPath("C:/x") == 0 && isValidPath("c:\\x") == 0 && isValidPath("/x") == 4 && isValidPath("C:x") == 4);
    const char* bad[] = {"C:/a:b", "C:/a*b", "C:/a?b", "C:/a\"b", "C:/a<b", "C:/a>b", "C:/a|b"};
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(isValidPath(bad[i]) == 5, bad[i]);
    }
    char longPath[300] = "C:/";
    memset(longPath + 3, 'a', 290);
    CHECK(isValidPath(longPath) == 2);
    longPath[259] = '\0';
    CHECK(isValidPath(longPath) == 0);
    return 0;
#endif
}

static int testPathFormLinux(void){
#ifdef _WIN32
    return SKIPPED;
#else
    CHECK(isValidPath("/") == 0 && isValidPath("/a:b*c?") == 0 && isValidPath("C:/x") == 4 && isValidPath("~/x") == 4);
    return 0;
#endif
}

static int testFolderAndFile(void){
    CHECK(isValidFolder(base) == 0 && isValidFolder("absent") == 1 && isValidFolder(NULL) == 1);
    CHECK(writeText("vaults/x.txt", "abc") == 0 && isValidFolder("vaults/x.txt") == 1);
    CHECK(isValidFile("vaults/x.txt") == 0 && isValidFile("absent/x.log") == 1 && isValidFile("vaults") == 1 && isValidFile(NULL) == 1);
    char* text = readBytes("vaults/x.txt", NULL);
    CHECK(same(text, "abc"));   // ouvert en ajout : le contenu est gardé
    free(text);
    return 0;
}

static int testFolderPaths(void){
    char* dir = NULL;
    char* conf = NULL;
    char* log = NULL;
    CHECK(getCShieldDir(&dir) == 0 && getConfPath(&conf) == 0 && getErrorLogPath(&log) == 0);
    CHECK(strncmp(conf, dir, strlen(dir)) == 0 && same(conf + strlen(dir), "/.config/conf.json"));
    CHECK(strncmp(log, dir, strlen(dir)) == 0 && same(log + strlen(dir), "/log/error.log"));
    CHECK(getCShieldDir(NULL) == 1 && getConfPath(NULL) == 1 && getErrorLogPath(NULL) == 1);
    bt_multiFree(3, dir, conf, log);
    return 0;
}

//////////////////////////////////////////// INPUT ////////////////////////////////////////////

static int testReadPassword(void){
    char* pwd = NULL;
    CHECK(type("pàs sé€\nsuite\r\n\nfin") == 0);
    CHECK(bt_fgetss(&pwd, 0) == 0 && same(pwd, "pàs sé€"));
    free(pwd);
    CHECK(bt_fgetss(&pwd, 0) == 0 && same(pwd, "suite"));   // le \r de Windows est retiré
    free(pwd);
    CHECK(bt_fgetss(&pwd, 0) == 2 && pwd == NULL);          // ligne vide
    CHECK(bt_fgetss(&pwd, 0) == 0 && same(pwd, "fin"));     // pas de \n à la fin
    free(pwd);
    CHECK(bt_fgetss(&pwd, 0) == 2 && pwd == NULL);          // plus rien à lire
    CHECK(bt_fgetss(NULL, 0) == 1);
    return 0;
}

static int testLongPassword(void){
    char text[3002];
    memset(text, 'x', 3000);
    strcpy(text + 3000, "\n");
    char* pwd = NULL;
    CHECK(type(text) == 0 && bt_fgetss(&pwd, 0) == 0 && strlen(pwd) == 3000);
    free(pwd);
    return 0;
}

static int testPasswordNotLeft(void){
    char* pwd = NULL;
    CHECK(type("UnSecret#1\n") == 0);
    memWatch("UnSecret#");
    CHECK(bt_fgetss(&pwd, 0) == 0);
    nukeString(pwd, strlen(pwd));
    free(pwd);
    CHECK(memDirty == 0);
    return 0;
}

// Force d'un mot de passe : 0 faible, 1 moyen, 2 fort, 3 extrême
static int testPasswordScore(void){
    const char* digits = "5820619374825061";
    const char* lower = "kqxhwzbtmgvjrfpdnyslcu";
    const char* mixed = "kT7#pQ2mZ9!xB4&w";
    // Les length premiers caractères de text : juste avant et juste après chaque changement de niveau
    struct{ const char* text; int length; int level; }limits[] = {
        {digits, 15, 0}, {digits, 16, 1},
        {lower, 10, 0}, {lower, 11, 1}, {lower, 15, 1}, {lower, 16, 2}, {lower, 21, 2}, {lower, 22, 3},
        {mixed, 0, 0}, {mixed, 7, 0}, {mixed, 8, 1}, {mixed, 11, 1}, {mixed, 12, 2}, {mixed, 15, 2}, {mixed, 16, 3},
    };
    for(size_t i = 0; i < COUNT(limits); i++){
        char pwd[64];
        char before[64];
        snprintf(pwd, sizeof(pwd), "%.*s", limits[i].length, limits[i].text);
        strcpy(before, pwd);
        CHECK_TEXT(passwordScore(pwd) == limits[i].level, before);
        CHECK(same(pwd, before));                            // le texte n'est pas modifié
    }

    // Longs mais faibles : mots courants (majuscules comprises), répétitions, suites dans les deux sens
    char* weak[] = {"password", "PASSWORD", "Password123!", "#7password", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba", "111111112222222233333333",
                    "éééééééééééééééééééé", "àààààààààà", "€€€€€€€€€€€€€€€€€€€€", "èéèéèéèéèéèéèéèéèéèé"};
    for(size_t i = 0; i < COUNT(weak); i++){
        CHECK_TEXT(passwordScore(weak[i]) == 0, weak[i]);
    }
    char wordAndMore[] = "passwordkT7#pQ2m";                 // 8 caractères à côté du mot : il n'est plus bloqué
    CHECK(passwordScore(wordAndMore) == 2);

    char accents9[] = "éàùçéàùçé";                           // un accent (2 octets en UTF-8) compte pour un seul caractère
    char accents10[] = "éàùçéàùçéà";
    CHECK(passwordScore(accents9) == 0 && passwordScore(accents10) == 1);
    char mixedAccents[] = "mélèze-Brûlé-42-forêt";
    CHECK(passwordScore(mixedAccents) == 3);
    return 0;
}

static int testValidation(void){
    CHECK(type("y\nY\nn\nN\n\n\noui\nyes\n0\nn") == 0);
    int expected[] = {1, 1, 0, 0};
    for(size_t i = 0; i < COUNT(expected); i++){
        CHECK(getValidation(!expected[i]) == expected[i]);
    }
    CHECK(getValidation(1) == 1 && getValidation(0) == 0);   // Entrée seule : la réponse par défaut
    CHECK(getValidation(1) == 2 && getValidation(0) == 1 && getValidation(1) == 2);
    CHECK(getValidation(1) == 0 && getValidation(1) == 2);   // fin de l'entrée : jamais un oui
    return 0;
}

static int testReadLine(void){
    char line[256];
    char text[400];
    memset(text, 'a', 300);
    strcpy(text + 300, "\n");
    CHECK(type("perso\n\n") == 0);
    CHECK(fgets_safe(line) == 0 && same(line, "perso") && fgets_safe(line) == 0 && same(line, ""));
    CHECK(fgets_safe(line) == 1 && fgets_safe(NULL) == 1);
    CHECK(type(text) == 0 && fgets_safe(line) == 0 && strlen(line) == 255);
    return 0;
}

#ifndef _WIN32
// Tape keys dans un vrai terminal (pty) dès que bt_fgetss a coupé l'écho, puis renvoie le résultat de bt_fgetss
static int typeInTerminal(const char* keys, char** pwd){
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if(master < 0 || grantpt(master) != 0 || unlockpt(master) != 0){
        return -1;
    }
    int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    int saved = dup(0);
    outputStart();
    fflush(NULL);
    pid_t child = fork();
    if(child == 0){
        struct termios mode;
        for(int i = 0; i < 5000; i++){
            if(tcgetattr(slave, &mode) == 0 && (mode.c_lflag & ECHO) == 0){
                break;
            }
            usleep(1000);
        }
        _exit(write(master, keys, strlen(keys)) < 0);
    }
    dup2(slave, 0);
    int state = bt_fgetss(pwd, 0);
    struct termios mode;
    if(tcgetattr(slave, &mode) != 0 || (mode.c_lflag & ECHO) == 0){
        state = -2;   // l'écho n'a pas été remis
    }
    waitpid(child, NULL, 0);
    dup2(saved, 0);
    close(saved);
    close(slave);
    close(master);
    return state;
}
#endif

static int testTerminalPassword(void){
#ifdef _WIN32
    return SKIPPED;
#else
    struct { const char* keys; const char* expected; const char* stars; } list[] = {
        {"abc\r", "abc", "***\n"}, {"pàé\n", "pàé", "***\n"},                       // une étoile par caractère
        {"abé\x7F\x7F" "c\r", "ac", "***\b \b\b \b*\n"},                             // retour arrière : l'accent entier
        {"\x7F\x7F" "a\r", "a", "*\n"}, {"a\033[Db\033[3~c\033OPd\r", "abcd", "****\n"},   // flèche, Suppr, F1 ignorées
        {"a\tb\r", "ab", "**\n"}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        char* pwd = NULL;
        CHECK_TEXT(typeInTerminal(list[i].keys, &pwd) == 0 && same(pwd, list[i].expected), list[i].expected);
        free(pwd);
        CHECK_TEXT(same(output(), list[i].stars), list[i].expected);
    }
    return 0;
#endif
}

static int testTerminalCancel(void){
#ifdef _WIN32
    return SKIPPED;
#else
    char* pwd = NULL;
    CHECK(typeInTerminal("abc\x03", &pwd) == 3 && pwd == NULL);
    CHECK(typeInTerminal("\r", &pwd) == 2 && pwd == NULL);
    CHECK(typeInTerminal("a\x7F\r", &pwd) == 2 && pwd == NULL);
    return 0;
#endif
}

//////////////////////////////////////////// LOG ////////////////////////////////////////////

static void freeActions(CShieldLogAction* list, size_t count){
    for(size_t i = 0; i < count; i++){
        bt_multiFree(3, list[i].date, list[i].vault, list[i].action);
    }
    free(list);
}

static void freeErrors(CShieldLogError* list, size_t count){
    for(size_t i = 0; i < count; i++){
        bt_multiFree(3, list[i].date, list[i].where, list[i].reason);
    }
    free(list);
}

static int testErrorLog(void){
    CShieldLogError* list = NULL;
    size_t count = 5;
    CHECK(getAllErrorLog(&list, &count) == 2 && list == NULL && count == 0);   // pas encore de fichier
    bt_logError("dossier/fichier.c", 42, "fonction", "raison - avec des tirets");
    LOG_ERROR("deuxieme");
    CHECK(getAllErrorLog(&list, &count) == 0 && count == 2);
    CHECK(same(list[0].where, "dossier/fichier.c:42 fonction()") && same(list[0].reason, "raison - avec des tirets"));
    CHECK(same(list[1].reason, "deuxieme") && strstr(list[1].where, "testErrorLog()") != NULL);
    CHECK(strlen(list[0].date) == 19);
    freeErrors(list, count);
    return 0;
}

static int testActionLog(void){
    bt_logAction(ACTION_ADD, "perso", 1);
    CHECK(!exists("log/action.log"));   // log_action vaut false : rien n'est écrit
    CHECK(enableLog() == 0);
    CShieldLogAction* list = NULL;
    size_t count = 5;
    CHECK(getAllActionLog(&list, &count) == 2 && list == NULL && count == 0);
    struct { char method; int number; const char* target; char symbol; const char* text; } actions[] = {
        {ACTION_ADD, 1, NULL, '+', "Add new entry"}, {ACTION_DELETE, 1, NULL, '-', "Remove 1 entry"},
        {ACTION_DELETE, 3, NULL, '-', "Remove 3 entries"}, {ACTION_MODIFY, 1, NULL, '*', "Modify an entry"},
        {ACTION_VAULT_PWD, 1, NULL, '!', "Password of vault changed"}, {ACTION_WRONG_PWD, 1, NULL, '@', "Wrong password"},
        {ACTION_VAULT_CREATED, 1, NULL, 'v', "Vault created"}, {'Z', 1, NULL, '?', "unknown action"},
        {ACTION_DECRYPT, 0, "a.json", '>', "Decrypted to plain JSON 'a.json'"},
        {ACTION_ENCRYPT, 0, "a.json", '<', "Vault created from JSON 'a.json'"},
        {ACTION_ENCRYPT_REPLACE, 0, "a.json", '<', "Vault replaced from JSON 'a.json'"},
        {ACTION_REMOVE, 0, "", 'x', "Vault removed"}, {ACTION_RENAME, 0, "b", '~', "Vault renamed to 'b'"},
        {ACTION_COPY, 0, "b", '=', "Vault copied to 'b'"}
    };
    for(size_t i = 0; i < COUNT(actions); i++){
        if(actions[i].target == NULL){
            bt_logAction(actions[i].method, "café", actions[i].number);
        }else{
            bt_logVaultAction(actions[i].method, "café", actions[i].target);
        }
    }
    CHECK(getAllActionLog(&list, &count) == 0 && count == COUNT(actions));
    for(size_t i = 0; i < count; i++){
        CHECK_TEXT(list[i].symbol == actions[i].symbol && same(list[i].action, actions[i].text), actions[i].text);
        CHECK(same(list[i].vault, "café") && strlen(list[i].date) == 19);
    }
    freeActions(list, count);
    return 0;
}

static int testParseActionLine(void){
    CShieldLogAction a;
    char good[] = "[+] - 2026-12-12 15:27:19 - \"perso\" - Add new entry\n";
    CHECK(parseActionLogLine(&a, good) == 0 && a.symbol == '+');
    CHECK(same(a.date, "2026-12-12 15:27:19") && same(a.vault, "perso") && same(a.action, "Add new entry"));
    bt_multiFree(3, a.date, a.vault, a.action);
    // Toute ligne coupée est refusée ou lue, sans jamais déborder
    for(size_t length = 0; length < sizeof(good); length++){
        char* cut = (char*)calloc(length + 1, 1);
        memcpy(cut, good, length);
        int state = parseActionLogLine(&a, cut);
        bt_multiFree(3, a.date, a.vault, a.action);
        CHECK_TEXT(state == (length < 39 ? 2 : 0), cut);
        free(cut);
    }
    char* bad[] = {"", "\n", "\"\"", "n'importe quoi", "[#] - 2026-12-12 15:27:19 - \"perso\" - x\n", "\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\""};
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(parseActionLogLine(&a, bad[i]) == 2, bad[i]);
        bt_multiFree(3, a.date, a.vault, a.action);
    }
    CHECK(parseActionLogLine(NULL, good) == 1 && parseActionLogLine(&a, NULL) == 1);
    return 0;
}

static int testParseErrorLine(void){
    CShieldLogError e;
    char good[] = "[2026-12-01 10:15:22] - Error : file.c:224 func() - reason\n";
    CHECK(parseErrorLogLine(&e, good) == 0);
    CHECK(same(e.date, "2026-12-01 10:15:22") && same(e.where, "file.c:224 func()") && same(e.reason, "reason"));
    bt_multiFree(3, e.date, e.where, e.reason);
    char dashPath[] = "[2026-12-01 10:15:22] - Error : C:/mes-projets/c-shield/file.c:224 func() - reason\n";
    CHECK(parseErrorLogLine(&e, dashPath) == 0);
    CHECK(same(e.date, "2026-12-01 10:15:22") && same(e.where, "C:/mes-projets/c-shield/file.c:224 func()") && same(e.reason, "reason"));
    bt_multiFree(3, e.date, e.where, e.reason);
    char dashReason[] = "[2026-12-01 10:15:22] - Error : file.c:224 func() - non-valid - other() - end\n";
    CHECK(parseErrorLogLine(&e, dashReason) == 0);
    CHECK(same(e.where, "file.c:224 func()") && same(e.reason, "non-valid - other() - end"));
    bt_multiFree(3, e.date, e.where, e.reason);
    for(size_t length = 0; length < sizeof(good); length++){
        char* cut = (char*)calloc(length + 1, 1);
        memcpy(cut, good, length);
        int state = parseErrorLogLine(&e, cut);
        bt_multiFree(3, e.date, e.where, e.reason);
        CHECK_TEXT(state == 0 || state == 2, cut);
        free(cut);
    }
    char* bad[] = {"", "\n", "----", "[", "----------------------------------------", "- - - - - - - - - - - - - - - - - - - - - - -",
                   "[2026-12-01 10:15:22]   Error : file.c:224 func() - reason\n"};     // sans le '-' après la date
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(parseErrorLogLine(&e, bad[i]) == 2, bad[i]);
        bt_multiFree(3, e.date, e.where, e.reason);
    }
    return 0;
}

static int testDamagedLog(void){
    CHECK(writeText("log/action.log", "abime\n[+] - 2026-12-12 15:27:19 - \"a\" - Add new entry\n\n\xFF\xFE\n"
                                      "[x] - 2026-12-13 15:27:19 - \"b\" - Vault removed") == 0);
    CShieldLogAction* list = NULL;
    size_t count = 0;
    CHECK(getAllActionLog(&list, &count) == 0 && count == 2);   // les lignes abîmées sont sautées
    CHECK(same(list[0].vault, "a") && same(list[1].vault, "b") && same(list[1].action, "Vault removed"));
    freeActions(list, count);
    return 0;
}

static int testLogFilters(void){
    CShieldLogAction all[] = {
        {'+', "2026-01-01 10:00:00", "a", "1"}, {'-', "2026-01-02 10:00:00", "b", "2"},
        {'+', "2026-01-02 11:00:00", "é", "3"}, {'*', "2026-01-03 10:00:00", "a", "4"}
    };
    char* vaults[] = {"a", "é"};
    struct { CShieldLogFilter filter; const char* expected; } list[] = {
        {{0, -1, NULL, 0, "", NULL}, "4321"}, {{0, 2, NULL, 0, "", NULL}, "43"}, {{0, 9, NULL, 0, "", NULL}, "4321"},
        {{0, -1, vaults, 2, "", NULL}, "431"}, {{0, -1, vaults, 1, "", NULL}, "41"}, {{0, -1, NULL, 0, "+-", NULL}, "321"},
        {{0, -1, NULL, 0, "", "2026-01-02"}, "432"}, {{0, 1, vaults, 2, "+", "2026-01-01"}, "3"}, {{0, -1, NULL, 0, "", "2027-01-01"}, ""}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        CShieldLogAction* kept = NULL;
        size_t count = 0;
        char got[10] = "";
        CHECK(applyFilterActionLog(list[i].filter, all, COUNT(all), &kept, &count) == 0);
        for(size_t j = 0; j < count; j++){
            strcat(got, kept[j].action);
        }
        free(kept);
        CHECK(same(got, list[i].expected));   // du plus récent au plus ancien
    }
    CShieldLogError errors[] = {{"2026-01-01 10:00:00", "w", "1"}, {"2026-01-02 10:00:00", "w", "2"}, {"2026-01-03 10:00:00", "w", "3"}};
    CShieldLogError* keptErrors = NULL;
    size_t count = 0;
    CHECK(applyFilterErrorLog((CShieldLogFilter){1, 1, NULL, 0, "", "2026-01-02"}, errors, 3, &keptErrors, &count) == 0);
    CHECK(count == 1 && same(keptErrors[0].reason, "3"));
    free(keptErrors);
    CShieldLogAction* none = NULL;
    CHECK(applyFilterActionLog(list[0].filter, NULL, 0, &none, &count) == 0 && none == NULL && count == 0);
    CHECK(applyFilterActionLog(list[0].filter, NULL, 1, &none, &count) == 1);
    return 0;
}

static int testLogArguments(void){
    CShieldLogFilter f;
#define FILL_LOG(...) fillUpFilterLogFromARGV(&f, (char*[]){"cshield", "log", __VA_ARGS__}, \
                                              (int)COUNT(((char*[]){"cshield", "log", __VA_ARGS__})))
    CHECK(fillUpFilterLogFromARGV(&f, (char*[]){"cshield", "log"}, 2) == 0);
    CHECK(f.error == -1 && f.length == -1 && f.vaults == NULL && f.since == NULL && f.actions[0] == '\0');
    CHECK(FILL_LOG("-t", "action", "-l", "5", "-v", "a", "b", "-a", "crt", "dlt", "crt", "-s", "2026-01-31") == 0 &&   // même CHECK : f.vaults pointe dans les arguments
          f.error == 0 && f.length == 5 && f.nbOfVaults == 2 && same(f.vaults[1], "b") && same(f.actions, "+-") && same(f.since, "2026-01-31"));
    CHECK(FILL_LOG("-a", "init", "crt", "mdf", "dlt", "password", "wrong", "decrypt", "encrypt", "remove", "rename", "copy") == 0);
    CHECK(same(f.actions, "v+*-!@><x~="));
    CHECK(FILL_LOG("-t", "x") == 1);
    CHECK(FILL_LOG("-t") == 1);
    CHECK(FILL_LOG("-l", "0") == 1);
    CHECK(FILL_LOG("-l", "-3") == 1);
    CHECK(FILL_LOG("-l", "2", "-l", "2") == 1);
    CHECK(FILL_LOG("-v") == 1);
    CHECK(FILL_LOG("-v", "-l", "2") == 1);
    CHECK(FILL_LOG("-a", "nope") == 1);
    CHECK(FILL_LOG("-s", "hier") == 1);
    CHECK(FILL_LOG("--nope") == 1);
    return 0;
}

static int testDates(void){
    const char* good[] = {"2026-12-01", "2026-01-31", "0000-12-31"};
    const char* bad[] = {"", "2026-13-01", "2026-00-01", "2026-01-32", "2026-01-00", "2026/01/01", "26-01-01", "2026-1-1", "2026-01-01 ", "2026-01-0a"};
    for(size_t i = 0; i < COUNT(good); i++){
        CHECK_TEXT(isValidDate(good[i]) == 1, good[i]);
    }
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(isValidDate(bad[i]) == 0, bad[i]);
    }
    CHECK(isValidDate(NULL) == 0);
    return 0;
}

//////////////////////////////////////////// JSON ////////////////////////////////////////////
// La mise en page du texte écrit n'est pas la même avec CSON et yyjson : on compare sans les espaces hors des strings

static void compact(char* text){
    size_t kept = 0;
    int inString = 0;
    for(size_t i = 0; text[i] != '\0'; i++){
        if(inString && text[i] == '\\'){
            text[kept++] = text[i++];
        }else if(text[i] == '"'){
            inString = !inString;
        }else if(!inString && strchr(" \t\r\n", text[i]) != NULL){
            continue;
        }
        text[kept++] = text[i];
    }
    text[kept] = '\0';
}

static int writes(JsonValue v, const char* expected){
    char* text = NULL;
    if(sprintfValue(&text, v) != 0){
        explain("sprintfValue a echoue");
        return 0;
    }
    compact(text);
    int ok = same(text, expected);
    free(text);
    return ok;
}

static int rewrites(const char* text, const char* expected){
    JsonValue v = parse(text);
    int ok = v.type != JSON_ERROR && writes(v, expected);
    freeValue(&v);
    return ok;
}

static int refusedJson(const char* text){
    JsonValue v = parse(text);
    int ok = v.type == JSON_ERROR && v.value.string != NULL && v.value.string[0] != '\0';
    freeValue(&v);
    return ok;
}

// Le texte de la string JSON source (avec ses guillemets), décodé, donne expected. NULL : doit être refusé
static int decodes(const char* source, const char* expected){
    JsonValue v = parse(source);
    char* clear = NULL;
    int ok = 1;
    if(v.type != JSON_STRING || unescapeString(&clear, v.value.string) != 0){
        ok = expected == NULL && clear == NULL;
    }else{
        ok = expected != NULL && same(clear, expected);
    }
    free(clear);
    freeValue(&v);
    return ok;
}

static int testJsonRead(void){
    CHECK(rewrites(" {\r\n\t\"a\" : [ 1 , -2.5, true ,false,null ] , \"b\":{ }, \"c\":[] } ", "{\"a\":[1,-2.5,true,false,null],\"b\":{},\"c\":[]}"));
    JsonValue v = parse("{\"a\":1,\"b\":[\"x\"]}");
    CHECK(v.type == JSON_OBJECT && v.value.object->nbOfElement == 2);
    size_t index = getIndexFromObjectWithKey(v.value.object, "b");
    CHECK(index == 1 && v.value.object->listeOfPair[index].value.type == JSON_ARRAY);
    CHECK(getIndexFromObjectWithKey(v.value.object, "z") == NOT_FOUND);
    freeValue(&v);
    return 0;
}

static int testJsonNumbers(void){
    JsonValue v = parse("[0,-42,9223372036854775807,-9223372036854775808,0.1,1.0,-0.5]");
    CHECK(v.type == JSON_ARRAY && v.value.array->nbOfElement == 7);
    JsonValue* list = v.value.array->listeOfValue;
    CHECK(list[0].type == JSON_NUMBER && list[0].value.integer == 0 && list[1].value.integer == -42);
    CHECK(list[2].type == JSON_NUMBER && list[2].value.integer == LLONG_MAX && list[3].value.integer == LLONG_MIN);
    CHECK(list[4].type == JSON_DECIMAL && list[4].value.decimal == 0.1);
    CHECK(list[5].type == JSON_DECIMAL && list[5].value.decimal == 1.0);   // 1.0 reste un décimal (version des vaults)
    CHECK(writes(v, "[0,-42,9223372036854775807,-9223372036854775808,0.1,1.0,-0.5]"));
    freeValue(&v);
    return 0;
}

static int testJsonRefused(void){
    const char* bad[] = {
        "", "  ", "[1,]", "[,1]", "{\"a\":1,}", "[1", "{\"a\"", "{\"a\":", "\"a", "[1}", "{}x", "[] []", "{a:1}", "{'a':1}", "{\"a\" 1}",
        "True", "nul", "NaN", "Infinity", "[1] // fin", "[/**/1]", "01", "+1", ".5", "1.", "1e", "0x10", "\"\\x\"", "\"\\u12\"",
        "\"a\tb\"", "\"a\nb\"", "\"\xFF\"", "\"\xC3\"", "\"\xC0\x80\"", "\"\xED\xA0\x80\"",
        "{\"a\":1,\"a\":2}", "{\"x\":{\"b\":1,\"b\":2}}"
    };
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(refusedJson(bad[i]), bad[i]);
    }
    CHECK(initCson(NULL).type == JSON_ERROR);
    return 0;
}

static int testJsonDepth(void){
    char* text = (char*)malloc(200001);
    int depths[] = {400, 1000, 100000};
    for(size_t i = 0; i < COUNT(depths); i++){
        size_t depth = (size_t)depths[i];
        memset(text, '[', depth);
        memset(text + depth, ']', depth);
        text[2 * depth] = '\0';
        JsonValue v = parse(text);
        CHECK((v.type == JSON_ARRAY) == (depth == 400));   // trop profond : refusé sans déborder la pile
        freeValue(&v);
    }
    free(text);
    return 0;
}

static int testJsonStrings(void){
    CHECK(decodes("\"a\\\"b\\\\c\\/d\\n\\t\\r\\b\\f\"", "a\"b\\c/d\n\t\r\b\f"));
    CHECK(decodes("\"\\u00e9\\u20AC\"", "é€") && decodes("\"\\ud83d\\ude00\"", "\xF0\x9F\x98\x80") && decodes("\"é€\"", "é€"));
    CHECK(decodes("\"\"", ""));
    CHECK(decodes("\"\\u0000\"", NULL) && decodes("\"\\ud83d\"", NULL) && decodes("\"\\ude00\"", NULL));
    return 0;
}

static int testJsonTextRoundTrip(void){
    // Un texte normal -> string JSON -> texte écrit -> relu : identique, pour tous les caractères
    char all[200];
    int n = 0;
    for(int c = 1; c < 128; c++){
        all[n++] = (char)c;
    }
    strcpy(all + n, "éà€œ");
    JsonValue array, text;
    CHECK(newJsonArray(&array) == 0 && newJsonString(&text, all) == 0 && addToArray(array.value.array, text, 0) == 0);
    freeValue(&text);
    char* written = NULL;
    CHECK(sprintfValue(&written, array) == 0);
    freeValue(&array);
    JsonValue again = initCson(written);
    CHECK(again.type == JSON_ARRAY);
    char* clear = NULL;
    CHECK(unescapeString(&clear, again.value.array->listeOfValue[0].value.string) == 0 && strcmp(clear, all) == 0);
    bt_multiFree(2, clear, written);
    freeValue(&again);
    return 0;
}

static int testJsonCreate(void){
    JsonValue v;
    CHECK(newJsonNull(&v) == 0 && writes(v, "null") && newJsonBool(&v, 1) == 0 && writes(v, "true"));
    CHECK(newJsonNumber(&v, LLONG_MIN) == 0 && writes(v, "-9223372036854775808"));
    CHECK(newJsonDecimal(&v, 0.5) == 0 && writes(v, "0.5"));
    double zero = 0.0;
    CHECK(newJsonBool(&v, 2) == 1 && v.type == JSON_ERROR && newJsonDecimal(&v, zero / zero) == 1 && newJsonDecimal(&v, 1 / zero) == 1);
    CHECK(newJsonString(&v, NULL) == 1);
    CHECK(newJsonNull(NULL) == 1 && newJsonObject(NULL) == 1 && newJsonArray(NULL) == 1 && newJsonString(NULL, "a") == 1);
    CHECK(newJsonNumber(NULL, 1) == 1 && newJsonBool(NULL, 1) == 1 && newJsonDecimal(NULL, 1) == 1);
    for(int type = JSON_NULL; type <= JSON_ERROR; type++){
        v = initJsonValue((JsonType)type);
        CHECK(v.type == (JsonType)type && v.value.integer == 0);
        freeValue(&v);
    }
    return 0;
}

static int testJsonObject(void){
    JsonValue obj, one, two;
    newJsonNumber(&one, 1);
    newJsonNumber(&two, 2);
    CHECK(newJsonObject(&obj) == 0);
    JsonObject* o = obj.value.object;
    CHECK(addToObject(o, "b", two, 0) == 0 && addToObject(o, "a", one, 0) == 0 && addToObject(o, "q\"\\é", one, 2) == 0);
    CHECK(writes(obj, "{\"a\":1,\"b\":2,\"q\\\"\\\\é\":1}"));
    CHECK(getIndexFromObjectWithKey(o, "q\"\\é") == 2 && getIndexFromObjectWithKey(o, "b") == 1);
    CHECK(addToObject(o, "a", two, 0) == 1 && addToObject(o, "z", two, 9) == 1 && addToObject(o, NULL, two, 0) == 1 && addToObject(NULL, "z", two, 0) == 1);
    CHECK(modifyObject(o, (JsonPair){"c", two}, 0) == 0 && writes(obj, "{\"c\":2,\"b\":2,\"q\\\"\\\\é\":1}"));
    CHECK(modifyObject(o, (JsonPair){"b", one}, 0) == 1 && modifyObject(o, (JsonPair){"d", one}, 9) == 1);
    CHECK(getIndexFromObjectWithKey(o, "a") == NOT_FOUND && getIndexFromObjectWithKey(o, "c") == 0);
    CHECK(removeFromObject(o, 0) == 0 && removeFromObject(o, 5) == 1 && writes(obj, "{\"b\":2,\"q\\\"\\\\é\":1}"));
    freeValue(&obj);
    return 0;
}

static int testJsonArray(void){
    JsonValue ary, text, number;
    CHECK(newJsonArray(&ary) == 0 && newJsonString(&text, "été") == 0 && newJsonNumber(&number, 3) == 0);
    JsonArray* a = ary.value.array;
    CHECK(addToArray(a, number, 0) == 0 && addToArray(a, text, 0) == 0 && addToArray(a, number, 7) == 1);
    CHECK(getIndexFromArray(a, text) == 0 && getIndexFromArray(a, number) == 1);
    CHECK(removeFromArray(a, 0) == 0 && removeFromArray(a, 4) == 1 && getIndexFromArray(a, text) == NOT_FOUND);
    CHECK(writes(ary, "[3]"));
    freeValue(&text);
    freeValue(&ary);
    return 0;
}

static int testJsonParent(void){
    JsonValue v = parse("{\"app\":{\"id\":{\"k\":[[]]}}}");
    JsonValue app = v.value.object->listeOfPair[0].value;
    JsonValue id = app.value.object->listeOfPair[0].value;
    CHECK(same(getKey(id), "id") && same(getKey(getParent(id)), "app"));
    CHECK(getParent(id).value.object == app.value.object && getKey(v) == NULL && getParent(v).type == JSON_NULL);
    // Renommé et déplacé : la clé suit
    CHECK(modifyObject(v.value.object, (JsonPair){"nouveau", app}, 0) == 0);
    app = v.value.object->listeOfPair[0].value;
    CHECK(same(getKey(app), "nouveau") && same(getKey(getParent(app.value.object->listeOfPair[0].value)), "nouveau"));
    freeValue(&v);
    return 0;
}

static int testJsonFile(void){
    JsonValue v = parse("{\"a\":[1,\"é\"]}");
    FILE* f = fopen("a.json", "wb");
    CHECK(f != NULL && fprintfValue(f, v) == 0 && fclose(f) == 0);
    JsonValue again = initCsonFromFile("a.json");
    CHECK(again.type == JSON_OBJECT && writes(again, "{\"a\":[1,\"é\"]}"));
    freeValue(&again);
    CHECK(writeText("a.json", "\xEF\xBB\xBF[1]") == 0);   // BOM du Bloc-notes
    again = initCsonFromFile("a.json");
    CHECK(writes(again, "[1]"));
    freeValue(&again);
    CHECK(writeBytes("a.json", "[1]\0", 4) == 0 && initCsonFromFile("a.json").type == JSON_ERROR);
    CHECK(writeText("a.json", "") == 0 && initCsonFromFile("a.json").type == JSON_ERROR);
    CHECK(initCsonFromFile("absent.json").type == JSON_ERROR && initCsonFromFile(".").type == JSON_ERROR);
    freeValue(&v);
    return 0;
}

static int testJsonUsedDest(void){
    char* used = NULL;
    bt_strcpy(&used, "deja pris");
    JsonValue v;
    newJsonNull(&v);
    CHECK(sprintfValue(&used, v) == 1 && sprintfValue(NULL, v) == 1 && unescapeString(&used, "a") == 1 && same(used, "deja pris"));
    free(used);
    used = NULL;
    CHECK(unescapeString(&used, NULL) == 1);
    return 0;
}

//////////////////////////////////////////// AES ////////////////////////////////////////////
// Trois chiffrés de référence, fabriqués par un autre programme (Node.js) d'après la description du format 8.
// Si une version de CShield change de format sans le dire, elle ne les relit plus.

#define REF_VAULT_JSON "{\"version\":0.1,\"apps\":{\"Société\":{\"élodie\":{\"password\":\"pà\\\"s\\\\s€\",\"note\":\"\",\"tags\":[\"été\"]," \
                       "\"password_history\":[],\"created_at\":\"2026-01-02T03:04:05Z\",\"updated_at\":\"2026-01-02T03:04:05Z\"}}}}"
static const char REF_VAULT[] =   // REF_VAULT_JSON, mot de passe MASTER, 1000 tours
    "08000003e8ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785bc45e83421de545962b17aa7e7f60328057502795df5a7b109c1b4"
    "6c7dbde0be10becc601152b394a1420b63778ba0a902058733415eedf4df3545141e9c671b5097b2d34c8602ad98bf88802741b73df87b2aea9d303c"
    "b0e5169e9382b2abf015919db6ee71be441465f6f862ae940c0873b81bf7ac30ba974a447e53fa457ead9487180b61081af5e11072f3495f8c69b7d2"
    "c52515ac6fdb83040d796184ed768a23661ff304d43be008983c97fb936dc03822c9170f4acfc9e61fe590d8fc72efeea1c7918f8706a481e0064baa"
    "740751ac3a531bce533fce29cc53a0bf1181646c42cf8c10b12426a1afd5cf5f4365531e6bf0";
static const char REF_DEFAULT[] =   // "CShield", mot de passe "abc", 600 000 tours
    "08000927c03e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeae48154451ccaeafddd6407ed9ebaf6f51be1d20424b57d1a25710c2"
    "5e53d76735924a60a1189c29ba43f776f6c462826fd2568996f1d131";
static const char REF_EMPTY[] =   // texte vide, mot de passe vide, 1 tour
    "08000000012e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a15df9b2cb104326f7447aea554eaaed19e1a1568e794bdcdd542930"
    "004c7ccb651acbd4c948df3b3cbe0dede6ad8f6731";

static int opensReference(const char* hex, char* password, const char* expected){
    size_t size, clearSize = 0;
    uint8_t* data = fromHex(hex, &size);
    uint8_t* clear = NULL;
    int code = AES_GCM_Decrypt(&clear, &clearSize, data, size, password);
    explain("AES_GCM_Decrypt renvoie %d", code);
    int ok = code == AES_OK && clearSize == strlen(expected) && same((char*)clear, expected);
    bt_multiFree(2, data, clear);
    return ok;
}

static int testReference(void){
    CHECK(opensReference(REF_VAULT, MASTER, REF_VAULT_JSON));
    CHECK(opensReference(REF_DEFAULT, "abc", "CShield"));
    CHECK(opensReference(REF_EMPTY, "", ""));
    return 0;
}

static int testReferenceVault(void){
    // Le même, posé comme fichier de vault et ouvert par CShield
    size_t size;
    uint8_t* data = fromHex(REF_VAULT, &size);
    CHECK(writeBytes("vaults/ref.cshield", data, size) == 0);
    free(data);
    CHECK(vaultHolds("ref", MASTER, "Société", "élodie", "pà\"s\\s€"));
    return 0;
}

static int testAesRoundTrip(void){
    size_t sizes[] = {0, 1, 15, 16, 17, 31, 32, 33, 255, 4096, 100003};
    uint8_t* text = (uint8_t*)malloc(100003);
    for(size_t i = 0; i < 100003; i++){
        text[i] = (uint8_t)randomInt(256);
    }
    for(size_t i = 0; i < COUNT(sizes); i++){
        uint8_t* closed = NULL;
        uint8_t* opened = NULL;
        size_t closedSize = 0, openedSize = 0;
        explain("%d octets", (int)sizes[i]);
        CHECK(AES_GCM_Encrypt(&closed, &closedSize, text, sizes[i], MASTER, 1) == AES_OK && closedSize == sizes[i] + 81);
        CHECK(closed[0] == 8 && closed[1] == 0 && closed[2] == 0 && closed[3] == 0 && closed[4] == 1);
        CHECK(AES_GCM_Decrypt(&opened, &openedSize, closed, closedSize, MASTER) == AES_OK && openedSize == sizes[i]);
        CHECK(memcmp(opened, text, sizes[i]) == 0 && opened[sizes[i]] == '\0');
        bt_multiFree(2, closed, opened);
    }
    free(text);
    return 0;
}

static int testAesDefaultRounds(void){
    int rounds[] = {0, -1};
    for(size_t i = 0; i < COUNT(rounds); i++){
        uint8_t* closed = NULL;
        size_t size = 0;
        CHECK(AES_GCM_Encrypt(&closed, &size, (uint8_t*)"abc", 3, "x", rounds[i]) == AES_OK);
        CHECK(memcmp(closed, "\x08\x00\x09\x27\xC0", 5) == 0);   // 600 000 tours
        free(closed);
    }
    return 0;
}

static int testAesNeverSame(void){
    // Même texte et même mot de passe : sel, nonce et chiffré différents à chaque fois
    uint8_t* list[20] = {0};
    size_t size = 0;
    for(int i = 0; i < 20; i++){
        CHECK(AES_GCM_Encrypt(&list[i], &size, (uint8_t*)"CShield", 7, "x", 1) == AES_OK);
        for(int j = 0; j < i; j++){
            CHECK(memcmp(list[i] + 5, list[j] + 5, 16) != 0 && memcmp(list[i] + 21, list[j] + 21, 12) != 0);
            CHECK(memcmp(list[i] + 65, list[j] + 65, 23) != 0);
        }
    }
    for(int i = 0; i < 20; i++){
        free(list[i]);
    }
    return 0;
}

static int testAesWrongPassword(void){
    char* bad[] = {"", "Maître123", "Maître123!!", "maître123!", "Maitre123!"};
    size_t size, clearSize = 0;
    uint8_t* data = fromHex(REF_VAULT, &size);
    uint8_t* clear = NULL;
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(AES_GCM_Decrypt(&clear, &clearSize, data, size, bad[i]) == AES_ERR_MDP && clear == NULL, bad[i]);
    }
    free(data);
    return 0;
}

static int testAesAltered(void){
    size_t size = 0, clearSize = 0;
    uint8_t* data = NULL;
    uint8_t* clear = NULL;
    CHECK(AES_GCM_Encrypt(&data, &size, (uint8_t*)"du texte a proteger", 19, "x", 3) == AES_OK);
    for(size_t i = 0; i < size; i++){
        if(i >= 1 && i <= 3){
            continue;   // nombre de tours : une valeur énorme prendrait des minutes
        }
        for(int bit = 0; bit < 8; bit += 7){
            data[i] ^= (uint8_t)(1 << bit);
            int code = AES_GCM_Decrypt(&clear, &clearSize, data, size, "x");
            int expected = i == 0 ? AES_ERR_VERSION : i < 21 || (i >= 33 && i < 65) ? AES_ERR_MDP : AES_ERR_AUTH;
            explain("octet %d : code %d", (int)i, code);
            CHECK(code == expected && clear == NULL);
            data[i] ^= (uint8_t)(1 << bit);
        }
    }
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, data, size, "x") == AES_OK);
    bt_multiFree(2, data, clear);
    return 0;
}

static int testAesBadFormat(void){
    size_t size, clearSize = 0;
    uint8_t* data = fromHex(REF_EMPTY, &size);
    uint8_t* clear = NULL;
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, data, 80, "") == AES_ERR_FORMAT);
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, data, 0, "") == AES_ERR_FORMAT);
    data[4] = 0;   // 0 tour
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, data, size, "") == AES_ERR_FORMAT);
    CHECK(clear == NULL);
    data[0] = 7;
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, data, size, "") == AES_ERR_VERSION);
    free(data);
    return 0;
}

static int testAesBadParameters(void){
    uint8_t* out = NULL;
    uint8_t* used = (uint8_t*)calloc(1, 1);
    uint8_t* keep = used;
    size_t size = 0;
    uint8_t text[100] = {0};
    CHECK(AES_GCM_Encrypt(NULL, &size, text, 3, "x", 1) == AES_ERR_PARAM && AES_GCM_Encrypt(&out, NULL, text, 3, "x", 1) == AES_ERR_PARAM);
    CHECK(AES_GCM_Encrypt(&out, &size, NULL, 3, "x", 1) == AES_ERR_PARAM && AES_GCM_Encrypt(&out, &size, text, 3, NULL, 1) == AES_ERR_PARAM);
    CHECK(AES_GCM_Encrypt(&used, &size, text, 3, "x", 1) == AES_ERR_PARAM && used == keep);
    CHECK(AES_GCM_Decrypt(NULL, &size, text, 100, "x") == AES_ERR_PARAM && AES_GCM_Decrypt(&out, NULL, text, 100, "x") == AES_ERR_PARAM);
    CHECK(AES_GCM_Decrypt(&out, &size, NULL, 100, "x") == AES_ERR_PARAM && AES_GCM_Decrypt(&out, &size, text, 100, NULL) == AES_ERR_PARAM);
    CHECK(AES_GCM_Decrypt(&used, &size, text, 100, "x") == AES_ERR_PARAM && used == keep);
    free(used);
    return 0;
}

static int testAesFile(void){
    CHECK(writeText("vaults/a.txt", "contenu en clair") == 0);
    CHECK(AES_GCM_Encrypt_File("vaults/a.txt", MASTER, 1) == AES_OK && countFiles("vaults", ".tmp") == 0);
    size_t size, clearSize = 0;
    char* data = readBytes("vaults/a.txt", &size);
    CHECK(size == 16 + 81 && memcmp(data + 65, "contenu", 7) != 0);
    uint8_t* clear = NULL;
    CHECK(AES_GCM_Decrypt(&clear, &clearSize, (uint8_t*)data, size, MASTER) == AES_OK && same((char*)clear, "contenu en clair"));
    bt_multiFree(2, data, clear);
    CHECK(AES_GCM_Encrypt_File("vaults/absent.txt", MASTER, 1) != AES_OK && !exists("vaults/absent.txt"));
    return 0;
}

//////////////////////////////////////////// API ////////////////////////////////////////////

static int testAddEntry(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    CHECK(holds(&root, "Google", "main", "mdpGoogle", "2FA phone") && tagged(&root, "Google", "main", "mail,perso"));
    CHECK(holds(&root, "Google", "pro", "mdpPro", "") && holds(&root, "Société", "élodie", "pàssé", "écrit à l'été"));
    CHECK(add(&root, "Google", "main", "x", NULL, NULL) == API_ALREADY_EXISTS && holds(&root, "Google", "main", "mdpGoogle", NULL));
    CHECK(add(&root, "Vide", "a", "", NULL, NULL) == API_EMPTY_PWD);
    CHECK(add(&root, "Sans", "mdp", NULL, NULL, NULL) == 0 && holds(&root, "Sans", "mdp", "", ""));
    CHECK(add(&root, NULL, "a", "x", NULL, NULL) == 1 && add(&root, "a", NULL, "x", NULL, NULL) == 1 && add(NULL, "a", "b", "x", NULL, NULL) == 1);
    CShieldIntegrityRes res;
    CHECK(checkIntegrity(&root, &res) == 0);
    freeValue(&root);
    return 0;
}

static int testSpecialCharacters(void){
    // Dans chaque champ, puis après écriture et relecture du JSON
    const char* list[] = {"\"", "\\", "a\\\"b\\\\", "\n\t\r", "/", "{}[],:", "\x01\x1F\x7F", "é€œ", "日本", "%s%n%d", " ", "\\u0041", "\\n"};
    JsonValue root = parse(BLANK);
    for(size_t i = 0; i < COUNT(list); i++){
        CHECK_TEXT(add(&root, list[i], list[i], list[i], list[i], list[i]) == 0, list[i]);
    }
    for(int pass = 0; pass < 2; pass++){
        for(size_t i = 0; i < COUNT(list); i++){
            CHECK_TEXT(holds(&root, list[i], list[i], list[i], list[i]) && tagged(&root, list[i], list[i], strcmp(list[i], "{}[],:") == 0 ? "{}[],:" : list[i]), list[i]);
        }
        char* text = NULL;
        CHECK(sprintfValue(&text, root) == 0);
        freeValue(&root);
        root = parse(text);
        free(text);
    }
    freeValue(&root);
    return 0;
}

static int testRemoveEntry(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    int removed = 9;
    struct { const char* app; const char* id; int state; int removed; } list[] = {
        {"Nope", "x", API_NO_APP, 0}, {"Google", "x", API_NO_ID, 0}, {"Google", "main", 0, 1}, {"Google", "main", API_NO_ID, 0},
        {"Google", "pro", API_APP_REMOVED, 1}, {"Google", "pro", API_NO_APP, 0}, {NULL, "x", 1, 0}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        CShieldParams p = params(list[i].app, list[i].id, NULL, NULL, NULL);
        removed = 0;
        CHECK(removeEntry(&root, &p, &removed) == list[i].state && removed == list[i].removed);
    }
    // Toute une app d'un coup
    CHECK(add(&root, "Google", "a", "1", NULL, NULL) == 0 && add(&root, "Google", "b", "2", NULL, NULL) == 0);
    CShieldParams p = params("Google", NULL, NULL, NULL, NULL);
    CHECK(removeEntry(&root, &p, &removed) == 0 && removed == 2 && !holds(&root, "Google", "a", "1", NULL));
    CHECK(removeEntry(&root, &p, NULL) == 1);
    CHECK(holds(&root, "Github", "work", "mdpGithub", NULL) && holds(&root, "Société", "élodie", "pàssé", NULL));
    freeValue(&root);
    return 0;
}

static int modify(JsonValue* root, CShieldParams p, size_t* bad){
    int state = modEntry(root, &p, bad);
    bt_freeCShieldParams(&p);
    return state;
}

static int testRename(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    size_t bad;
    CShieldParams p = params("Google", NULL, NULL, NULL, NULL);
    p.newAppName = "Github";
    CHECK(modify(&root, p, &bad) == API_APP_NAME_TAKEN);
    p.newAppName = "Goo\"gle é";
    CHECK(modify(&root, p, &bad) == 0 && holds(&root, "Goo\"gle é", "main", "mdpGoogle", "2FA phone") && holds(&root, "Goo\"gle é", "pro", "mdpPro", NULL));
    CHECK(modify(&root, p, &bad) == API_NO_APP);
    p = params("Goo\"gle é", "main", NULL, NULL, NULL);
    p.newIDName = "pro";
    CHECK(modify(&root, p, &bad) == API_ID_NAME_TAKEN);
    p.newIDName = "à\\b";
    CHECK(modify(&root, p, &bad) == 0 && holds(&root, "Goo\"gle é", "à\\b", "mdpGoogle", "2FA phone"));
    CHECK(modify(&root, p, &bad) == API_NO_ID);
    freeValue(&root);
    return 0;
}

static int testModifyNoteTags(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    size_t bad = 9;
    struct { const char* tags; int method; int state; size_t bad; const char* after; } list[] = {
        {"a,é", TAGS_ADD, 0, 9, "mail,perso,a,é"}, {"b,perso", TAGS_ADD, API_TAG_ALREADY_HERE, 1, NULL},
        {"mail,é", TAGS_REMOVE, 0, 9, "perso,a,b"}, {"nope", TAGS_REMOVE, API_TAG_NOT_HERE, 0, "perso,a,b"},
        {"x\"y,z", TAGS_REPLACE, 0, 9, "x\"y,z"}, {"x\"y", TAGS_REMOVE, 0, 9, "z"}, {"z", TAGS_REMOVE, 0, 9, ""},
        {"c", 0, 0, 9, ""}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        CShieldParams p = params("Google", "main", NULL, "note é\"", list[i].tags);
        p.tagsMethod = list[i].method;
        bad = 9;
        CHECK_TEXT(modify(&root, p, &bad) == list[i].state && bad == list[i].bad, list[i].tags);
        CHECK_TEXT(list[i].after == NULL || tagged(&root, "Google", "main", list[i].after), list[i].tags);
    }
    CHECK(holds(&root, "Google", "main", "mdpGoogle", "note é\""));
    CHECK(modify(&root, params("Google", "main", NULL, "", NULL), &bad) == 0 && holds(&root, "Google", "main", "mdpGoogle", ""));
    CHECK(modify(&root, params("Google", NULL, NULL, "x", NULL), &bad) == 1 && modify(&root, params("Google", "main", NULL, "x", NULL), NULL) == 1);
    freeValue(&root);
    return 0;
}

static int finds(JsonValue* root, int byTags, const char* terms, char op, const char* expected);

// Lien de l'entrée : celui attendu ? (NULL : l'entrée n'a pas de lien du tout)
static int linked(JsonValue* root, const char* app, const char* id, const char* expected){
    CShieldParams p = params(app, id, NULL, NULL, NULL);
    CShieldEntry e = {0};
    int ok = getSingleEntry(root, &e, &p) == 0;
    ok = ok && (expected == NULL ? e.link == NULL : e.link != NULL && same(e.link, expected));
    bt_freeCShieldEntry(&e);
    return ok;
}

static int testLink(void){
    JsonValue root = parse(BLANK);
    size_t bad;
    CShieldIntegrityRes res;
    CShieldParams p = params("Youtube", "main", "mdp", "note", "video");
    p.link = "youtube.com/é?a=\"1\"&b=2";
    CHECK(addEntry(&root, &p) == 0 && linked(&root, "Youtube", "main", "youtube.com/é?a=\"1\"&b=2"));
    bt_freeCShieldParams(&p);
    CHECK(add(&root, "Google", "main", "mdp", "note", NULL) == 0 && linked(&root, "Google", "main", ""));
    CHECK(finds(&root, 0, "YOUTUBE.com", '&', "main(link)") && checkIntegrity(&root, &res) == 0);
    // Changer la note ne touche pas au lien, et inversement
    CHECK(modify(&root, params("Youtube", "main", NULL, "autre", NULL), &bad) == 0 && linked(&root, "Youtube", "main", "youtube.com/é?a=\"1\"&b=2"));
    p = params("Youtube", "main", NULL, NULL, NULL);
    p.link = "https://youtu.be";
    CHECK(modify(&root, p, &bad) == 0 && linked(&root, "Youtube", "main", "https://youtu.be") && holds(&root, "Youtube", "main", "mdp", "autre"));
    p.link = "";
    CHECK(modify(&root, p, &bad) == 0 && linked(&root, "Youtube", "main", ""));
    freeValue(&root);

    // Vault d'avant la 0.5 : pas de lien, ce n'est pas une erreur, et on peut en ajouter un
    root = parse(REF_VAULT_JSON);
    CHECK(checkIntegrity(&root, &res) == 0 && linked(&root, "Société", "élodie", NULL) && finds(&root, 0, "été", '&', "élodie(app, tags)"));
    CHECK(modify(&root, params("Société", "élodie", NULL, "note", NULL), &bad) == 0 && linked(&root, "Société", "élodie", NULL));
    p = params("Société", "élodie", NULL, NULL, NULL);
    for(int i = 0; i < 2; i++){   // la première fois la clé est ajoutée, la deuxième elle est remplacée
        p.link = i == 0 ? "a.fr" : "b.fr";
        CHECK(modify(&root, p, &bad) == 0 && linked(&root, "Société", "élodie", p.link) && checkIntegrity(&root, &res) == 0);
    }
    char* text = NULL;
    CHECK(sprintfValue(&text, root) == 0);
    freeValue(&root);
    root = parse(text);
    free(text);
    CHECK(checkIntegrity(&root, &res) == 0 && linked(&root, "Société", "élodie", "b.fr") && tagged(&root, "Société", "élodie", "été"));
    freeValue(&root);
    return 0;
}

static int testPasswordHistory(void){
    JsonValue root = parse(BLANK);
    CHECK(add(&root, "a", "b", "un\"1", NULL, NULL) == 0);
    size_t bad;
    const char* next[] = {"deux\\2", "trois é"};
    for(size_t i = 0; i < COUNT(next); i++){
        CShieldParams p = params("a", "b", next[i], NULL, NULL);
        p.newPassword = 1;
        CHECK(modEntry(&root, &p, &bad) == 0 && p.pwd[0] == '\0');   // effacé une fois copié
        bt_freeCShieldParams(&p);
    }
    CShieldParams p = params("a", "b", "", NULL, NULL);
    p.newPassword = 1;
    CHECK(modify(&root, p, &bad) == API_NEW_PWD_EMPTY);
    p = params("a", "b", NULL, NULL, NULL);
    p.newPassword = 1;
    CHECK(modify(&root, p, &bad) == 1);
    CShieldEntry e;
    p = params("a", "b", NULL, NULL, NULL);
    CHECK(getCShieldPasswordHistory(&root, &e, &p) == 0 && e.nbOfOldPassword == 2);
    CHECK(same(e.pwd, "trois é") && same(e.password_history[0], "deux\\2") && same(e.password_history[1], "un\"1"));   // le plus récent d'abord
    CHECK(strlen(e.password_history_dates[0]) == 20);
    bt_freeCShieldEntry(&e);
    p.app = "z";
    CHECK(getCShieldPasswordHistory(&root, &e, &p) == API_NO_APP);
    p.app = "a";
    p.id = "z";
    CHECK(getCShieldPasswordHistory(&root, &e, &p) == API_NO_ID);
    freeValue(&root);
    return 0;
}

static int testReadEntries(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    CShieldParams p = params("Google", "main", NULL, NULL, NULL);
    CShieldEntry e;
    CHECK(getSingleEntry(&root, &e, &p) == 0 && strlen(e.created) == 20 && same(e.created, e.updated));
    bt_freeCShieldEntry(&e);
    p.show = 0;
    CHECK(getSingleEntry(&root, &e, &p) == 0 && e.pwd == NULL && same(e.note, "2FA phone"));   // sans --show : jamais lu
    bt_freeCShieldEntry(&e);
    CShieldEntry* list = NULL;
    size_t count = 0;
    p.show = 1;
    CHECK(getAllFromApp(&root, &list, &count, &p) == 0 && count == 2);
    CHECK(same(list[0].id, "main") && same(list[1].id, "pro") && same(list[1].pwd, "mdpPro") && same(list[1].app, "Google"));
    for(size_t i = 0; i < count; i++){
        bt_freeCShieldEntry(&list[i]);
    }
    free(list);
    p.app = "Nope";
    CHECK(getAllFromApp(&root, &list, &count, &p) == API_NO_APP && getSingleEntry(&root, &e, &p) == API_NO_APP);
    p.app = "Google";
    p.id = "nope";
    CHECK(getSingleEntry(&root, &e, &p) == API_NO_ID);
    freeValue(&root);
    return 0;
}

static int testAppsInfo(void){
    JsonValue root = parse(BLANK);
    CShieldAppInfo* apps = NULL;
    size_t count = 9;
    CHECK(getCShieldAllAppsInfo(&root, &apps, &count) == 0 && apps == NULL && count == 0);
    freeValue(&root);
    root = parse("{\"version\":0.1,\"apps\":{\"é\":{\"a\":{\"updated_at\":\"2026-01-02\"},\"b\":{\"updated_at\":\"2026-03-01\"},"
                 "\"c\":{\"updated_at\":\"2026-02-01\"}},\"vide\":{}}}");
    CHECK(getCShieldAllAppsInfo(&root, &apps, &count) == 0 && count == 2);
    CHECK(same(apps[0].app, "é") && apps[0].nbOfEntries == 3 && same(apps[0].ids[2], "c") && same(apps[0].updated, "2026-03-01"));
    CHECK(same(apps[1].app, "vide") && apps[1].nbOfEntries == 0 && apps[1].updated == NULL);
    for(size_t i = 0; i < count; i++){
        bt_freeCShieldAppInfo(&apps[i]);
    }
    free(apps);
    freeValue(&root);
    return 0;
}

// Ids trouvés par tags (byTags) ou par mots, séparés par des virgules, comparés à expected
static int finds(JsonValue* root, int byTags, const char* terms, char op, const char* expected){
    CShieldParams p = params(NULL, NULL, NULL, NULL, terms);
    p.tags.op = op;
    CShieldEntry* list = NULL;
    size_t count = 0;
    int state;
    if(byTags){
        state = getMatchingTags(root, &list, &count, &p);
    }else{
        p.searchedWords = p.tags;
        p.tags = (CShieldTermList){0};
        state = getMatchingWord(root, &list, &count, &p);
    }
    char ids[300] = "";
    for(size_t i = 0; i < count; i++){
        snprintf(ids + strlen(ids), sizeof(ids) - strlen(ids), "%s%s%s%s%s", i > 0 ? "," : "", list[i].id,
                 byTags ? "" : "(", byTags ? "" : list[i].matchingSrc, byTags ? "" : ")");
        bt_freeCShieldEntry(&list[i]);
    }
    free(list);
    bt_freeCShieldParams(&p);
    return state == 0 && same(ids, expected);
}

static int testFindTags(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    CHECK(finds(&root, 1, "mail", '&', "main,pro") && finds(&root, 1, "mail,perso", '&', "main") && finds(&root, 1, "mail,pro", '&', ""));
    CHECK(finds(&root, 1, "perso,pro", '|', "main,work") && finds(&root, 1, "été", '&', "élodie") && finds(&root, 1, "MAIL", '&', ""));
    freeValue(&root);
    return 0;
}

static int testFindTagsTwice(void){
    // Un JSON importé peut avoir deux fois le même tag : "a" ET "b" ne doit pas trouver une entrée qui n'a que "a"
    char* tags[] = {"a", "a"};
    char* searched[] = {"a", "b"};
    CHECK(isOneTagsMatching(tags, 2, searched, 2, '&') == 0);
    CHECK(isOneTagsMatching(tags, 2, searched, 1, '&') == 1);
    return 0;
}

static int testFindWords(void){
    JsonValue root = parse(BLANK);
    CHECK(fill(&root) == 0);
    CHECK(finds(&root, 0, "GOOGLE", '&', "main(app),pro(app)") && finds(&root, 0, "phone", '&', "main(note)"));
    CHECK(finds(&root, 0, "ÉT", '&', "élodie(app, note, tags)") && finds(&root, 0, "pro", '&', "pro(id),work(tags)"));
    CHECK(finds(&root, 0, "goo,main", '&', "main(app, id)") && finds(&root, 0, "goo,nope", '&', "") && finds(&root, 0, "nope,hub", '|', "work(app)"));
    CHECK(finds(&root, 0, "mdpGoogle", '&', ""));   // jamais de recherche dans les mots de passe
    freeValue(&root);
    CShieldParams p = params("zz", "zz", "p", "zz", "zz");
    p.link = "zz";
    CHECK(addEntry((root = parse(BLANK), &root), &p) == 0 && finds(&root, 0, "z", '&', "zz(app, id, note, link, tags)"));
    bt_freeCShieldParams(&p);
    freeValue(&root);
    return 0;
}

static int testVersions(void){
    struct { const char* json; int state; } list[] = {
        {"{\"version\":0.1}", 0}, {"{\"version\":" VERSION_CSHIELD_STR "}", 0}, {"{\"version\":99.0}", API_NEWER_VAULT},
        {"{\"version\":1}", 1}, {"{\"version\":\"0.1\"}", 1}, {"{}", 1}, {"[]", 1}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        JsonValue v = parse(list[i].json);
        CHECK_TEXT(isSupportedVersion(&v) == list[i].state, list[i].json);
        CHECK_TEXT(setVaultVersion(&v) == (list[i].state == 1), list[i].json);
        CHECK_TEXT(list[i].state == 1 || getVersionVault(v) == VERSION_CSHIELD, list[i].json);
        freeValue(&v);
    }
    // Un vault plus récent n'est jamais modifié
    JsonValue v = parse("{\"version\":99.0,\"apps\":{}}");
    CHECK(add(&v, "a", "b", "c", NULL, NULL) == 1 && writes(v, "{\"version\":99.0,\"apps\":{}}"));
    freeValue(&v);
    CHECK(isSupportedVersion(NULL) == 1 && setVaultVersion(NULL) == 1);
    return 0;
}

static int testTime(void){
    char* date = NULL;
    CHECK(getTime(&date) == 0);
    int y, mo, d, h, mi, s;
    CHECK(strlen(date) == 20 && date[19] == 'Z' && sscanf(date, "%d-%d-%dT%d:%d:%dZ", &y, &mo, &d, &h, &mi, &s) == 6);
    time_t t = time(NULL);
    struct tm* utc = gmtime(&t);
    int wait = abs((h * 60 + mi) - (utc->tm_hour * 60 + utc->tm_min)) % 1439;
    CHECK(y >= 2026 && wait <= 1);   // en UTC
    free(date);
    CHECK(getTime(NULL) == 1);
    return 0;
}

//////////////////////////////////////////// VAULT ////////////////////////////////////////////

static int testVaultNames(void){
    const char* good[] = {"perso", "café", "a b", "a.b", "A_1-2", "日本"};
    const char* bad[] = {"", ".", "..", ".a", "-a", "a/b", "a\\b", "a:b", "a*", "a?", "a\"", "a<", "a>", "a|b"};
    for(size_t i = 0; i < COUNT(good); i++){
        CHECK_TEXT(isValidVaultName(good[i]) == 1, good[i]);
    }
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(isValidVaultName(bad[i]) == 0 && initNewBlankVault((char*)bad[i]) == 2, bad[i]);
    }
    CHECK(isValidVaultName(NULL) == 0 && initNewBlankVault(NULL) == 1 && countFiles("vaults", "") == 0);
    return 0;
}

static int testFileNameToVault(void){
    struct { const char* file; const char* vault; } list[] = {
        {"perso.cshield", "perso"}, {"a.b.cshield", "a.b"}, {".cshield", NULL}, {"perso", NULL}, {"perso.json", NULL},
        {"perso.cshield.tmp", NULL}, {"perso.cshieldx", NULL}, {"", NULL}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        char* name = NULL;
        int state = parseVaultName(&name, list[i].file);
        CHECK_TEXT(list[i].vault == NULL ? state == 1 && name == NULL : state == 0 && same(name, list[i].vault), list[i].file);
        free(name);
    }
    return 0;
}

static int testNewVault(void){
    CHECK(initNewBlankVault("café") == 0 && vaultAlreadyCreated("café", NULL) == 1 && vaultAlreadyCreated("cafe", NULL) == 0);
    CHECK(initNewBlankVault("café") == 3);
    char* path = NULL;
    CHECK(getVaultPathFromName(&path, "café") == 0);
    JsonValue v = initCsonFromFile(path);
    CShieldIntegrityRes res;
    CHECK(checkIntegrity(&v, &res) == 0 && getVersionVault(v) == VERSION_CSHIELD);
    freeValue(&v);
    free(path);
    CHECK(vaultAlreadyCreated(NULL, NULL) == -1 && vaultAlreadyCreated("a", "absent") == -1 && vaultAlreadyCreated("café", "log") == 0);
    return 0;
}

static int testReadWriteVault(void){
    uint8_t* data = NULL;
    size_t size = 0;
    CHECK(writeVault((const uint8_t*)"a\0\r\n\x1Az", 6, "vaults/a.cshield") == 0 && writeVault((const uint8_t*)"nouveau", 7, "vaults/a.cshield") == 0);
    CHECK(readVault(&data, &size, "vaults/a.cshield") == 0 && size == 7 && memcmp(data, "nouveau", 7) == 0);
    free(data);
    data = NULL;
    CHECK(writeVault((const uint8_t*)"a\0\r\n\x1Az", 6, "vaults/a.cshield") == 0);
    CHECK(readVault(&data, &size, "vaults/a.cshield") == 0 && size == 6 && memcmp(data, "a\0\r\n\x1Az", 6) == 0);   // octets tels quels
    free(data);
    data = NULL;
    CHECK(writeText("vaults/vide", "") == 0 && readVault(&data, &size, "vaults/vide") == 1);
    CHECK(readVault(&data, &size, "vaults/absent") == 1 && readVault(&data, &size, "vaults") == 1 && data == NULL);
    CHECK(writeVault(NULL, 5, "vaults/a") == 1 && writeVault((const uint8_t*)"a", 0, "vaults/a") == 1 && writeVault((const uint8_t*)"a", 1, NULL) == 1);
    CHECK(writeVault((const uint8_t*)"a", 1, "absent/a") == 1 && countFiles("vaults", ".tmp") == 0);
    CHECK(getSizeFromPath("vaults/a.cshield", &size) == 0 && size == 6 && getSizeFromPath("vaults/absent", &size) == 1);
    return 0;
}

static int testTooBig(void){
    // Un fichier de 64 Mo + 1 octet est refusé avant d'être lu
    FILE* f = fopen("vaults/gros.cshield", "wb");
    CHECK(f != NULL && fseek(f, 64L * 1024 * 1024, SEEK_SET) == 0 && fputc('x', f) == 'x' && fclose(f) == 0);
    uint8_t* data = NULL;
    size_t size = 0;
    CHECK(readVault(&data, &size, "vaults/gros.cshield") == 2 && data == NULL);
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("gros", MASTER, &s) == CS_ERR_TOO_BIG && s == NULL);
    return 0;
}

static int testEraseVault(void){
    char* big = (char*)calloc(10000, 1);
    CHECK(writeBytes("vaults/a", big, 10000) == 0 && eraseVault("vaults/a") == 0 && !exists("vaults/a"));
    CHECK(writeText("vaults/a", "") == 0 && eraseVault("vaults/a") == 0 && !exists("vaults/a"));
    CHECK(eraseVault("vaults/absent") == 1);
    free(big);
    return 0;
}

static int testRenameCopyVault(void){
    CHECK(makeVault("a", 1) == 0);
    CHECK(copyVault("a", "é") == 0 && renameVault("a", "b") == 0);
    CHECK(vaultAlreadyCreated("a", NULL) == 0 && vaultHolds("b", MASTER, "Google", "main", "mdpGoogle") && vaultHolds("é", MASTER, "Google", "main", "mdpGoogle"));
    CHECK(renameVault("absent", "c") == 1 && copyVault("absent", "c") == 1 && vaultAlreadyCreated("c", NULL) == 0);
    return 0;
}

static int testListVaults(void){
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 9;
    CHECK(getAllVaultNameAndSize(&names, &sizes, &count) == 0 && names == NULL && count == 0);
    CHECK(makeVault("a", 0) == 0 && makeVault("café", 1) == 0 && writeText("vaults/autre.json", "{}") == 0);
    CHECK(getAllVaultNameAndSize(&names, &sizes, &count) == 0 && count == 2);
    size_t accent = same(names[0], "a") ? 1 : 0;   // l'ordre dépend du système
    CHECK(same(names[accent], "café") && same(names[1 - accent], "a") && sizes[accent] > sizes[1 - accent] && sizes[1 - accent] > 81);
    bt_deepFree(count, (void**)names);
    free(sizes);
    return 0;
}

#define ENTRY(password, tags, history) "{\"password\":" password ",\"note\":\"\",\"tags\":" tags ",\"password_history\":" history \
                                       ",\"created_at\":\"c\",\"updated_at\":\"u\"}"
#define VAULT(entry) "{\"version\":0.1,\"apps\":{\"A\":{\"I\":" entry "}}}"

static int testIntegrity(void){
    struct { const char* json; const char* message; const char* app; const char* id; const char* field; } bad[] = {
        {"[]", "The vault root is not an object", NULL, NULL, NULL},
        {"{\"apps\":{}}", "Key not found", NULL, NULL, "version"},
        {"{\"version\":1,\"apps\":{}}", "The value is not a decimal", NULL, NULL, "version"},
        {"{\"version\":99.5,\"apps\":{}}", "The vault was written by a newer version of CShield", NULL, NULL, "version"},
        {"{\"version\":0.1}", "Key not found", NULL, NULL, "apps"},
        {"{\"version\":0.1,\"apps\":[]}", "The value is not an object", NULL, NULL, "apps"},
        {"{\"version\":0.1,\"apps\":{\"A\":1}}", "The app is not an object", "A", NULL, NULL},
        {VAULT("[]"), "The ID is not an object", "A", "I", NULL},
        {VAULT("{}"), "Key not found", "A", "I", "password"},
        {VAULT(ENTRY("1", "[]", "[]")), "The value is not a string", "A", "I", "password"},
        {VAULT("{\"password\":\"\",\"note\":\"\",\"created_at\":\"\",\"updated_at\":\"\"}"), "Key not found", "A", "I", "tags"},
        {VAULT(ENTRY("\"\"", "{}", "[]")), "The value is not an array", "A", "I", "tags"},
        {VAULT(ENTRY("\"\"", "[\"a\",1]", "[]")), "One of the tags is not a string", "A", "I", "tags"},
        {VAULT(ENTRY("\"\"", "[]", "null")), "The value is not an array", "A", "I", "password_history"},
        {VAULT(ENTRY("\"\"", "[]", "[1]")), "One of the old passwords is invalid", "A", "I", "password_history"},
        {VAULT(ENTRY("\"\"", "[]", "[{\"password\":\"\"}]")), "One of the old passwords is invalid", "A", "I", "password_history"},
        {VAULT(ENTRY("\"\"", "[]", "[{\"password\":\"\",\"changed_at\":1}]")), "One of the old passwords is invalid", "A", "I", "password_history"},
        {VAULT("{\"password\":\"\",\"note\":\"\",\"tags\":[],\"password_history\":[],\"created_at\":\"\",\"updated_at\":\"\",\"x\":1}"),
         "Too many values inside the entry", "A", "I", NULL},
        {VAULT("{\"password\":\"\",\"note\":\"\",\"link\":\"\",\"tags\":[],\"password_history\":[],\"created_at\":\"\",\"updated_at\":\"\",\"x\":1}"),
         "Too many values inside the entry", "A", "I", NULL},
        {VAULT("{\"password\":\"\",\"note\":\"\",\"link\":1,\"tags\":[],\"password_history\":[],\"created_at\":\"\",\"updated_at\":\"\"}"),
         "The value is not a string", "A", "I", "link"}
    };
    CShieldIntegrityRes res;
    for(size_t i = 0; i < COUNT(bad); i++){
        JsonValue v = parse(bad[i].json);
        CHECK_TEXT(checkIntegrity(&v, &res) == 2 && same(res.integrityErrorMsg, bad[i].message), bad[i].json);
        CHECK_TEXT(bad[i].app == NULL ? res.appConcerned == NULL : same(res.appConcerned, bad[i].app), bad[i].json);
        CHECK_TEXT(bad[i].id == NULL ? res.idConcerned == NULL : same(res.idConcerned, bad[i].id), bad[i].json);
        CHECK_TEXT(bad[i].field == NULL ? res.fieldConcerned == NULL : same(res.fieldConcerned, bad[i].field), bad[i].json);
        freeValue(&v);
    }
    const char* good[] = {BLANK, REF_VAULT_JSON, VAULT(ENTRY("\"p\"", "[\"a\"]", "[{\"password\":\"o\",\"changed_at\":\"d\"}]"))};
    for(size_t i = 0; i < COUNT(good); i++){
        JsonValue v = parse(good[i]);
        CHECK_TEXT(checkIntegrity(&v, &res) == 0 && res.integrityErrorMsg == NULL, good[i]);
        freeValue(&v);
    }
    CHECK(checkIntegrity(NULL, &res) == 1);
    return 0;
}

static int testVaultPermissions(void){
#ifdef _WIN32
    return SKIPPED;
#else
    struct stat infos;
    mode_t old = umask(0077);   // comme main dans cli.c et gui_main.c
    CHECK(writeText("vaults/a", "abc") == 0 && chmod("vaults/a", 0600) == 0);
    int code = AES_GCM_Encrypt_File("vaults/a", MASTER, 1);
    umask(old);
    CHECK(code == AES_OK && stat("vaults/a", &infos) == 0);
    explain("droits %o", (unsigned)(infos.st_mode & 0777));
    CHECK((infos.st_mode & 0777) == 0600);
    return 0;
#endif
}

static int testVaultDiskFull(void){
#ifdef _WIN32
    return SKIPPED;
#else
    CHECK(makeVault("perso", 1) == 0);
    uint8_t* big = (uint8_t*)calloc(200000, 1);
    struct rlimit old, small;
    signal(SIGXFSZ, SIG_IGN);
    CHECK(getrlimit(RLIMIT_FSIZE, &old) == 0);
    small = old;
    small.rlim_cur = 100000;   // plus aucun fichier au-delà : comme un disque plein
    CHECK(setrlimit(RLIMIT_FSIZE, &small) == 0);
    int state = writeVault(big, 200000, "vaults/perso.cshield");
    setrlimit(RLIMIT_FSIZE, &old);
    free(big);
    CHECK(state == 1 && countFiles("vaults", ".tmp") == 0 && vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
#endif
}

static int testVaultReadOnly(void){
#ifdef _WIN32
    return SKIPPED;
#else
    if(geteuid() == 0){
        return SKIPPED;   // root écrit partout
    }
    CHECK(makeVault("perso", 1) == 0);
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
    chmod("vaults", 0500);
    CsStatus save = cs_sessionSave(s, 1), create = cs_vaultCreate("b", MASTER, 1), copy = cs_vaultCopy("perso", "c");
    chmod("vaults", 0700);
    cs_sessionClose(s);
    CHECK(save == CS_ERR_SYSTEM && create == CS_ERR_SYSTEM && copy == CS_ERR_SYSTEM && countFiles("vaults", "") == 1);
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
#endif
}

static int testVaultPipe(void){
#ifdef _WIN32
    return SKIPPED;
#else
    CHECK(mkfifo("vaults/tube.cshield", 0600) == 0);
    int fd = open("vaults/tube.cshield", O_RDWR);   // garde le tube ouvert : fopen ne bloque pas
    uint8_t* data = NULL;
    size_t size = 0;
    int state = readVault(&data, &size, "vaults/tube.cshield");
    close(fd);
    CHECK(state == 1 && data == NULL);
    return 0;
#endif
}

static int testVaultLocked(void){
#ifndef _WIN32
    return SKIPPED;   // sous Linux, un fichier ouvert ailleurs peut être remplacé
#else
    CHECK(makeVault("perso", 1) == 0);
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
    HANDLE lock = CreateFileA("vaults/perso.cshield", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(lock != INVALID_HANDLE_VALUE);
    CsStatus save = cs_sessionSave(s, 1);
    CloseHandle(lock);
    CHECK(save == CS_ERR_SYSTEM && countFiles("vaults", ".tmp") == 0);
    CHECK(cs_sessionSave(s, 1) == CS_OK);   // une fois libéré, la sauvegarde marche
    cs_sessionClose(s);
    return 0;
#endif
}

//////////////////////////////////////////// BACKUP ////////////////////////////////////////////
// Par défaut, les tests tournent sans sauvegarde (backups = 0) : setBackups les active

#define NEW_PASSWORD "Nouveau456?"

static int setBackups(int number){
    CShieldConf conf;
    if(readConfStruct(&conf)){
        return 1;
    }
    conf.backups = number;
    int state = setUpNewConf(conf);
    bt_freeCShieldConf(&conf);
    return state;
}

// Chemin de la sauvegarde du jour day, ou du dossier des sauvegardes du vault si day vaut NULL. Écrasé à chaque appel
static const char* backupPath(const char* vault, const char* day){
    static char path[1500];
    char* folder = NULL;
    path[0] = '\0';
    if(getBackupsPathFromVaultName(&folder, vault) == 0){
        if(day == NULL){
            snprintf(path, sizeof(path), "%s", folder);
        }else{
            snprintf(path, sizeof(path), "%s/%s.cshield", folder, day);
        }
    }
    free(folder);
    return path;
}

// Copie le vault, tel qu'il est, comme sauvegarde du jour day
static int addBackup(const char* vault, const char* day){
    makeFolder("vaults/.backups");
    makeFolder(backupPath(vault, NULL));
    char* path = NULL;
    size_t size = 0;
    if(getVaultPathFromName(&path, vault)){
        return 1;
    }
    char* data = readBytes(path, &size);
    int bad = data == NULL || writeBytes(backupPath(vault, day), data, size);
    free(data);
    free(path);
    return bad;
}

static int backupOpens(const char* vault, const char* day, const char* password){
    uint8_t* encrypted = NULL;
    uint8_t* clear = NULL;
    size_t encryptedSize = 0, clearSize = 0;
    int ok = readVault(&encrypted, &encryptedSize, backupPath(vault, day)) == 0 &&
             AES_GCM_Decrypt(&clear, &clearSize, encrypted, encryptedSize, (char*)password) == AES_OK;
    free(encrypted);
    free(clear);
    return ok;
}

// Nombre de sauvegardes du vault, -1 si son dossier n'existe pas
static int countBackups(const char* vault){
    return countFiles(backupPath(vault, NULL), ".cshield");
}

// Jour de la sauvegarde la plus récente ("" : aucune)
static const char* lastBackup(const char* vault){
    static char day[11];
    char** names = NULL;
    size_t count = 0;
    day[0] = '\0';
    if(getAllBackupsFromVault(backupPath(vault, NULL), &names, NULL, &count) == 0 && count > 0){
        snprintf(day, sizeof(day), "%.10s", names[0]);
    }
    bt_deepFree(count, (void**)names);
    return day;
}

// Ajoute une entrée au vault perso, pour le distinguer de ses sauvegardes
static int changePerso(void){
    CsSession* s = NULL;
    int bad = cs_sessionOpen("perso", MASTER, &s) != CS_OK || add(cs_sessionRoot(s), "Steam", "main", "s3", NULL, NULL) != 0 || cs_sessionSave(s, 1) != CS_OK;
    cs_sessionClose(s);
    return bad;
}

static int testBackupCreate(void){
    CHECK(makeVault("perso", 1) == 0 && makeVault("café", 0) == 0);
    CHECK(createBackup("perso") == 0 && !exists("vaults/.backups"));   // backups = 0
    CHECK(setBackups(5) == 0 && createBackup("perso") == 0 && createBackup("café") == 0);
    CHECK(countBackups("perso") == 1 && countBackups("café") == 1 && isValidDate(lastBackup("perso")) == 1);
    CHECK(backupOpens("perso", lastBackup("perso"), MASTER) && backupOpens("café", lastBackup("café"), MASTER));

    // Le même jour, la première copie est gardée
    size_t size = 0, sizeAfter = 0;
    char* first = readBytes(backupPath("perso", lastBackup("perso")), &size);
    CHECK(changePerso() == 0 && createBackup("perso") == 0 && countBackups("perso") == 1);
    char* after = readBytes(backupPath("perso", lastBackup("perso")), &sizeAfter);
    CHECK(first != NULL && after != NULL && size == sizeAfter && memcmp(first, after, size) == 0);
    free(first);
    free(after);

    // .backups n'est pas un vault
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 0;
    CHECK(getAllVaultNameAndSize(&names, &sizes, &count) == 0 && count == 2);
    bt_deepFree(count, (void**)names);
    free(sizes);
    return 0;
}

static int testBackupImpossible(void){
    CHECK(makeVault("perso", 1) == 0 && setBackups(5) == 0);
    CHECK(createBackup("absent") == 1 && countBackups("absent") == 0);
    emptyBackups();
    CHECK(writeText("vaults/.backups", "un fichier") == 0);
    CHECK(createBackup("perso") == 1 && vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
}

static int testBackupNewest(void){
    const char* days[] = {"2020-01-01", "2021-05-05", "2019-12-31", "2022-02-02", "2020-06-06"};
    CHECK(makeVault("perso", 1) == 0 && setBackups(3) == 0);
    for(size_t i = 0; i < COUNT(days); i++){
        CHECK_TEXT(addBackup("perso", days[i]) == 0, days[i]);
    }
    CHECK(writeText("vaults/.backups/perso/notes.txt", "a moi") == 0 && changePerso() == 0);
    CHECK(createBackup("perso") == 0 && countBackups("perso") == 3);
    CHECK(strcmp(lastBackup("perso"), "2022-02-02") > 0);   // celle d'aujourd'hui
    CHECK(exists(backupPath("perso", "2022-02-02")) && exists(backupPath("perso", "2021-05-05")) && exists("vaults/.backups/perso/notes.txt"));
    CHECK(setBackups(0) == 0 && createBackup("perso") == 0 && countBackups("perso") == 3);   // 0 n'efface rien
    return 0;
}

// Vault pas modifié depuis la dernière sauvegarde : pas de nouvelle copie
static int testBackupUnchanged(void){
    CHECK(makeVault("café", 1) == 0 && setBackups(5) == 0 && addBackup("café", "2020-01-01") == 0 && addBackup("café", "2020-01-02") == 0);
    CHECK(createBackup("café") == 0 && countBackups("café") == 2);
    // Dans le doute (dernière sauvegarde illisible), la copie est faite
    CHECK(writeText(backupPath("café", "2020-01-02"), "") == 0 && createBackup("café") == 0 && countBackups("café") == 3);
    CHECK(backupOpens("café", lastBackup("café"), MASTER));
    // Vault modifié : comparé à la dernière sauvegarde, pas à une plus ancienne
    CHECK(makeVault("perso", 1) == 0 && addBackup("perso", "2020-01-01") == 0 && changePerso() == 0 && addBackup("perso", "2020-01-02") == 0);
    CHECK(createBackup("perso") == 0 && countBackups("perso") == 2);
    CHECK(restorBackup("perso", "2020-01-01", MASTER) == 0 && createBackup("perso") == 0 && countBackups("perso") == 3);
    return 0;
}

static int testBackupList(void){
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 9;
    CHECK(makeVault("café", 1) == 0);
    CHECK(getAllBackupsFromVault(backupPath("café", NULL), &names, &sizes, &count) == 0 && names == NULL && sizes == NULL && count == 0);
    CHECK(addBackup("café", "2026-01-31") == 0 && addBackup("café", "2026-12-01") == 0 && addBackup("café", "2025-12-31") == 0);
    char path[1600];
    const char* others[] = {"notes.txt", "2026-01-01.txt", "a.cshield"};
    for(size_t i = 0; i < COUNT(others); i++){
        snprintf(path, sizeof(path), "%s/%s", backupPath("café", NULL), others[i]);
        CHECK_TEXT(writeText(path, "x") == 0, others[i]);
    }
    CHECK(getAllBackupsFromVault(backupPath("café", NULL), &names, &sizes, &count) == 0 && count == 3);
    CHECK(same(names[0], "2026-12-01.cshield") && same(names[1], "2026-01-31.cshield") && same(names[2], "2025-12-31.cshield"));
    CHECK(sizes[0] > 81 && sizes[0] == sizes[1] && sizes[1] == sizes[2]);
    bt_deepFree(count, (void**)names);
    free(sizes);
    return 0;
}

static int testBackupErase(void){
    CHECK(eraseAllBackups("absent") == 0);
    CHECK(makeVault("perso", 1) == 0 && makeVault("café", 0) == 0);
    CHECK(addBackup("perso", "2026-01-01") == 0 && addBackup("perso", "2026-01-02") == 0 && addBackup("café", "2026-01-01") == 0);
    CHECK(eraseAllBackups("perso") == 0 && countBackups("perso") == -1 && countBackups("café") == 1);   // -1 : le dossier aussi
    CHECK(eraseAllBackups("café") == 0 && countBackups("café") == -1);
    CHECK(addBackup("perso", "2026-01-01") == 0 && writeText("vaults/.backups/perso/notes.txt", "a moi") == 0);
    CHECK(eraseAllBackups("perso") == 0 && countBackups("perso") == 0 && exists("vaults/.backups/perso/notes.txt"));
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
}

static int testBackupRename(void){
    CHECK(renameBackups("absent", "autre") == 0);
    CHECK(makeVault("perso", 1) == 0 && addBackup("perso", "2026-01-01") == 0);
    CHECK(renameBackups("perso", "café") == 0 && countBackups("perso") == -1 && backupOpens("café", "2026-01-01", MASTER));
    // Un dossier vide au nouveau nom est remplacé, un dossier qui contient quelque chose n'est pas touché
    CHECK(makeFolder("vaults/.backups/vide") == 0 && renameBackups("café", "vide") == 0 && countBackups("vide") == 1);
    CHECK(makeFolder("vaults/.backups/pris") == 0 && writeText("vaults/.backups/pris/notes.txt", "a moi") == 0);
    CHECK(renameBackups("vide", "pris") == 1 && countBackups("vide") == 1 && exists("vaults/.backups/pris/notes.txt"));
    return 0;
}

static int testBackupPassword(void){
    CHECK(changePasswordBackups("absent", MASTER, NEW_PASSWORD, 1) == 0);
    CHECK(makeVault("café", 1) == 0 && addBackup("café", "2026-01-01") == 0 && addBackup("café", "2026-01-03") == 0);
    CHECK(changePasswordBackups("café", MASTER, NEW_PASSWORD, 1) == 0);
    CHECK(backupOpens("café", "2026-01-01", NEW_PASSWORD) && backupOpens("café", "2026-01-03", NEW_PASSWORD) && !backupOpens("café", "2026-01-01", MASTER));
    // Une sauvegarde abîmée n'empêche pas de changer les autres
    CHECK(writeText(backupPath("café", "2026-01-02"), "abime") == 0);
    CHECK(changePasswordBackups("café", NEW_PASSWORD, MASTER, 1) == 1);
    CHECK(backupOpens("café", "2026-01-01", MASTER) && backupOpens("café", "2026-01-03", MASTER));
    char* damaged = readBytes(backupPath("café", "2026-01-02"), NULL);
    CHECK(same(damaged, "abime"));
    free(damaged);
    return 0;
}

static int testBackupRestore(void){
    CHECK(makeVault("perso", 1) == 0 && addBackup("perso", "2026-01-01") == 0 && changePerso() == 0);
    CHECK(writeText(backupPath("perso", "2026-01-02"), "abime") == 0);
    // Refusé : le vault n'est pas modifié
    const char* bad[] = {"2026-01-03", "", "../../perso", "01-01-2026", "2026-13-01"};
    for(size_t i = 0; i < COUNT(bad); i++){
        CHECK_TEXT(restorBackup("perso", bad[i], MASTER) == 2, bad[i]);
    }
    CHECK(restorBackup("absent", "2026-01-01", MASTER) == 2 && restorBackup("perso", "2026-01-01", "faux") == 3 && restorBackup("perso", "2026-01-02", MASTER) == 1);
    CHECK(vaultHolds("perso", MASTER, "Steam", "main", "s3") && vaultAlreadyCreated("absent", NULL) == 0);
    // Restauré, et la sauvegarde est toujours là
    CHECK(restorBackup("perso", "2026-01-01", MASTER) == 0 && backupOpens("perso", "2026-01-01", MASTER));
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle") && !vaultHolds("perso", MASTER, "Steam", "main", "s3"));
    // Vault perdu, avec un accent
    CHECK(renameVault("perso", "café") == 0 && renameBackups("perso", "café") == 0 && writeText("vaults/x", "") == 0);
    emptyFolder("vaults");
    CHECK(vaultAlreadyCreated("café", NULL) == 0 && restorBackup("café", "2026-01-01", MASTER) == 0);
    CHECK(vaultHolds("café", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
}

// Les mêmes opérations par la couche du GUI (gui_session.c)
static int testBackupSession(void){
    int failed = -1;
    CHECK(makeVault("perso", 1) == 0 && addBackup("perso", "2026-01-01") == 0 && changePerso() == 0);

    // Restaurer : refusé sans toucher au vault, puis réussi
    CHECK(cs_vaultRestore("../perso", "2026-01-01", MASTER) == CS_ERR_INVALID_NAME && cs_vaultRestore("perso", "2026-01-01", "") == CS_ERR_EMPTY_PASSWORD);
    CHECK(cs_vaultRestore("perso", "2026-01-02", MASTER) == CS_ERR_NOT_FOUND && cs_vaultRestore("perso", "2026-01-01", "faux") == CS_ERR_BAD_PASSWORD);
    CHECK(vaultHolds("perso", MASTER, "Steam", "main", "s3"));
    CHECK(cs_vaultRestore("perso", "2026-01-01", MASTER) == CS_OK && !vaultHolds("perso", MASTER, "Steam", "main", "s3"));

    // Changer le mot de passe : la sauvegarde suit. Une sauvegarde abîmée est signalée, le vault est changé quand même
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK && cs_sessionChangePassword(s, NEW_PASSWORD, 1, &failed) == CS_OK && failed == 0);
    CHECK(backupOpens("perso", "2026-01-01", NEW_PASSWORD) && !backupOpens("perso", "2026-01-01", MASTER));
    CHECK(writeText(backupPath("perso", "2026-01-02"), "abime") == 0 && cs_sessionChangePassword(s, MASTER, 1, &failed) == CS_OK && failed == 1);
    cs_sessionClose(s);
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle") && backupOpens("perso", "2026-01-01", MASTER));

    // Renommer : les sauvegardes suivent, ou restent si leur nouveau dossier est déjà pris
    CHECK(cs_vaultRename("perso", "café", &failed) == CS_OK && failed == 0 && countBackups("perso") == -1 && countBackups("café") == 2);
    CHECK(makeFolder("vaults/.backups/pris") == 0 && writeText("vaults/.backups/pris/notes.txt", "a moi") == 0);
    CHECK(cs_vaultRename("café", "pris", &failed) == CS_OK && failed == 1 && countBackups("café") == 2);
    CHECK(cs_vaultRename("pris", "café", &failed) == CS_OK && countBackups("café") == 2);

    // Supprimer : un mauvais mot de passe n'efface aucune sauvegarde, le bon les efface toutes
    CHECK(cs_vaultRemove("café", "faux", NULL, NULL, &failed) == CS_ERR_BAD_PASSWORD && countBackups("café") == 2);
    CHECK(cs_vaultRemove("café", MASTER, NULL, NULL, &failed) == CS_OK && failed == 0 && countBackups("café") == -1);
    return 0;
}

//////////////////////////////////////////// DISPLAY ////////////////////////////////////////////

static int testMessages(void){
    bt_setFancy(0);
    CHECK(bt_isFancy() == 0 && same(bt_sym("é", "e"), "e"));
    outputStart();
    print_ERR("a %d", 1);
    print_WRN("b %s", "%s");
    print_INF("c");
    print_SUC("d");
    printf_RGB(1, 2, 3, "e%c", '\n');
    CHECK(same(output(), "[ERR] a 1\n[WRN] b %s\n[INF] c\n[SUC] d\ne\n"));
    outputStart();
    bt_printPromptPassword("perso", NULL, "Master password");
    bt_printPromptPassword("github", "bob", NULL);
    bt_printPromptConfirm("Accept", 1);
    bt_printPromptConfirm(NULL, 0);
    bt_printPromptText(NULL, "Name");
    CHECK(same(output(), "[PWD] perso - Master password : [PWD] github / bob - Password : [ASK] Accept ? [Y/n] : [ASK] Accept ? [y/N] : [ENT] Name : "));
    bt_setFancy(1);
    outputStart();
    print_ERR("a");
    fflush(stdout);
    char* raw = readBytes("stdout.txt", NULL);
    CHECK(strstr(raw, "\033[38;2;255;0;0m") != NULL && strstr(raw, "✗") != NULL && strstr(raw, "\033[0m") != NULL);
    free(raw);
    return 0;
}

// Colonnes d'une ligne UTF-8 (un caractère = une colonne)
static size_t columns(const char* line, size_t length){
    size_t n = 0;
    for(size_t i = 0; i < length; i++){
        n += ((unsigned char)line[i] & 0xC0) != 0x80;
    }
    return n;
}

// Le dernier affichage est un cadre bien fermé : lignes de même largeur, max au plus
static int framed(size_t max){
    const char* text = output();
    size_t width = 0;
    int lines = 0;
    for(const char* c = text; *c != '\0'; ){
        size_t length = strcspn(c, "\n");
        size_t n = columns(c, length);
        while(length > 0 && c[length - 1] == ' '){
            length--;
            n--;
        }
        if(length > 0){
            if(width == 0){
                width = n;
            }
            if(n != width || n > max){
                explain("ligne de %d colonnes au lieu de %d : %.*s", (int)n, (int)width, (int)length, c);
                return 0;
            }
            lines++;
        }
        c += strcspn(c, "\n");
        c += *c == '\n';
    }
    return lines >= 3;
}

static void setColumns(const char* value){
#ifdef _WIN32
    _putenv_s("COLUMNS", value);
#else
    setenv("COLUMNS", value, 1);
#endif
}

// Une entrée remplie avec des textes longs, des accents et des caractères de contrôle
static CShieldEntry displayEntry(char** tags, char** old, char** dates){
    CShieldEntry e = {0};
    e.app = "Société \033[31m\nGénérale";
    e.id = "élodie";
    e.pwd = "MotDePasseTrèsSecret";
    e.note = "une note assez longue pour passer à la ligne, avec des accents é à ü et\tune tabulation, puis encore un peu de texte";
    e.link = "https://www.exemple.fr/une/adresse/assez/longue/pour/passer/a/la/ligne?page=1&langue=fr#bas";
    e.tags = tags;
    e.nbOfTags = 3;
    e.created = "2026-01-02T03:04:05Z";
    e.updated = "2026-11-10T09:41:55Z";
    e.matchingSrc = "id, note";
    e.password_history = old;
    e.password_history_dates = dates;
    e.nbOfOldPassword = 2;
    return e;
}

static int testBoxes(void){
    char* tags[] = {"mail", "été", "un tag vraiment très long pour une colonne"};
    char* old[] = {"ancien2", "ancien1"};
    char* dates[] = {"2026-10-01T00:00:00Z", "2026-05-01T00:00:00Z"};
    CShieldEntry list[2] = {displayEntry(tags, old, dates), displayEntry(tags, old, dates)};
    char* ids[] = {"a", "élodie"};
    CShieldAppInfo apps[] = {{"Google", ids, 2, "2026-11-10T09:41:55Z"}, {"Vide", NULL, 0, NULL}};
    char* names[] = {"perso", "café"};
    size_t sizes[] = {100, 5000000};
    char* backups[] = {"2026-12-30.cshield", "2026-01-02.cshield"};
    CShieldLogAction actions[] = {{'+', "2026-01-01 10:00:00", "café", "Add new entry"}, {'x', "2026-01-02 10:00:00", "perso", "Vault removed"}};
    CShieldLogError errors[] = {{"2026-01-01 10:00:00", "include/common/bt_vault.c:12 readVault()", "une raison assez longue pour passer à la ligne suivante du tableau"}};
    const char* widths[] = {"200", "100", "80", "50"};
    for(size_t w = 0; w < COUNT(widths); w++){
        setColumns(widths[w]);
        size_t max = (size_t)atoi(widths[w]);
        bt_setFancy(1);
#define BOX(call, text) do{ \
    outputStart(); \
    CHECK_TEXT((call) == 0, widths[w]); \
    CHECK_TEXT(framed(max), widths[w]); \
    CHECK_TEXT(max < 80 || strstr(output(), text) != NULL, widths[w]);   /* étroit : le titre est coupé */ \
}while(0)
        BOX(bt_boxSingleEntry(&list[0], 0), "élodie");
        CHECK(strstr(shown, "MotDePasse") == NULL && strchr(shown, '\033') == NULL && strchr(shown, '\t') == NULL);
        BOX(bt_boxSingleEntry(&list[0], 1), "MotDePasseTrèsSecret");
        CHECK(max < 120 || strstr(shown, list[0].link) != NULL);   // jamais coupé : une seule ligne quand il y a la place
        CHECK(strstr(shown, "#bas") != NULL);
        BOX(bt_boxMultiEntry(list, 2, 0), "élo");
        CHECK(max < 80 || strstr(shown, "https:") != NULL);
        CHECK(strstr(shown, "MotDePasse") == NULL);
        BOX(bt_boxTagsMatching(list, 2, 0, tags, 2, '&'), "AND");
        BOX(bt_boxWordMatching(list, 2, 0, tags, 2, '|'), "OR");
        BOX(bt_boxVaults(names, sizes, 2), "2 vaults");
        BOX(bt_boxBackups("café", backups, sizes, 2), "2 backups");
        BOX(bt_boxApps(apps, 2), "2 apps");
        BOX(bt_boxActionLog(actions, 2, 5), "2 of 5 actions");
        BOX(bt_boxErrorLog(errors, 1, 1), "1 error");
        BOX(bt_boxPwdHistory(&list[0], 0), "3 passwords");
        CHECK(strstr(shown, "ancien") == NULL && strstr(shown, "MotDePasse") == NULL);
    }
    setColumns("100");
    outputStart();
    CHECK(bt_boxPwdHistory(&list[0], 1) == 0 && strstr(output(), "ancien1") != NULL && strstr(shown, "ancien2") != NULL);
    CHECK(strstr(shown, "153 days") != NULL);   // du 1er mai au 1er octobre
    // Aucun lien : pas de colonne Link. Un seul suffit pour la voir
    list[0].link = "";
    list[1].link = NULL;
    outputStart();
    CHECK(bt_boxMultiEntry(list, 2, 0) == 0 && bt_boxTagsMatching(list, 2, 0, tags, 2, '&') == 0 && bt_boxWordMatching(list, 2, 0, tags, 2, '|') == 0);
    CHECK(strstr(output(), "Link") == NULL);
    list[1].link = "youtube.com";
    outputStart();
    CHECK(bt_boxMultiEntry(list, 2, 0) == 0 && strstr(output(), "Link") != NULL && strstr(shown, "youtube.com") != NULL);
    return 0;
}

static int testSimpleBoxes(void){
    // Sans fancy : que de l'ASCII (les données ici n'ont pas d'accent) et aucun code couleur
    char* tags[] = {"mail", "b", "c"};
    CShieldEntry e = displayEntry(tags, tags, tags);
    e.app = "Google";
    e.id = "main";
    e.pwd = "MotDePasse";
    e.note = "note";
    char* dates[] = {"2026-10-01T00:00:00Z", "2026-05-01T00:00:00Z"};
    e.password_history_dates = dates;
    CShieldAppInfo app = {"Google", tags, 3, "2026-11-10T09:41:55Z"};
    size_t sizes[] = {100, 5000, 0};
    CShieldLogAction action = {'+', "2026-01-01 10:00:00", "perso", "Add new entry"};
    CShieldLogError error = {"2026-01-01 10:00:00", "a.c:1 f()", "raison"};
    bt_setFancy(0);
    outputStart();
    CHECK(bt_boxSingleEntry(&e, 0) == 0 && bt_boxMultiEntry(&e, 1, 0) == 0 && bt_boxTagsMatching(&e, 1, 0, tags, 2, '&') == 0);
    CHECK(bt_boxWordMatching(&e, 1, 0, tags, 2, '|') == 0 && bt_boxVaults(tags, sizes, 3) == 0 && bt_boxApps(&app, 1) == 0);
    CHECK(bt_boxBackups("perso", tags, sizes, 3) == 0);
    CHECK(bt_boxActionLog(&action, 1, 1) == 0 && bt_boxErrorLog(&error, 1, 1) == 0 && bt_boxPwdHistory(&e, 0) == 0);
    fflush(stdout);
    char* raw = readBytes("stdout.txt", NULL);
    for(char* c = raw; *c != '\0'; c++){
        explain("octet %02X, avant : %.40s", (unsigned char)*c, c);
        CHECK((*c >= 32 && *c < 127) || *c == '\n' || *c == '\r');
    }
    CHECK(strstr(raw, "[+] 2026-01-01 10:00:00 \"perso\" Add new entry") != NULL && strstr(raw, "MotDePasse") == NULL);
    free(raw);
    return 0;
}

static int testEmptyBoxes(void){
    char* tags[] = {"a", "b"};
    outputStart();
    CHECK(bt_boxMultiEntry(NULL, 0, 0) == 0 && bt_boxTagsMatching(NULL, 0, 0, tags, 2, '&') == 0 && bt_boxWordMatching(NULL, 0, 0, tags, 1, '|') == 0);
    CHECK(bt_boxBackups("perso", NULL, NULL, 0) == 0 && bt_boxBackups("perso", NULL, NULL, 1) == 1 && bt_boxBackups(NULL, NULL, NULL, 0) == 1);
    CHECK(bt_boxVaults(NULL, NULL, 0) == 0 && bt_boxApps(NULL, 0) == 0 && bt_boxActionLog(NULL, 0, 0) == 0 && bt_boxErrorLog(NULL, 0, 0) == 0);
    CShieldEntry e = {0};
    CHECK(bt_boxPwdHistory(&e, 0) == 0 && bt_boxSingleEntry(&e, 1) == 0);
    output();
    const char* texts[] = {"No entry", "No match for tags \"a AND b\"", "No match for \"a\"", "No vault", "No app", "No action", "No error", "No password history"};
    for(size_t i = 0; i < COUNT(texts); i++){
        CHECK_TEXT(strstr(shown, texts[i]) != NULL, texts[i]);
    }
    CHECK(bt_boxSingleEntry(NULL, 0) == 1 && bt_boxMultiEntry(NULL, 2, 0) == 1 && bt_boxTagsMatching(NULL, 1, 0, tags, 1, '&') == 1);
    CHECK(bt_boxWordMatching(NULL, 1, 0, tags, 1, '&') == 1 && bt_boxVaults(NULL, NULL, 1) == 1 && bt_boxApps(NULL, 1) == 1);
    CHECK(bt_boxActionLog(NULL, 1, 1) == 1 && bt_boxErrorLog(NULL, 1, 1) == 1 && bt_boxPwdHistory(NULL, 0) == 1);
    return 0;
}

static int testHelpPages(void){
    struct { int (*print)(void); const char* text; } list[] = {
        {bt_printHelpGeneral, "Usage"}, {bt_printHelpCrt, "--link"}, {bt_printHelpMdf, "--add-tags"}, {bt_printHelpDlt, "--id"},
        {bt_printHelpShw, "--search"}, {bt_printHelpGen, "--length"}, {bt_printHelpConfig, "--pbkdf2_iterations"},
        {bt_printHelpVaults, "rename"}, {bt_printHelpLog, "--since"}, {bt_printInfo, "100000 iterations"}, {bt_printVersion, VERSION_CSHIELD_STR}
    };
    for(int fancy = 0; fancy < 2; fancy++){
        bt_setFancy(fancy);
        for(size_t i = 0; i < COUNT(list); i++){
            outputStart();
            CHECK_TEXT(list[i].print() == 0 && strstr(output(), list[i].text) != NULL, list[i].text);
        }
    }
    return 0;
}

//////////////////////////////////////////// SESSION ////////////////////////////////////////////

static int testCreateSession(void){
    CHECK(cs_vaultCreate("perso", MASTER, 1) == CS_OK && cs_vaultCreate("perso", MASTER, 1) == CS_ERR_EXISTS);
    CHECK(cs_vaultCreate("a/b", MASTER, 1) == CS_ERR_INVALID_NAME && cs_vaultCreate("-x", MASTER, 1) == CS_ERR_INVALID_NAME);
    CHECK(cs_vaultCreate("vide", "", 1) == CS_ERR_EMPTY_PASSWORD && cs_vaultCreate(NULL, MASTER, 1) == CS_ERR_SYSTEM);
    CHECK(countFiles("vaults", "") == 1);
    char* data = readBytes("vaults/perso.cshield", NULL);
    CHECK(data[0] == 8 && strstr(data + 65, "version") == NULL);   // chiffré, pas en clair
    free(data);
    return 0;
}

static int testOpenSession(void){
    CsSession* s = NULL;
    CHECK(makeVault("perso", 0) == 0);
    CHECK(cs_sessionOpen("absent", MASTER, &s) == CS_ERR_NOT_FOUND && s == NULL);
    CHECK(cs_sessionOpen("perso", "mauvais", &s) == CS_ERR_BAD_PASSWORD && s == NULL);
    CHECK(cs_sessionOpen("perso", "", &s) == CS_ERR_EMPTY_PASSWORD && s == NULL);
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK && s != NULL && same(cs_sessionVault(s), "perso"));
    CHECK(cs_sessionCheckPassword(s, MASTER) == 1 && cs_sessionCheckPassword(s, "Maître123") == 0);
    CHECK(cs_sessionCheckPassword(s, MASTER "!") == 0 && cs_sessionCheckPassword(s, "") == 0 && cs_sessionCheckPassword(s, NULL) == 0);
    cs_sessionClose(s);
    cs_sessionClose(NULL);
    CHECK(cs_sessionRoot(NULL) == NULL && cs_sessionVault(NULL) == NULL && cs_sessionSave(NULL, 1) == CS_ERR_SYSTEM);
    return 0;
}

static int testSaveSession(void){
    CHECK(makeVault("perso", 1) == 0 && vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
    for(int i = 0; i < 5; i++){   // plusieurs sauvegardes dans la même session
        char id[20];
        snprintf(id, sizeof(id), "id%d", i);
        CHECK(add(cs_sessionRoot(s), "Gé\"o\\gle", id, "mo\"t", NULL, NULL) == 0 && cs_sessionSave(s, 1) == CS_OK);
    }
    cs_sessionClose(s);
    CHECK(vaultHolds("perso", MASTER, "Gé\"o\\gle", "id0", "mo\"t") && vaultHolds("perso", MASTER, "Gé\"o\\gle", "id4", "mo\"t"));
    return 0;
}

static int testRollback(void){
    CHECK(makeVault("perso", 1) == 0);
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK && cs_sessionSnapshot(s) == CS_OK);
    // modEntry change d'abord la note, puis échoue sur le tag déjà présent
    CShieldParams p = params("Google", "main", NULL, "note modifiée", "mail");
    p.tagsMethod = TAGS_ADD;
    size_t bad = 9;
    CHECK(modify(cs_sessionRoot(s), p, &bad) == API_TAG_ALREADY_HERE && bad == 0);
    CHECK(holds(cs_sessionRoot(s), "Google", "main", "mdpGoogle", "note modifiée"));
    CHECK(cs_sessionRollback(s) == CS_OK && holds(cs_sessionRoot(s), "Google", "main", "mdpGoogle", "2FA phone"));
    CHECK(cs_sessionRollback(s) == CS_ERR_SYSTEM);   // un seul retour par snapshot
    CHECK(cs_sessionSnapshot(s) == CS_OK && cs_sessionSnapshot(s) == CS_OK);
    cs_sessionDropSnapshot(s);
    CHECK(cs_sessionRollback(s) == CS_ERR_SYSTEM && cs_sessionSave(s, 1) == CS_OK);
    cs_sessionClose(s);
    return 0;
}

static int testConflict(void){
    CHECK(makeVault("perso", 1) == 0);
    CsSession* a = NULL;
    CsSession* b = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &a) == CS_OK && cs_sessionOpen("perso", MASTER, &b) == CS_OK);
    CHECK(add(cs_sessionRoot(b), "Steam", "main", "s3", NULL, NULL) == 0 && cs_sessionSave(b, 1) == CS_OK);
    CHECK(add(cs_sessionRoot(a), "Discord", "main", "s4", NULL, NULL) == 0 && cs_sessionSave(a, 1) == CS_ERR_CONFLICT);
    CHECK(cs_sessionChangePassword(a, "autre", 1, NULL) == CS_ERR_CONFLICT && cs_sessionCheckPassword(a, MASTER) == 1);
    CHECK(cs_sessionSave(b, 1) == CS_OK);   // il a écrit en dernier
    CHECK(vaultHolds("perso", MASTER, "Steam", "main", "s3") && !vaultHolds("perso", MASTER, "Discord", "main", "s4"));
    CHECK(remove("vaults/perso.cshield") == 0 && cs_sessionSave(b, 1) == CS_ERR_CONFLICT && !exists("vaults/perso.cshield"));
    cs_sessionClose(a);
    cs_sessionClose(b);
    return 0;
}

static int testChangePassword(void){
    CHECK(makeVault("perso", 1) == 0);
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
    CHECK(cs_sessionChangePassword(s, "", 1, NULL) == CS_ERR_EMPTY_PASSWORD && cs_sessionCheckPassword(s, MASTER) == 1);
    CHECK(cs_sessionChangePassword(s, "Nouveau456?", 1, NULL) == CS_OK && cs_sessionCheckPassword(s, "Nouveau456?") == 1);
    cs_sessionClose(s);
    s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_ERR_BAD_PASSWORD && vaultHolds("perso", "Nouveau456?", "Google", "main", "mdpGoogle"));
    return 0;
}

static int testExportImport(void){
    CHECK(makeVault("perso", 1) == 0);
    char* json = NULL;
    CHECK(cs_vaultExport("inconnu", MASTER, &json) == CS_ERR_NOT_FOUND);
    free(json);
    json = NULL;
    CHECK(cs_vaultExport("perso", "mauvais", &json) == CS_ERR_BAD_PASSWORD && !exists("vaults/perso.json"));
    free(json);
    json = NULL;
    CHECK(cs_vaultExport("perso", MASTER, &json) == CS_OK && exists("vaults/perso.json"));
    JsonValue v = initCsonFromFile("vaults/perso.json");
    CHECK(holds(&v, "Société", "élodie", "pàssé", "écrit à l'été"));
    freeValue(&v);
    char* again = NULL;
    CHECK(cs_vaultExport("perso", MASTER, &again) == CS_ERR_EXISTS && same(again, json));
    free(again);

    int replaced = -1;
    CHECK(cs_vaultImport(json, "../x", "Import#1", 0, 1, &replaced, NULL) == CS_ERR_INVALID_NAME);
    CHECK(cs_vaultImport(json, "importe", "", 0, 1, &replaced, NULL) == CS_ERR_EMPTY_PASSWORD);
    CHECK(cs_vaultImport("vaults/absent.json", "importe", "Import#1", 0, 1, &replaced, NULL) == CS_ERR_BAD_PATH);
    CHECK(vaultAlreadyCreated("importe", NULL) == 0);
    CHECK(cs_vaultImport(json, "importe", "Import#1", 0, 1, &replaced, NULL) == CS_OK && replaced == 0);
    CHECK(vaultHolds("importe", "Import#1", "Google", "main", "mdpGoogle"));
    CHECK(cs_vaultImport(json, "importe", "Import#2", 0, 1, &replaced, NULL) == CS_ERR_EXISTS && vaultHolds("importe", "Import#1", NULL, NULL, NULL));
    CHECK(cs_vaultImport(json, "importe", "Import#2", 1, 1, &replaced, NULL) == CS_OK && replaced == 1);
    CHECK(vaultHolds("importe", "Import#2", "Google", "main", "mdpGoogle"));
    CHECK(cs_eraseJsonFile(json) == 0 && !exists("vaults/perso.json") && cs_eraseJsonFile(json) == 1);
    free(json);
    return 0;
}

static int testImportBadJson(void){
    struct { const char* json; const char* message; } list[] = {
        {"{\"foo\":1}", "Key not found"}, {"pas du json", NULL}, {"", NULL}, {VAULT("{}"), "Key not found"},
        {"{\"version\":99.5,\"apps\":{}}", "The vault was written by a newer version of CShield"}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        CsJsonProblem problem = {0};
        CHECK(writeText("a.json", list[i].json) == 0);
        CHECK_TEXT(cs_vaultImport("a.json", "importe", "x", 0, 1, NULL, &problem) == CS_ERR_INVALID_JSON, list[i].json);
        CHECK_TEXT(problem.message != NULL && (list[i].message == NULL || same(problem.message, list[i].message)), list[i].json);
        cs_jsonProblemClear(&problem);
        CHECK(problem.message == NULL && problem.app == NULL);
    }
    CHECK(countFiles("vaults", "") == 0);
    return 0;
}

static int defaultIs(const char* name){
    char* current = NULL;
    int ok = getDefaultVault(&current) == 0 && same(current, name);
    free(current);
    return ok;
}

static int testCopyRename(void){
    CHECK(makeVault("a", 1) == 0 && makeVault("b", 0) == 0);
    CHECK(cs_vaultCopy("inconnu", "c") == CS_ERR_NOT_FOUND && cs_vaultCopy("a", "a/b") == CS_ERR_INVALID_NAME && cs_vaultCopy("a", "b") == CS_ERR_EXISTS);
    CHECK(cs_vaultCopy("a", "é") == CS_OK && vaultHolds("é", MASTER, "Google", "main", "mdpGoogle"));
    CHECK(setDefaultVault("é") == 0);
    CHECK(cs_vaultRename("é", "b", NULL) == CS_ERR_EXISTS && cs_vaultRename("inconnu", "c", NULL) == CS_ERR_NOT_FOUND && cs_vaultRename("a", ".c", NULL) == CS_ERR_INVALID_NAME);
    CHECK(cs_vaultRename("é", "c", NULL) == CS_OK && vaultAlreadyCreated("é", NULL) == 0 && vaultHolds("c", MASTER, NULL, NULL, NULL));
    CHECK(defaultIs("c"));   // le vault par défaut suit
    CHECK(cs_vaultRename("a", "d", NULL) == CS_OK && defaultIs("c"));
    return 0;
}

static int testRemoveVault(void){
    CHECK(makeVault("a", 0) == 0 && makeVault("b", 0) == 0 && makeVault("c", 0) == 0 && setDefaultVault("a") == 0);
    int partial = -1;
    CHECK(cs_vaultRemove("a", "mauvais", "b", &partial, NULL) == CS_ERR_BAD_PASSWORD && vaultAlreadyCreated("a", NULL) == 1);
    CHECK(cs_vaultRemove("a", MASTER, "inconnu", &partial, NULL) == CS_ERR_NOT_FOUND && vaultAlreadyCreated("a", NULL) == 1);
    CHECK(cs_vaultRemove("a", MASTER, "b", &partial, NULL) == CS_OK && partial == 0 && vaultAlreadyCreated("a", NULL) == 0 && defaultIs("b"));
    CHECK(cs_vaultRemove("c", MASTER, NULL, &partial, NULL) == CS_OK && defaultIs("b"));
    CHECK(cs_vaultRemove("b", MASTER, "", NULL, NULL) == CS_OK && defaultIs(""));
    CHECK(cs_vaultRemove("b", MASTER, NULL, NULL, NULL) == CS_ERR_NOT_FOUND);
    return 0;
}

static int testSessionLog(void){
    CHECK(enableLog() == 0 && makeVault("a", 0) == 0);
    CsSession* s = NULL;
    char* json = NULL;
    CHECK(cs_sessionOpen("a", "faux", &s) == CS_ERR_BAD_PASSWORD && cs_vaultExport("a", MASTER, &json) == CS_OK);
    CHECK(cs_vaultImport(json, "b", "x", 0, 1, NULL, NULL) == CS_OK && cs_vaultImport(json, "b", "x", 1, 1, NULL, NULL) == CS_OK);
    free(json);
    CHECK(cs_vaultCopy("a", "c") == CS_OK && cs_vaultRename("c", "d", NULL) == CS_OK && cs_vaultRemove("d", MASTER, NULL, NULL, NULL) == CS_OK);
    CShieldLogAction* list = NULL;
    size_t count = 0;
    char symbols[30] = "";
    CHECK(getAllActionLog(&list, &count) == 0 && count < 20);
    for(size_t i = 0; i < count; i++){
        symbols[i] = list[i].symbol;
    }
    freeActions(list, count);
    CHECK(same(symbols, "v@><<=~x"));
    return 0;
}

static int testConfPaths(void){
    int problem = 0, missing = -1;
    CHECK(cs_confSetVaultsFolder("relatif/vaults", &problem, NULL) == CS_ERR_BAD_PATH && problem == 4);
    CHECK(cs_confSetVaultsFolder("", &problem, NULL) == CS_ERR_BAD_PATH && problem == 3);
    char path[1200], old[1200];
    snprintf(path, sizeof(path), "%s/dossier_absent", base);
    CHECK(cs_confSetVaultsFolder(path, &problem, NULL) == CS_ERR_BAD_PATH && problem == 6);
    CHECK(makeVault("a", 0) == 0 && setDefaultVault("a") == 0);
    snprintf(path, sizeof(path), "%s/log", base);
    CHECK(cs_confSetVaultsFolder(path, &problem, &missing) == CS_OK && missing == 1);
    char* current = NULL;
    CHECK(getVaultsPath(&current) == 0 && same(current, path) && vaultAlreadyCreated("a", NULL) == 0);
    free(current);
    snprintf(old, sizeof(old), "%s/vaults", base);
    CHECK(cs_confSetVaultsFolder(old, &problem, &missing) == CS_OK && missing == 0);
    CHECK(cs_confSetActionLogFile("journal.log", &problem) == CS_ERR_BAD_PATH && problem == 4);
    snprintf(path, sizeof(path), "%s/absent/a.log", base);
    CHECK(cs_confSetActionLogFile(path, &problem) == CS_ERR_BAD_PATH && problem == 6);
    snprintf(path, sizeof(path), "%s/log/autre.log", base);
    CHECK(cs_confSetActionLogFile(path, &problem) == CS_OK);
    current = NULL;
    CHECK(getActionLoggerPath(&current) == 0 && same(current, path));
    free(current);
    return 0;
}

//////////////////////////////////////////// FAULTS ////////////////////////////////////////////
// Refait une action en faisant échouer son 1er appel à malloc (ou fopen, fwrite...), puis le 2e, etc. jusqu'au bout.
// À chaque fois : une erreur propre ou un résultat complet, rien de perdu, aucune fuite, aucun .tmp laissé,
// et le mot de passe maître toujours effacé.

#define ALL_FAULTS ((1 << FAIL_MEMORY) | (1 << FAIL_OPEN) | (1 << FAIL_READ) | (1 << FAIL_WRITE) | (1 << FAIL_CLOSE) | (1 << FAIL_RENAME) | (1 << FAIL_RANDOM))

// Pose un vault de test déjà chiffré (fabriqué une seule fois) : bien plus rapide que makeVault
static int restoreVault(const char* name, int filled){
    static char* models[2];   // vide, rempli
    static size_t sizes[2];
    if(models[filled] == NULL){
        char* data = NULL;
        if(makeVault("modele", filled) || (data = readBytes("vaults/modele.cshield", &sizes[filled])) == NULL){
            return 1;
        }
        models[filled] = (char*)__real_malloc(sizes[filled]);   // gardé jusqu'à la fin : pas compté dans les fuites
        memcpy(models[filled], data, sizes[filled]);
        free(data);
        remove("vaults/modele.cshield");
        resetConf();
    }
    char path[100];
    snprintf(path, sizeof(path), "vaults/%s.cshield", name);
    return writeBytes(path, models[filled], sizes[filled]);
}

// prepare : remet tout en place avant chaque essai. action : 0 si réussie. verify(state) : 1 si le résultat est correct
static int sweep(int kinds, int (*prepare)(void), int (*action)(void), int (*verify)(int state)){
    for(int kind = FAIL_MEMORY; kind <= FAIL_RANDOM; kind++){
        if((kinds & (1 << kind)) == 0){
            continue;
        }
        for(long n = 0; ; n++){
            CHECK(prepare() == 0);
            long before = memLive;
            int filesBefore = filesLive;
            failDone = 0;
            failAfter = n;
            failKind = kind;
            memWatch(MASTER);
            int state = action();
            failKind = FAIL_NOTHING;
            int dirty = memDirty;
            memWatch(NULL);
            char where[60];
            snprintf(where, sizeof(where), "%s, appel %ld", failNames[kind], n + 1);
            CHECK_TEXT(failDone || state == 0, where);   // sans panne, l'action doit réussir
            CHECK_TEXT(verify(state), where);
            CHECK_TEXT(dirty == 0, where);               // mot de passe maître effacé avant d'être libéré
            CHECK_TEXT(countFiles("vaults", ".tmp") <= 0 && countFiles(".config", ".tmp") <= 0, where);
            CHECK(resetWorld() == 0);                    // libère aussi la conf gardée en mémoire
            explain("%ld bloc(s), %d fichier(s) en trop", memLive - before, filesLive - filesBefore);
            CHECK_TEXT(memLive == before && filesLive == filesBefore, where);
            note[0] = '\0';
            if(!failDone){
                break;   // l'action n'a plus d'appel à faire échouer
            }
        }
    }
    return 0;
}

static int prepareNothing(void){ return 0; }
static int preparePerso(void){ return restoreVault("perso", 1); }
static int persoIntact(int state){ (void)state; return vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"); }

static int actionConf(void){
    CShieldConf conf;
    if(readConfStruct(&conf)){
        return 1;
    }
    conf.pbkdf2_iterations = 222222;
    int state = setUpNewConf(conf);
    bt_freeCShieldConf(&conf);
    return state;
}
static int verifyConf(int state){
    int iterations = 0;
    return getPBKDF2Iterations(&iterations) == 0 && iterations == (state == 0 ? 222222 : 100000);
}
static int testFaultConf(void){ return sweep(ALL_FAULTS, prepareNothing, actionConf, verifyConf); }

static int actionDefault(void){ return setDefaultVault("café"); }
static int verifyDefault(int state){ return defaultIs(state == 0 ? "café" : ""); }
static int testFaultDefaultVault(void){ return sweep(ALL_FAULTS, prepareNothing, actionDefault, verifyDefault); }

static int actionSetup(void){
    remove(".config/conf.json");
    return cs_setupIfNeeded();
}
static int verifySetup(int state){
    // Un conf.json à moitié écrit bloquerait tous les lancements suivants
    return state == 0 ? isConfReadable() == 0 : !exists(".config/conf.json") || (resetConf() == 0 && isConfReadable() == 0);
}
static int testFaultSetup(void){ return sweep(ALL_FAULTS, prepareNothing, actionSetup, verifySetup); }

static int actionCreate(void){ return cs_vaultCreate("perso", MASTER, 1) != CS_OK; }
static int verifyCreate(int state){
    if(state != 0 && exists("vaults/perso.cshield")){
        char* left = readBytes("vaults/perso.cshield", NULL);
        explain("echec, mais un fichier %s reste", left != NULL && left[0] == '{' ? "en clair (vault vide)" : "chiffre");
        free(left);
        return 0;
    }
    return state != 0 ? vaultAlreadyCreated("perso", NULL) == 0 : vaultHolds("perso", MASTER, NULL, NULL, NULL);
}
static int testFaultCreate(void){ return sweep(ALL_FAULTS, prepareNothing, actionCreate, verifyCreate); }

static int actionSave(void){
    CsSession* s = NULL;
    int bad = cs_sessionOpen("perso", MASTER, &s) != CS_OK || add(cs_sessionRoot(s), "Steam", "main", "s3", "note", "a,b") != 0 || cs_sessionSave(s, 1) != CS_OK;
    cs_sessionClose(s);
    return bad;
}
static int verifySave(int state){
    return vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle") && (state != 0) == !vaultHolds("perso", MASTER, "Steam", "main", "s3");
}
static int testFaultSave(void){ return sweep(ALL_FAULTS, preparePerso, actionSave, verifySave); }

static int actionPassword(void){
    CsSession* s = NULL;
    int bad = cs_sessionOpen("perso", MASTER, &s) != CS_OK || cs_sessionChangePassword(s, "Nouveau456?", 1, NULL) != CS_OK;
    if(bad && s != NULL && cs_sessionCheckPassword(s, MASTER) != 1){
        bad = 0;   // échec, mais l'ancien mot de passe n'est plus là : verify le verra
    }
    cs_sessionClose(s);
    return bad;
}
static int verifyPassword(int state){ return vaultHolds("perso", state == 0 ? "Nouveau456?" : MASTER, "Google", "main", "mdpGoogle"); }
static int testFaultPassword(void){ return sweep(ALL_FAULTS, preparePerso, actionPassword, verifyPassword); }

static int actionExport(void){
    char* json = NULL;
    CsStatus state = cs_vaultExport("perso", MASTER, &json);
    free(json);
    return state != CS_OK;
}
static int verifyExport(int state){
    if(state != 0){
        return persoIntact(0) && !exists("vaults/perso.json");   // jamais un morceau du vault en clair
    }
    JsonValue v = initCsonFromFile("vaults/perso.json");
    int ok = holds(&v, "Google", "main", "mdpGoogle", NULL);
    freeValue(&v);
    return ok;
}
static int testFaultExport(void){ return sweep(ALL_FAULTS, preparePerso, actionExport, verifyExport); }

static int prepareImport(void){ return restoreVault("perso", 1) || writeText("a.json", REF_VAULT_JSON); }
static int actionImport(void){
    CsJsonProblem problem = {0};
    CsStatus state = cs_vaultImport("a.json", "perso", "Import#1", 1, 1, NULL, &problem);
    cs_jsonProblemClear(&problem);
    return state != CS_OK;
}
static int verifyImport(int state){ return state != 0 ? persoIntact(0) : vaultHolds("perso", "Import#1", "Société", "élodie", "pà\"s\\s€"); }
static int testFaultImport(void){ return sweep(ALL_FAULTS, prepareImport, actionImport, verifyImport); }

static int actionCopy(void){ return cs_vaultCopy("perso", "copie") != CS_OK; }
static int verifyCopy(int state){
    return persoIntact(0) && (state != 0 ? vaultAlreadyCreated("copie", NULL) == 0 : vaultHolds("copie", MASTER, "Google", "main", "mdpGoogle"));
}
static int testFaultCopy(void){ return sweep(ALL_FAULTS, preparePerso, actionCopy, verifyCopy); }

static int prepareTwo(void){ return restoreVault("perso", 1) || restoreVault("autre", 0); }
static int actionCopyOver(void){ return cs_vaultCopy("autre", "perso") != CS_ERR_EXISTS; }
static int actionRenameOver(void){ return cs_vaultRename("autre", "perso", NULL) != CS_ERR_EXISTS; }
static int testFaultExisting(void){
    // La vérification « ce nom est déjà pris » qui échoue ne doit jamais faire écraser le vault
    return sweep(1 << FAIL_MEMORY, prepareTwo, actionCopyOver, persoIntact) || sweep(1 << FAIL_MEMORY, prepareTwo, actionRenameOver, persoIntact);
}

static int actionRename(void){ return cs_vaultRename("perso", "nouveau", NULL) != CS_OK; }
static int verifyRename(int state){
    (void)state;   // le fichier peut être renommé et default_vault pas changé : le contenu doit être sous un des deux noms
    return vaultAlreadyCreated("perso", NULL) == 1 ? persoIntact(0) : vaultHolds("nouveau", MASTER, "Google", "main", "mdpGoogle");
}
static int testFaultRename(void){ return sweep(ALL_FAULTS, preparePerso, actionRename, verifyRename); }

// Sauvegardes : quelle que soit la panne, chacune s'ouvre toujours avec l'un des deux mots de passe
static int backupsOpen(const char* vault, const char* password, const char* other){
    char** names = NULL;
    size_t count = 0;
    int ok = getAllBackupsFromVault(backupPath(vault, NULL), &names, NULL, &count) == 0;
    for(size_t i = 0; i < count && ok; i++){
        char day[11];
        snprintf(day, sizeof(day), "%.10s", names[i]);
        ok = backupOpens(vault, day, password) || (other != NULL && backupOpens(vault, day, other));
        if(!ok){
            explain("%s ne s'ouvre plus", day);
        }
    }
    bt_deepFree(count, (void**)names);
    return ok;
}

// perso (rempli), deux anciennes sauvegardes, et deux gardées au maximum : la copie du jour efface la plus vieille
// setBackups en dernier : il fait oublier la conf gardée en mémoire, qui serait comptée par sweep
static int prepareBackups(void){
    return restoreVault("perso", 1) || addBackup("perso", "2020-01-01") || addBackup("perso", "2020-01-02") || setBackups(2);
}
static int prepareNewBackup(void){ return prepareBackups() || changePerso() || setBackups(2); }   // vault modifié depuis la dernière copie
static int actionBackup(void){ return createBackup("perso"); }
static int verifyBackup(int state){
    return persoIntact(0) && backupsOpen("perso", MASTER, NULL) && exists(backupPath("perso", "2020-01-02")) && (state != 0 || countBackups("perso") == 2);
}
static int testFaultBackup(void){ return sweep(ALL_FAULTS, prepareNewBackup, actionBackup, verifyBackup); }

static int prepareRestore(void){ return prepareBackups() || restoreVault("perso", 0); }   // le vault actuel est vide
static int actionRestore(void){ return restorBackup("perso", "2020-01-01", MASTER); }
static int verifyRestore(int state){
    return backupsOpen("perso", MASTER, NULL) && countBackups("perso") == 2 && vaultHolds("perso", MASTER, NULL, NULL, NULL) &&
           (state == 0) == vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle");
}
static int testFaultRestore(void){ return sweep(ALL_FAULTS, prepareRestore, actionRestore, verifyRestore); }

static int actionBackupPassword(void){ return changePasswordBackups("perso", MASTER, NEW_PASSWORD, 1); }
static int verifyBackupPassword(int state){
    return countBackups("perso") == 2 && (state == 0 ? backupsOpen("perso", NEW_PASSWORD, NULL) : backupsOpen("perso", NEW_PASSWORD, MASTER));
}
static int testFaultBackupPassword(void){ return sweep(ALL_FAULTS, prepareBackups, actionBackupPassword, verifyBackupPassword); }

static int actionBackupRename(void){ return renameBackups("perso", "café"); }
static int verifyBackupRename(int state){ return countBackups(state == 0 ? "café" : "perso") == 2 && countBackups(state == 0 ? "perso" : "café") == -1; }
static int actionBackupErase(void){ return eraseAllBackups("perso"); }
static int verifyBackupErase(int state){ return persoIntact(0) && (state != 0 || countBackups("perso") == -1); }
static int testFaultBackupFolder(void){
    return sweep(ALL_FAULTS, prepareBackups, actionBackupRename, verifyBackupRename) || sweep(ALL_FAULTS, prepareBackups, actionBackupErase, verifyBackupErase);
}

// Le contenu en mémoire (sans fichier) : la racine reste un vault valide après n'importe quelle panne
static JsonValue apiRoot;
static int prepareApi(void){
    freeValue(&apiRoot);
    apiRoot = parse(BLANK);
    return fill(&apiRoot);
}
static int actionApi(void){
    size_t bad;
    int number;
    CShieldParams p = params("Google", "main", NULL, "autre", "x,y");
    p.tagsMethod = TAGS_REPLACE;
    int state = modEntry(&apiRoot, &p, &bad);
    bt_freeCShieldParams(&p);
    p = params("Google", "pro", NULL, NULL, NULL);
    char pwd[] = "nouveau";
    p.pwd = pwd;
    p.newPassword = 1;
    state = state || modEntry(&apiRoot, &p, &bad);
    p.pwd = NULL;
    p.newPassword = 0;
    p.newIDName = "pro2";
    state = state || modEntry(&apiRoot, &p, &bad);
    p.id = NULL;
    p.newIDName = NULL;
    p.newAppName = "Goo";
    state = state || modEntry(&apiRoot, &p, &bad);
    p = params("Github", "work", NULL, NULL, NULL);
    state = state || removeEntry(&apiRoot, &p, &number) != API_APP_REMOVED;
    return state;
}
static int verifyApi(int state){
    CShieldIntegrityRes res;
    if(checkIntegrity(&apiRoot, &res) != 0){
        explain("vault abime : %s", res.integrityErrorMsg);
        return 0;
    }
    return state != 0 || (holds(&apiRoot, "Goo", "main", "mdpGoogle", "autre") && holds(&apiRoot, "Goo", "pro2", "nouveau", NULL));
}
static int testFaultApi(void){
    newJsonNull(&apiRoot);
    // La racine reste allouée d'un essai à l'autre et change de taille : les fuites sont comptées à la fin du test
    for(long n = 0; ; n++){
        CHECK(prepareApi() == 0);
        failDone = 0;
        failAfter = n;
        failKind = FAIL_MEMORY;
        int state = actionApi();
        failKind = FAIL_NOTHING;
        char where[60];
        snprintf(where, sizeof(where), "memoire pleine, appel %ld", n + 1);
        CHECK_TEXT(failDone || state == 0, where);
        CHECK_TEXT(verifyApi(state), where);
        if(!failDone){
            break;
        }
    }
    freeValue(&apiRoot);
    return 0;
}

static int actionRead(void){
    JsonValue root = parse(BLANK);
    if(root.type != JSON_OBJECT || fill(&root)){
        freeValue(&root);
        return 1;
    }
    CShieldParams p = params("Google", "main", NULL, NULL, NULL);
    CShieldEntry e = {0};
    int state = getSingleEntry(&root, &e, &p);
    if(state == 0){
        bt_freeCShieldEntry(&e);
        state = getCShieldPasswordHistory(&root, &e, &p);
        if(state == 0){
            bt_freeCShieldEntry(&e);
        }
    }
    CShieldEntry* list = NULL;
    CShieldAppInfo* apps = NULL;
    size_t count = 0;
    char* words[] = {"goo", "e"};
    p.tags = p.searchedWords = (CShieldTermList){words, 2, '|'};
    for(int kind = 0; kind < 3 && state == 0; kind++){
        state = kind == 0 ? getAllFromApp(&root, &list, &count, &p) : kind == 1 ? getMatchingTags(&root, &list, &count, &p) : getMatchingWord(&root, &list, &count, &p);
        for(size_t i = 0; state == 0 && i < count; i++){
            bt_freeCShieldEntry(&list[i]);
        }
        if(state == 0){
            free(list);
        }
    }
    if(state == 0){
        state = getCShieldAllAppsInfo(&root, &apps, &count);
        for(size_t i = 0; state == 0 && i < count; i++){
            bt_freeCShieldAppInfo(&apps[i]);
        }
        free(apps);
    }
    freeValue(&root);
    return state;
}
static int verifyNothing(int state){ (void)state; return 1; }
static int testFaultRead(void){ return sweep(1 << FAIL_MEMORY, prepareNothing, actionRead, verifyNothing); }

static int prepareLogs(void){
    return writeText("log/action.log", "[+] - 2026-12-12 15:27:19 - \"a\" - Add new entry\n[x] - 2026-12-13 15:27:19 - \"b\" - Vault removed\n") ||
           writeText("log/error.log", "[2026-12-01 10:15:22] - Error : file.c:224 func() - reason\n");
}
static int actionLists(void){
    char** names = NULL;
    size_t* sizes = NULL;
    size_t count = 0;
    int state = getAllVaultNameAndSize(&names, &sizes, &count);
    if(state == 0){
        bt_deepFree(count, (void**)names);
        free(sizes);
    }
    CShieldLogAction* actions = NULL;
    CShieldLogAction* kept = NULL;
    CShieldLogFilter filter = {0, -1, NULL, 0, "", NULL};
    size_t keptCount = 0;
    if(getAllActionLog(&actions, &count) != 0){
        state = 1;
    }else{
        state = applyFilterActionLog(filter, actions, count, &kept, &keptCount) || state;
        free(kept);
        freeActions(actions, count);
    }
    CShieldLogError* errors = NULL;
    CShieldLogError* keptErrors = NULL;
    if(getAllErrorLog(&errors, &count) != 0){
        state = 1;
    }else{
        state = applyFilterErrorLog(filter, errors, count, &keptErrors, &keptCount) || state;
        free(keptErrors);
        freeErrors(errors, count);
    }
    return state;
}
static int prepareLists(void){ return restoreVault("a", 0) || restoreVault("b", 1) || prepareLogs(); }
static int testFaultLists(void){ return sweep((1 << FAIL_MEMORY) | (1 << FAIL_OPEN), prepareLists, actionLists, verifyNothing); }

static int actionTyping(void){
    char* pwd = NULL;
    if(freopen("frappe.txt", "r", stdin) == NULL){
        return 1;
    }
    int state = bt_fgetss(&pwd, 0);
    int ok = state == 0 ? same(pwd, "mdpé") : pwd == NULL;
    free(pwd);
    return ok ? state : -1;
}
static int verifyTyping(int state){ return state != -1; }
static int prepareTyping(void){ return writeText("frappe.txt", "mdpé\n"); }
static int testFaultInput(void){ return sweep(1 << FAIL_MEMORY, prepareTyping, actionTyping, verifyTyping); }

//////////////////////////////////////////// ROBUSTNESS ////////////////////////////////////////////

static int testTruncatedVault(void){
    CHECK(makeVault("perso", 1) == 0);
    size_t size;
    char* data = readBytes("vaults/perso.cshield", &size);
    CsSession* s = NULL;
    for(size_t length = 0; length < size; length += length < 100 ? 1 : 7){
        CHECK(writeBytes("vaults/coupe.cshield", data, length) == 0);
        explain("%d octets", (int)length);
        CHECK(cs_sessionOpen("coupe", MASTER, &s) != CS_OK && s == NULL);
    }
    free(data);
    return 0;
}

static int testAlteredVault(void){
    CHECK(makeVault("perso", 1) == 0);
    size_t size;
    char* data = readBytes("vaults/perso.cshield", &size);
    CsSession* s = NULL;
    for(int i = 0; i < 300; i++){
        size_t at = 4 + randomInt((unsigned)size - 4);   // pas le haut du nombre de tours : trop long à calculer
        char change = (char)(1 + randomInt(255));
        data[at] ^= change;
        CHECK(writeBytes("vaults/abime.cshield", data, size) == 0);
        CsStatus state = cs_sessionOpen("abime", MASTER, &s);
        explain("octet %d : statut %d", (int)at, (int)state);
        CHECK(state != CS_OK && s == NULL && (at < 65 || state == CS_ERR_TAMPERED));
        data[at] ^= change;
    }
    free(data);
    return 0;
}

// Un vault bien chiffré mais dont le JSON n'est pas un vault
static int testWellEncryptedGarbage(void){
    const char* list[] = {"n'importe quoi", "[]", "{}", "{\"version\":0.1}", "{\"version\":0.1,\"apps\":[]}", VAULT("1"), VAULT("{}"), "{\"version\":99.0,\"apps\":{}}"};
    for(size_t i = 0; i < COUNT(list); i++){
        CHECK(writeText("vaults/a.cshield", list[i]) == 0 && AES_GCM_Encrypt_File("vaults/a.cshield", MASTER, 1) == AES_OK);
        CsSession* s = NULL;
        CsStatus state = cs_sessionOpen("a", MASTER, &s);
        CHECK_TEXT(state == (strstr(list[i], "99.0") != NULL ? CS_ERR_VERSION : CS_ERR_TAMPERED) && s == NULL, list[i]);
    }
    return 0;
}

static int testDamagedJson(void){
    // JSON abîmé au hasard : refusé, ou accepté par checkIntegrity et alors utilisable partout sans planter
    const char* source = "{\"version\":0.1,\"apps\":{\"A\":{\"I\":" ENTRY("\"p\\\"\"", "[\"a\",\"é\"]", "[{\"password\":\"o\",\"changed_at\":\"d\"}]")
                         ",\"J\":" ENTRY("\"q\"", "[]", "[]") "},\"B\":{}}}";
    const char pieces[] = "{}[]\",:\\0123456789.eEtrufalsn \x01\xC3\xFF";
    int accepted = 0;
    for(int i = 0; i < 10000; i++){
        char text[600];
        strcpy(text, source);
        int changes = 1 + (int)randomInt(3);
        for(int k = 0; k < changes; k++){
            size_t length = strlen(text);
            size_t at = randomInt((unsigned)length);
            if(randomInt(3) == 0){
                memmove(text + at, text + at + 1, length - at);   // un caractère en moins
            }else{
                text[at] = pieces[randomInt(sizeof(pieces) - 1)];
            }
        }
        explain("%.400s", text);
        JsonValue root = parse(text);
        CShieldIntegrityRes res;
        if(checkIntegrity(&root, &res) == 0){
            accepted++;
            finds(&root, 1, "a", '&', "");
            finds(&root, 0, "a", '|', "");
            CShieldAppInfo* apps = NULL;
            size_t count = 0;
            if(getCShieldAllAppsInfo(&root, &apps, &count) == 0){
                for(size_t a = 0; a < count; a++){
                    for(size_t k = 0; k < apps[a].nbOfEntries; k++){
                        CShieldParams p = params(apps[a].app, apps[a].ids[k], "x", "y", NULL);
                        p.newPassword = 1;
                        size_t bad;
                        modEntry(&root, &p, &bad);
                        CShieldEntry e = {0};
                        if(getCShieldPasswordHistory(&root, &e, &p) == 0){
                            bt_freeCShieldEntry(&e);
                        }
                        bt_freeCShieldParams(&p);
                    }
                    bt_freeCShieldAppInfo(&apps[a]);
                }
                free(apps);
            }
            CHECK(checkIntegrity(&root, &res) == 0);
        }
        freeValue(&root);
    }
    explain("%d acceptes", accepted);
    CHECK(accepted > 100);   // sinon le test ne vérifie plus rien
    return 0;
}

#define MODEL_APPS 4
#define MODEL_IDS  5
static int testRandomOperations(void){
    // 3000 opérations au hasard, comparées à un modèle tout simple : model[app][id] = numéro du mot de passe (0 : pas d'entrée)
    const char* appNames[MODEL_APPS] = {"Google", "Société", "a\"b\\c", "日"};
    const char* idNames[MODEL_IDS] = {"main", "é", "\\", "x y", "1"};
    int model[MODEL_APPS][MODEL_IDS] = {{0}};
    JsonValue root = parse(BLANK);
    for(int i = 1; i <= 3000; i++){
        size_t a = randomInt(MODEL_APPS), k = randomInt(MODEL_IDS), bad;
        int appCount = 0, number = 0;
        for(size_t j = 0; j < MODEL_IDS; j++){
            appCount += model[a][j] != 0;
        }
        char pwd[20];
        snprintf(pwd, sizeof(pwd), "mdp\"%d", i);
        CShieldParams p = params(appNames[a], idNames[k], pwd, NULL, NULL);
        unsigned action = randomInt(10);
        int expected, state;
        if(action < 5){
            state = addEntry(&root, &p);
            expected = model[a][k] != 0 ? API_ALREADY_EXISTS : 0;
            if(expected == 0) model[a][k] = i;
        }else if(action < 8){
            p.newPassword = 1;
            state = modEntry(&root, &p, &bad);
            expected = appCount == 0 ? API_NO_APP : model[a][k] == 0 ? API_NO_ID : 0;
            if(expected == 0) model[a][k] = i;
        }else{
            state = removeEntry(&root, &p, &number);
            expected = appCount == 0 ? API_NO_APP : model[a][k] == 0 ? API_NO_ID : appCount == 1 ? API_APP_REMOVED : 0;
            model[a][k] = 0;
        }
        bt_freeCShieldParams(&p);
        explain("operation %d : %d au lieu de %d", i, state, expected);
        CHECK(state == expected);
        if(i % 100 == 0){   // écrit, relu, et comparé en entier
            char* text = NULL;
            CHECK(sprintfValue(&text, root) == 0);
            freeValue(&root);
            root = parse(text);
            free(text);
            for(a = 0; a < MODEL_APPS; a++){
                for(k = 0; k < MODEL_IDS; k++){
                    snprintf(pwd, sizeof(pwd), "mdp\"%d", model[a][k]);
                    CHECK(holds(&root, appNames[a], idNames[k], pwd, NULL) == (model[a][k] != 0));
                }
            }
        }
    }
    freeValue(&root);
    return 0;
}

//////////////////////////////////////////// CLI ////////////////////////////////////////////
// Les vraies commandes, lancées comme par l'utilisateur : code de sortie, affichage, puis contenu du vault relu

#define OPEN MASTER "\n"   // le mot de passe maître, tapé quand cshield le demande

// "perso" rempli et vault par défaut
static int prepareCli(void){
    return makeVault("perso", 1) || setDefaultVault("perso");
}

static int testCliGeneral(void){
    CLI(0, "CShield", "", "--version");
    CHECK(strstr(shown, VERSION_CSHIELD_STR) != NULL);
    CLI(0, "Usage", "", "--help");
    CLI(0, "100000 iterations", "", "--info");
    CLI(1, "Unknown command 'nope'", "", "nope");
    RUN("", NULL);
    CHECK(cliCode == 0 && strstr(shown, "Usage") != NULL);
    return 0;
}

static int testCliHelp(void){
    const char* commands[] = {"create", "crt", "delete", "dlt", "modify", "mdf", "show", "shw", "generate", "gen", "init", "vaults",
                              "password", "decrypt", "encrypt", "remove", "rename", "copy", "backups", "restore", "config", "log"};
    for(size_t i = 0; i < COUNT(commands); i++){
        RUN("", commands[i], "--help");
        CHECK_TEXT(cliCode == 0 && strstr(shown, "Help") != NULL && strstr(shown, "cshield ") != NULL, commands[i]);
    }
    CHECK(countFiles("vaults", "") == 0);
    return 0;
}

static int testCliFirstLaunch(void){
    emptyFolder(".config");
    CLI(0, "successfully created", "", "vaults");
    CHECK(exists(".config/conf.json"));
    CHECK(resetConf() == 0);
    remove(".config/conf.json");
    CLI(0, "successfully saved", "", "config", "--fancy", "false", "--pbkdf2_iterations", "100000", "--log_action", "true");
    CLI(0, "100000 iterations", "", "--info");
    return 0;
}

static int testCliDamagedConf(void){
    CHECK(writeText(".config/conf.json", "{\"fancy\":false,") == 0);
    CLI(1, "Invalid config", "", "vaults");
    CHECK(writeText(".config/conf.json", "{\"fancy\":false}") == 0);
    CLI(1, "Cannot read 'pbkdf2_iterations'", "", "vaults");
    char* text = readBytes(".config/conf.json", NULL);
    CHECK(same(text, "{\"fancy\":false}"));   // jamais remplacé en silence
    free(text);
    return 0;
}

static int testCliConfig(void){
    CHECK(makeVault("perso", 0) == 0);
    CLI(1, "must be 'true' or 'false'", "", "config", "--fancy", "maybe");
    CLI(1, "must be at least 100000", "", "config", "--pbkdf2_iterations", "5");
    CLI(1, "No parameter given", "", "config");
    CLI(1, "Unknown parameter '--nope'", "", "config", "--nope", "1");
    CLI(1, "No vault named 'absent'", "", "config", "--default_vault", "absent");
    CLI(1, "must be an absolute path", "", "config", "--vaults_dir_path", "relatif");
    CLI(1, "is not accessible", "", "config", "--vaults_dir_path", (strcat(strcpy((char[1200]){0}, base), "/absent")));
    CLI(1, "cannot be opened for writing", "", "config", "--log_action_path", (strcat(strcpy((char[1200]){0}, base), "/absent/a.log")));
    CLI(0, "100000 iterations", "", "--info");   // rien n'a changé
    CLI(0, "successfully saved", "", "config", "--default_vault", "perso", "--length", "12");
    CLI(0, "Length  12", "", "gen");
    CLI(0, "must be moved by hand", "", "config", "--vaults_dir_path", (strcat(strcpy((char[1200]){0}, base), "/log")));
    CHECK(strstr(shown, "'perso' is not in") != NULL);
    return 0;
}

static int testCliGenerate(void){
    CLI(0, "Password generated", "", "gen");
    CLI(0, "Length  12", "", "generate", "--length", "12");
    CLI(1, "length of 0", "", "gen", "--length", "0");
    CLI(1, "Not an integer", "", "gen", "--length", "12a");
    CLI(1, "too long", "", "gen", "--length", "99999999999");
    CLI(1, "already used", "", "gen", "-len", "5", "-len", "5");
    CLI(1, "No character set enabled", "", "gen", "-up", "-low", "-dig", "-sym");
    CLI(1, "Flag '--nope' unknown", "", "gen", "--nope");
    // Seulement des chiffres : le mot de passe affiché fait 30 chiffres
    CLI(0, "Length  30", "", "gen", "-len", "30", "-up", "-low", "-sym");
    const char* c = shown;
    while(*c != '\0' && strspn(c, "0123456789") != 30){
        c++;
    }
    CHECK(*c != '\0');
    return 0;
}

static int testCliInit(void){
    CLI(0, "successfully created", MASTER "\n" MASTER "\n", "init", "perso");
    CHECK(vaultHolds("perso", MASTER, NULL, NULL, NULL));
    CLI(0, "successfully created", MASTER "\n" MASTER "\n", "init", "café");
    CHECK(vaultHolds("café", MASTER, NULL, NULL, NULL));
    CLI(1, "not the same", "aa\nbb\n", "init", "autre");
    CLI(1, "is empty", "\n", "init", "autre");
    CLI(1, "Invalid name", "", "init", "a/b");
    CLI(1, "Invalid name", "", "init", "");
    CLI(1, "already exists", "", "init", "perso");
    CLI(1, "Vault name missing", "", "init");
    CLI(1, "Too many parameters", "", "init", "a", "b");
    CHECK(countFiles("vaults", "") == 2);
    CLI(0, "café", "", "vaults");
    return 0;
}

static int testCliMasterPassword(void){
    CHECK(prepareCli() == 0);
    CLI(1, "Wrong password", "faux\n", "shw");
    CLI(1, "empty", "\n", "shw");
    CLI(1, "empty", "", "shw");
    CLI(0, "Google", OPEN, "shw");
    CLI(0, "Google", MASTER "\r\n", "shw");
    CLI(1, "does not exist", OPEN, "shw", "--vault", "absent");
    CHECK(setDefaultVault("") == 0);
    CLI(1, "No default vault set", OPEN, "shw");
    CLI(0, "Google", OPEN, "shw", "--vault", "perso");
    return 0;
}

static int testCliCreate(void){
    CHECK(prepareCli() == 0);
    CLI(0, "successfully saved", OPEN "mdpSteam\nmdpSteam\n", "crt", "--app", "Steam", "--id", "main", "--password", "--tags", "jeux", "été", "--note", "note \"1\" é");
    CLI(0, "successfully saved", OPEN "mdpTube\nmdpTube\n", "crt", "--app", "Tube", "--id", "main", "--password", "-l", "youtube.com");
    CLI(0, "youtube.com", OPEN, "shw", "--app", "Tube", "--id", "main");
    CLI(1, "not the same", OPEN "aaa\nbbb\n", "crt", "--app", "Steam", "--id", "autre", "--password");
    CLI(1, "Entry already existing", OPEN "x\nx\n", "crt", "--app", "Steam", "--id", "main", "--password");
    CLI(0, "successfully saved", OPEN "pàs\"sé\\\npàs\"sé\\\n", "crt", "--app", "Soc\"iété", "--id", "él\\odie\\", "--password");
    CLI(1, "--id parameter missing", "", "crt", "--app", "X");
    CLI(1, "--app and --id parameters missing", "", "crt");
    CLI(1, "Duplicated tag", "", "crt", "--app", "X", "--id", "Y", "--tags", "a", "a");
    CHECK(vaultHolds("perso", MASTER, "Steam", "main", "mdpSteam") && vaultHolds("perso", MASTER, "Soc\"iété", "él\\odie\\", "pàs\"sé\\"));
    CHECK(!vaultHolds("perso", MASTER, "Steam", "autre", "aaa"));
    return 0;
}

static int testCliCreateGenerated(void){
    CHECK(prepareCli() == 0);
    CLI(0, "successfully saved", OPEN "y\n", "crt", "--app", "A", "--id", "1");
    CLI(0, "successfully saved", OPEN "\n", "create", "-a", "A", "-i", "2");   // Entrée seule accepte [Y/n]
    CLI(1, "Not a valid response", OPEN "peut-être\n", "crt", "--app", "A", "--id", "3");
    CsSession* s = NULL;
    CShieldEntry* list = NULL;
    size_t count = 0;
    CShieldParams p = params("A", NULL, NULL, NULL, NULL);
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK && getAllFromApp(cs_sessionRoot(s), &list, &count, &p) == 0 && count == 2);
    CHECK(strlen(list[0].pwd) == 20 && strlen(list[1].pwd) == 20 && strcmp(list[0].pwd, list[1].pwd) != 0);
    for(size_t i = 0; i < count; i++){
        bt_freeCShieldEntry(&list[i]);
    }
    free(list);
    cs_sessionClose(s);
    return 0;
}

static int testCliShow(void){
    CHECK(prepareCli() == 0);
    CLI(0, "Google", OPEN, "shw");
    CLI(0, "2FA phone", OPEN, "shw", "--app", "Google", "--id", "main");
    CHECK(strstr(shown, "mdpGoogle") == NULL);   // caché par défaut
    CLI(0, "mdpGoogle", OPEN, "shw", "--app", "Google", "--id", "main", "--show");
    CLI(0, "pàssé", OPEN, "shw", "--app", "Société", "--id", "élodie", "--show");
    CLI(0, "main", OPEN, "shw", "--app", "Google");
    CHECK(strstr(shown, "pro") != NULL && strstr(shown, "mdp") == NULL);
    CLI(1, "No application named 'Nope'", OPEN, "shw", "--app", "Nope");
    CLI(1, "No ID 'nope'", OPEN, "shw", "--app", "Google", "--id", "nope");
    CLI(1, "Nothing to show", "", "shw", "--id", "main");
    CLI(0, "Google", OPEN, "shw", "--app");   // sans nom : la liste des apps
    return 0;
}

static int testCliSearch(void){
    CHECK(prepareCli() == 0);
    CLI(0, "Github", OPEN, "shw", "--tags", "pro", "mail", "--or");
    CHECK(strstr(shown, "Google") != NULL);
    CLI(0, "main", OPEN, "shw", "--tags", "mail", "perso", "--and");
    CHECK(strstr(shown, "Github") == NULL);
    CLI(0, "Google", OPEN, "shw", "--search", "PHONE");
    CLI(0, "élodie", OPEN, "shw", "--search", "ÉTÉ");
    CLI(0, "No match", OPEN, "shw", "--search", "introuvable");
    CLI(1, "can't be used together", "", "shw", "--search", "a", "--tags", "b");
    return 0;
}

static int testCliModify(void){
    CHECK(prepareCli() == 0);
    CLI(0, "successfully saved", OPEN, "mdf", "--app", "Github", "--id", "work", "--add-tags", "git", "--note", "hello é");
    CLI(0, "Github", OPEN, "shw", "--search", "hello");
    CLI(0, "successfully saved", OPEN, "mdf", "--app", "Github", "--id", "work", "--link", "github.com/login");
    CLI(0, "Github", OPEN, "shw", "--search", "login");
    CLI(1, "already inside", OPEN, "mdf", "--app", "Github", "--id", "work", "--add-tags", "git");
    CLI(1, "is not inside", OPEN, "mdf", "--app", "Github", "--id", "work", "--remove-tags", "nope");
    CLI(0, "successfully saved", "y\n" OPEN, "mdf", "--app", "Github", "--id", "work", "--tags", "seul");
    CLI(0, "successfully saved", OPEN "nouveau1\nnouveau1\n", "mdf", "--app", "Github", "--id", "work", "--password");
    CLI(0, "2 passwords", OPEN, "shw", "--app", "Github", "--id", "work", "--history", "--show");
    CHECK(strstr(shown, "mdpGithub") != NULL && strstr(shown, "nouveau1") != NULL);
    CLI(0, "successfully saved", OPEN, "mdf", "--app", "Github", "--new-app", "GitLab");
    CLI(0, "successfully saved", OPEN, "mdf", "--app", "GitLab", "--id", "work", "--new-id", "job");
    CLI(1, "already inside", OPEN, "mdf", "--app", "GitLab", "--new-app", "Google");
    CLI(1, "No application named 'Github'", OPEN, "shw", "--app", "Github");
    CLI(1, "Nothing to modify", "", "mdf", "--app", "GitLab", "--id", "job");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso", MASTER, &s) == CS_OK);
    CHECK(holds(cs_sessionRoot(s), "GitLab", "job", "nouveau1", "hello é") && tagged(cs_sessionRoot(s), "GitLab", "job", "seul"));
    cs_sessionClose(s);
    return 0;
}

static int testCliDelete(void){
    CHECK(prepareCli() == 0);
    CLI(0, "app removed", OPEN, "dlt", "--app", "Github", "--id", "work");
    CLI(1, "No application named 'Github'", OPEN, "dlt", "--app", "Github", "--id", "work");
    CLI(1, "No ID 'x'", OPEN, "dlt", "--app", "Google", "--id", "x");
    CLI(1, "canceled", "\n", "dlt", "--app", "Google");   // Entrée seule refuse [y/N]
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    CLI(0, "2 entry successfully removed", "y\n" OPEN, "dlt", "--app", "Google");
    CHECK(!vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle") && vaultHolds("perso", MASTER, "Société", "élodie", "pàssé"));
    CLI(1, "--app parameter missing", "", "dlt", "--id", "a");
    return 0;
}

static int testCliBadArguments(void){
    CHECK(prepareCli() == 0);
    struct { const char* text; const char* args[8]; } list[] = {
        {"does not exist for the command", {"shw", "--nope"}}, {"App name missing", {"crt", "--app"}},
        {"already used", {"shw", "--app", "a", "--app", "b"}}, {"ID name missing", {"shw", "--app", "a", "--id"}},
        {"Vault name missing", {"shw", "--vault"}}, {"No tag provided", {"shw", "--tags"}}, {"No word provided", {"shw", "--search"}},
        {"Only one operator", {"shw", "--tags", "a", "--or", "--and"}}, {"Note missing", {"mdf", "--app", "a", "--id", "b", "--note"}},
        {"Link missing", {"mdf", "--app", "a", "--id", "b", "--link", "--note", "c"}}, {"'--link' is useless", {"dlt", "--link", "a"}},
        {"'--new-id' already typed", {"mdf", "--app", "a", "--new-id", "b", "--new-app", "c"}},
        {"only one method allowed", {"mdf", "--app", "a", "--add-tags", "b", "--remove-tags", "c"}}
    };
    for(size_t i = 0; i < COUNT(list); i++){
        runCli("", list[i].args);
        CHECK_TEXT(cliCode == 1 && strstr(shown, list[i].text) != NULL, list[i].text);
    }
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    return 0;
}

static int testCliChangePassword(void){
    CHECK(prepareCli() == 0);
    CLI(1, "Wrong password", "faux\n", "password");
    CLI(1, "not the same", OPEN "a\nb\n", "password");
    CLI(0, "successfully changed", OPEN "Neuf456!\nNeuf456!\n", "password", "--vault", "perso");
    CLI(1, "Wrong password", OPEN, "shw");
    CHECK(vaultHolds("perso", "Neuf456!", "Google", "main", "mdpGoogle"));
    CLI(1, "does not exist", "", "password", "--vault", "absent");
    return 0;
}

static int testCliCopyRename(void){
    CHECK(prepareCli() == 0);
    CLI(0, "successfully copied", "", "copy", "perso", "copié");
    CHECK(vaultHolds("copié", MASTER, "Google", "main", "mdpGoogle"));
    CLI(1, "No vault named 'nope'", "", "copy", "nope", "x");
    CLI(1, "already exists", "", "copy", "copié", "perso");
    CLI(0, "successfully renamed", "", "rename", "copié", "copie2");
    CHECK(vaultAlreadyCreated("copié", NULL) == 0);
    CLI(1, "already exists", "", "rename", "copie2", "perso");
    CLI(1, "Invalid new vault name", "", "rename", "copie2", "a/b");
    CLI(0, "is now your default vault", "", "rename", "perso", "principal");
    CLI(0, "Google", OPEN, "shw");
    return 0;
}

static int testCliDecryptEncrypt(void){
    CHECK(prepareCli() == 0);
    CLI(1, "canceled", "n\n", "decrypt", "perso");
    CLI(1, "Wrong password", "y\nfaux\n", "decrypt", "perso");
    CHECK(!exists("vaults/perso.json"));
    CLI(0, "successfully decrypted", "y\n" OPEN, "decrypt", "perso");
    CHECK(exists("vaults/perso.json"));
    CLI(1, "already exists", "", "decrypt", "perso");
    CLI(1, "already exists", "", "encrypt", "vaults/perso.json", "perso");
    CLI(1, "Cannot open", "", "encrypt", "vaults/absent.json", "x");
    CLI(1, "Unknown flag", "", "encrypt", "vaults/perso.json", "x", "--nope");
    CLI(0, "successfully created", "Json789\nJson789\nn\n", "encrypt", "vaults/perso.json", "dujson");
    CHECK(exists("vaults/perso.json") && vaultHolds("dujson", "Json789", "Société", "élodie", "pàssé"));
    CLI(0, "successfully replaced", "y\nJson000\nJson000\n", "encrypt", "vaults/perso.json", "dujson", "-r", "-e");
    CHECK(!exists("vaults/perso.json") && vaultHolds("dujson", "Json000", "Google", "main", "mdpGoogle"));
    CHECK(writeText("mauvais.json", VAULT("{}")) == 0);
    CLI(1, "Invalid vault : Key not found", "", "encrypt", "mauvais.json", "x");
    CHECK(strstr(shown, "App : A") != NULL && strstr(shown, "ID : I") != NULL && strstr(shown, "Field : password") != NULL);
    CHECK(vaultAlreadyCreated("x", NULL) == 0);
    return 0;
}

static int testCliRemove(void){
    CHECK(prepareCli() == 0 && makeVault("autre", 0) == 0);
    CLI(1, "canceled", OPEN "\n", "remove", "autre");
    CLI(1, "Wrong password", "faux\n", "remove", "autre");
    CHECK(vaultAlreadyCreated("autre", NULL) == 1);
    CLI(1, "No vault named 'nope'", "", "remove", "nope");
    CLI(1, "is the vault being erased", OPEN "y\nperso\n", "remove", "perso");
    CLI(1, "No vault named 'nope'", OPEN "y\nnope\n", "remove", "perso");
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle"));
    CLI(0, "'autre' is now your default vault", OPEN "y\nautre\n", "remove", "perso");
    CHECK(vaultAlreadyCreated("perso", NULL) == 0);
    CLI(0, "successfully safe-erased", OPEN "y\n\n", "remove", "autre");
    CHECK(countFiles("vaults", "") == 0);
    return 0;
}

static int testCliBackups(void){
    CHECK(prepareCli() == 0 && setBackups(5) == 0);
    CLI(0, "No backup of 'perso'", "", "backups", "perso");
    CLI(1, "Wrong password", "faux\n", "shw");
    CHECK(!exists("vaults/.backups"));   // pas de copie si le vault ne s'ouvre pas
    CLI(0, "Google", OPEN, "shw");
    CLI(0, "perso - 1 backup", "", "backups", "perso");
    CLI(1, "usage : cshield backups", "", "backups");
    CLI(1, "Invalid vault name", "", "backups", "../x");

    char day[11];
    snprintf(day, sizeof(day), "%s", lastBackup("perso"));
    CHECK(changePerso() == 0);
    CLI(1, "usage : cshield restore", "", "restore", "perso");
    CLI(1, "Invalid date", "", "restore", "perso", "../../perso");
    CLI(1, "canceled", OPEN "n\n", "restore", "perso", day);
    CLI(1, "Wrong password", "faux\ny\n", "restore", "perso", day);
    CLI(1, "No backup of 'perso' on 2001-01-01", OPEN "y\n", "restore", "perso", "2001-01-01");
    CHECK(vaultHolds("perso", MASTER, "Steam", "main", "s3"));
    CLI(0, "successfully restored", OPEN "y\n", "restore", "perso", day);
    CHECK(vaultHolds("perso", MASTER, "Google", "main", "mdpGoogle") && !vaultHolds("perso", MASTER, "Steam", "main", "s3"));
    CHECK(remove("vaults/perso.cshield") == 0);
    CLI(0, "successfully restored", OPEN "y\n", "restore", "perso", day);   // vault perdu

    // Les sauvegardes suivent le vault : nom, mot de passe, suppression
    CLI(0, "successfully renamed", "", "rename", "perso", "café");
    CHECK(countBackups("perso") == -1 && countBackups("café") == 1);
    CLI(0, "successfully changed", OPEN NEW_PASSWORD "\n" NEW_PASSWORD "\n", "password", "--vault", "café");
    CHECK(backupOpens("café", day, NEW_PASSWORD) && !backupOpens("café", day, MASTER));
    CLI(1, "canceled", NEW_PASSWORD "\nn\n", "remove", "café");
    CHECK(countBackups("café") == 1);
    CLI(0, "The backups of 'café' have been successfully safe-erased", NEW_PASSWORD "\ny\n\n", "remove", "café");
    CHECK(countBackups("café") == -1);
    return 0;
}

static int testCliNewerVault(void){
    CHECK(writeText("vaults/futur.cshield", "{\"version\":99.0,\"apps\":{}}") == 0 && AES_GCM_Encrypt_File("vaults/futur.cshield", MASTER, 1) == AES_OK);
    CLI(1, "newer version of CShield", OPEN, "shw", "--vault", "futur");
    CLI(1, "newer version of CShield", OPEN "x\nx\n", "crt", "--vault", "futur", "--app", "a", "--id", "b", "--password");
    return 0;
}

static int testCliDamagedVault(void){
    CHECK(prepareCli() == 0);
    size_t size;
    char* data = readBytes("vaults/perso.cshield", &size);
    data[size - 1] ^= 1;
    CHECK(writeBytes("vaults/perso.cshield", data, size) == 0);
    CLI(1, "Vault altered", OPEN, "shw");
    CHECK(writeBytes("vaults/perso.cshield", data, 50) == 0);
    CLI(1, "not valid encrypted data", OPEN, "shw");
    data[0] = 7;
    CHECK(writeBytes("vaults/perso.cshield", data, size) == 0);
    CLI(1, "version is not the same", OPEN, "shw");
    free(data);
    return 0;
}

static int testCliLog(void){
    CHECK(enableLog() == 0 && makeVault("café", 1) == 0);
    CLI(1, "Wrong password", "faux\n", "shw", "--vault", "café");
    CLI(0, "successfully copied", "", "copy", "café", "b");
    CLI(0, "Action log - 3 of 3 actions", "", "log", "-l", "50");
    CLI(0, "Wrong password", "", "log", "-a", "wrong");
    CHECK(strstr(shown, "copied") == NULL);
    CLI(0, "1 of 3 actions", "", "log", "-l", "1", "-v", "café");
    CLI(0, "No action", "", "log", "-v", "nope");
    CLI(1, "Unknown action 'nope'", "", "log", "-a", "nope");
    CLI(1, "Invalid date", "", "log", "-s", "hier");
    remove("log/error.log");
    CLI(0, "No error", "", "log", "-t", "error");
    LOG_ERROR("une raison");
    CLI(0, "une raison", "", "log", "-t", "error");
    return 0;
}

static int testCliNoSecretInLogs(void){
    CHECK(prepareCli() == 0 && enableLog() == 0);
    CLI(0, "successfully saved", OPEN "SecretMdp\nSecretMdp\n", "crt", "--app", "SecretApp", "--id", "SecretId", "--password", "--note", "SecretNote", "--link", "SecretLink", "--tags", "SecretTag");
    CLI(1, "Wrong password", "SecretFaux\n", "shw");
    CLI(0, "successfully removed", OPEN, "dlt", "--app", "SecretApp", "--id", "SecretId");
    writeText("log/error.log", "");
    const char* logs[] = {"log/action.log", "log/error.log"};
    for(size_t i = 0; i < COUNT(logs); i++){
        char* text = readBytes(logs[i], NULL);
        CHECK_TEXT(text != NULL && strstr(text, "Secret") == NULL, logs[i]);
        free(text);
    }
    return 0;
}

static int testCliFancy(void){
    CHECK(prepareCli() == 0 && enableLog() == 0);
    CLI(0, "successfully saved", "", "config", "--fancy", "true");
    CLI(0, "Google", OPEN, "shw");
    CHECK(strstr(shown, "│") != NULL);
    CLI(0, "mdpGoogle", OPEN, "shw", "--app", "Google", "--id", "main", "--show");
    CLI(0, "Google", OPEN, "shw", "--tags", "mail");
    CLI(0, "Google", OPEN, "shw", "--search", "goo");
    CLI(0, "perso", "", "vaults");
    CLI(0, "No action", "", "log");
    CLI(0, "Password generated", "", "gen");
    return 0;
}

static int testCliPermissions(void){
#ifdef _WIN32
    return SKIPPED;
#else
    CHECK(rmdir("vaults") == 0);
    emptyFolder("log");
    CHECK(rmdir("log") == 0);
    emptyFolder(".config");
    CHECK(rmdir(".config") == 0);
    mode_t old = umask(0022);
    RUN(MASTER "\n" MASTER "\n", "init", "perso");
    int created = cliCode;
    RUN("", "config", "--log_action", "true", "--pbkdf2_iterations", "100000");
    RUN("faux\n", "shw", "--vault", "perso");
    RUN("y\n" MASTER "\n", "decrypt", "perso");
    umask(old);
    CHECK(created == 0 && cliCode == 0);
    struct { const char* path; unsigned mode; } list[] = {
        {"vaults", 0700}, {"log", 0700}, {".config", 0700}, {".config/conf.json", 0600}, {"vaults/perso.cshield", 0600},
        {"vaults/perso.json", 0600}, {"log/action.log", 0600}
    };
    struct stat infos;
    for(size_t i = 0; i < COUNT(list); i++){
        CHECK_TEXT(stat(list[i].path, &infos) == 0, list[i].path);
        explain("droits %o", (unsigned)(infos.st_mode & 0777));
        CHECK_TEXT((infos.st_mode & 0777) == list[i].mode, list[i].path);
    }
    return 0;
#endif
}

//////////////////////////////////////////// SPEED ////////////////////////////////////////////
// Un code qui devient quadratique dépasse largement ces limites, même avec AddressSanitizer

static int testSpeedEntries(void){
    memAlwaysMove = 0;
    double start = now();
    JsonValue root = parse(BLANK);
    char app[30], id[30];
    for(int i = 0; i < 2000; i++){
        snprintf(app, sizeof(app), "app%d", i / 10);
        snprintf(id, sizeof(id), "id%d", i);
        CHECK(add(&root, app, id, "mot de passe", "une note", "a,b") == 0);
    }
    CHECK(seconds(start) < 15);
    CHECK(finds(&root, 0, "id1999", '&', "id1999(id)") && finds(&root, 1, "z", '&', ""));
    char* text = NULL;
    CHECK(sprintfValue(&text, root) == 0);
    freeValue(&root);
    root = parse(text);
    free(text);
    CHECK(holds(&root, "app199", "id1999", "mot de passe", NULL));
    freeValue(&root);
    CHECK(seconds(start) < 20);
    return 0;
}

static int testSpeedEncrypt(void){
    memAlwaysMove = 0;
    size_t size = 10 << 20, closedSize = 0, openedSize = 0;
    uint8_t* text = (uint8_t*)calloc(size, 1);
    uint8_t* closed = NULL;
    uint8_t* opened = NULL;
    double start = now();
    CHECK(AES_GCM_Encrypt(&closed, &closedSize, text, size, "x", 1) == AES_OK && AES_GCM_Decrypt(&opened, &openedSize, closed, closedSize, "x") == AES_OK);
    CHECK(openedSize == size && memcmp(opened, text, size) == 0 && seconds(start) < 30);
    bt_multiFree(3, text, closed, opened);
    return 0;
}

static int testSpeedRounds(void){
    // Une ouverture avec les 600 000 tours recommandés
    double start = now();
    CHECK(opensReference(REF_DEFAULT, "abc", "CShield"));
    CHECK(seconds(start) < 15);
    return 0;
}

// AddressSanitizer recopie tout le bloc à chaque realloc : moins de lignes, sinon c'est lui qu'on mesure
#ifdef __SANITIZE_ADDRESS__
#define LOG_LINES 5000
#else
#define LOG_LINES 50000
#endif
static int testSpeedLog(void){
    memAlwaysMove = 0;
    FILE* f = fopen("log/action.log", "wb");
    CHECK(f != NULL);
    for(int i = 0; i < LOG_LINES; i++){
        fprintf(f, "[+] - 2026-12-12 15:27:19 - \"perso\" - Add new entry\n");
    }
    fclose(f);
    double start = now();
    CShieldLogAction* list = NULL;
    size_t count = 0;
    CHECK(getAllActionLog(&list, &count) == 0 && count == LOG_LINES);
    freeActions(list, count);
    CHECK(seconds(start) < 10);
    return 0;
}

//////////////////////////////////////////// liste des tests ////////////////////////////////////////////

typedef struct {
    const char* section;
    const char* name;      // 44 caractères au maximum (alignement du lanceur)
    int (*run)(void);
} Test;

static const Test LIST[] = {
    {"STRING", "Length and comparison", testLengthCompare},
    {"STRING", "Search in a string", testSearchChar},
    {"STRING", "Copying whole or part of a string", testCopyText},
    {"STRING", "Concatenation and replacement", testConcatReplace},
    {"STRING", "Text to integer, with limits", testToInteger},
    {"STRING", "Search ignoring case and accents case", testContains},
    {"STRING", "Windows-1252 to UTF-8 and back", testCp1252RoundTrip},
    {"STRING", "Characters outside Windows-1252 refused", testCp1252Refused},
    {"STRING", "Command line converted to UTF-8", testConvertArgv},

    {"MEMORY", "Erasing a block", testNuke},
    {"MEMORY", "Freeing NULL or twice", testFreeNull},
    {"MEMORY", "Password of parameters erased", testSecretsErasedParams},
    {"MEMORY", "Passwords of an entry erased", testSecretsErasedEntry},
    {"MEMORY", "Passwords of a session erased", testSecretsErasedSession},

    {"PASSWORD GENERATOR", "Requested length", testPwdLength},
    {"PASSWORD GENERATOR", "Requested characters only, all of them", testPwdAlphabet},
    {"PASSWORD GENERATOR", "Every character equally likely", testPwdFair},
    {"PASSWORD GENERATOR", "Never the same password", testPwdDifferent},
    {"PASSWORD GENERATOR", "Invalid parameters refused", testPwdRefused},
    {"PASSWORD GENERATOR", "No randomness, no password", testPwdNoRandom},

    {"CONFIG", "First launch", testFirstSetup},
    {"CONFIG", "Every value written and read", testConfRoundTrip},
    {"CONFIG", "Changing the default vault", testDefaultVault},
    {"CONFIG", "PBKDF2 iterations limits", testIterationsLimits},
    {"CONFIG", "Damaged conf.json refused", testDamagedConf},
    {"CONFIG", "Generator settings", testGeneratorConf},
    {"CONFIG", "Command line arguments", testConfArguments},
    {"CONFIG", "Absolute paths only", testPathForm},
    {"CONFIG", "Windows paths", testPathFormWindows},
    {"CONFIG", "Linux paths", testPathFormLinux},
    {"CONFIG", "Reachable folder and file", testFolderAndFile},
    {"CONFIG", "Files next to the program", testFolderPaths},

    {"INPUT", "Password from a pipe", testReadPassword},
    {"INPUT", "3000 characters password", testLongPassword},
    {"INPUT", "No copy of the password left", testPasswordNotLeft},
    {"INPUT", "Password strength", testPasswordScore},
    {"INPUT", "Yes, no and default answer", testValidation},
    {"INPUT", "Reading a line", testReadLine},
    {"INPUT", "Hidden password in a terminal", testTerminalPassword},
    {"INPUT", "Ctrl+C and Enter in a terminal", testTerminalCancel},

    {"LOG", "Error log", testErrorLog},
    {"LOG", "Action log, every action", testActionLog},
    {"LOG", "Action line parsing", testParseActionLine},
    {"LOG", "Error line parsing", testParseErrorLine},
    {"LOG", "Damaged lines skipped", testDamagedLog},
    {"LOG", "Filters", testLogFilters},
    {"LOG", "Command line arguments", testLogArguments},
    {"LOG", "Dates", testDates},

    {"JSON", "Reading", testJsonRead},
    {"JSON", "Numbers", testJsonNumbers},
    {"JSON", "Invalid texts refused", testJsonRefused},
    {"JSON", "Too deep texts refused", testJsonDepth},
    {"JSON", "Escaped strings", testJsonStrings},
    {"JSON", "Any text written and read", testJsonTextRoundTrip},
    {"JSON", "New values", testJsonCreate},
    {"JSON", "Changing an object", testJsonObject},
    {"JSON", "Changing an array", testJsonArray},
    {"JSON", "Parent and key", testJsonParent},
    {"JSON", "Files", testJsonFile},
    {"JSON", "Used destination refused", testJsonUsedDest},

    {"ENCRYPTION", "Reference data from another program", testReference},
    {"ENCRYPTION", "Reference vault opens", testReferenceVault},
    {"ENCRYPTION", "Any size encrypted and decrypted", testAesRoundTrip},
    {"ENCRYPTION", "600000 rounds by default", testAesDefaultRounds},
    {"ENCRYPTION", "Never the same result", testAesNeverSame},
    {"ENCRYPTION", "Wrong password refused", testAesWrongPassword},
    {"ENCRYPTION", "Any altered byte detected", testAesAltered},
    {"ENCRYPTION", "Invalid format refused", testAesBadFormat},
    {"ENCRYPTION", "Invalid parameters refused", testAesBadParameters},
    {"ENCRYPTION", "File encrypted in place", testAesFile},

    {"ENTRIES", "Adding entries", testAddEntry},
    {"ENTRIES", "Special characters in every field", testSpecialCharacters},
    {"ENTRIES", "Removing entries", testRemoveEntry},
    {"ENTRIES", "Renaming apps and IDs", testRename},
    {"ENTRIES", "Changing note and tags", testModifyNoteTags},
    {"ENTRIES", "Link of an entry", testLink},
    {"ENTRIES", "Changing password, with history", testPasswordHistory},
    {"ENTRIES", "Reading one or all entries", testReadEntries},
    {"ENTRIES", "List of apps", testAppsInfo},
    {"ENTRIES", "Search by tags", testFindTags},
    {"ENTRIES", "Search by tags, same tag twice", testFindTagsTwice},
    {"ENTRIES", "Search by words", testFindWords},
    {"ENTRIES", "Vault versions", testVersions},
    {"ENTRIES", "Current time", testTime},

    {"VAULT", "Valid and invalid names", testVaultNames},
    {"VAULT", "File name to vault name", testFileNameToVault},
    {"VAULT", "New vault", testNewVault},
    {"VAULT", "Reading and writing bytes", testReadWriteVault},
    {"VAULT", "More than 64 MB refused", testTooBig},
    {"VAULT", "Erasing a file", testEraseVault},
    {"VAULT", "Renaming and copying", testRenameCopyVault},
    {"VAULT", "List of vaults", testListVaults},
    {"VAULT", "Structure errors located", testIntegrity},
    {"VAULT", "Encrypted file stays private", testVaultPermissions},
    {"VAULT", "Disk full, vault intact", testVaultDiskFull},
    {"VAULT", "Read-only folder, vault intact", testVaultReadOnly},
    {"VAULT", "Named pipe refused", testVaultPipe},
    {"VAULT", "Locked file, vault intact", testVaultLocked},

    {"BACKUP", "One copy a day", testBackupCreate},
    {"BACKUP", "Copy impossible, vault intact", testBackupImpossible},
    {"BACKUP", "Only the newest are kept", testBackupNewest},
    {"BACKUP", "Unchanged vault, no new copy", testBackupUnchanged},
    {"BACKUP", "List of backups", testBackupList},
    {"BACKUP", "Erasing the backups of a vault", testBackupErase},
    {"BACKUP", "Renaming a vault", testBackupRename},
    {"BACKUP", "Changing the master password", testBackupPassword},
    {"BACKUP", "Restoring", testBackupRestore},
    {"BACKUP", "From the GUI", testBackupSession},

    {"DISPLAY", "Messages and prompts", testMessages},
    {"DISPLAY", "Frames aligned at any width", testBoxes},
    {"DISPLAY", "Simple mode is plain ASCII", testSimpleBoxes},
    {"DISPLAY", "Nothing to display, invalid data", testEmptyBoxes},
    {"DISPLAY", "Help, version and info", testHelpPages},

    {"SESSION", "Creating a vault", testCreateSession},
    {"SESSION", "Opening a vault", testOpenSession},
    {"SESSION", "Saving several times", testSaveSession},
    {"SESSION", "Rolling back a failed change", testRollback},
    {"SESSION", "Vault changed by someone else", testConflict},
    {"SESSION", "Changing the master password", testChangePassword},
    {"SESSION", "Export and import", testExportImport},
    {"SESSION", "Importing an invalid JSON", testImportBadJson},
    {"SESSION", "Copy and rename", testCopyRename},
    {"SESSION", "Removing a vault", testRemoveVault},
    {"SESSION", "Actions logged", testSessionLog},
    {"SESSION", "Changing folders", testConfPaths},

    {"FAULTS SESSION", "Creating a vault", testFaultCreate},
    {"FAULTS SESSION", "Opening and saving a vault", testFaultSave},
    {"FAULTS SESSION", "Changing the master password", testFaultPassword},

    {"FAULTS FILES", "Exporting to JSON", testFaultExport},
    {"FAULTS FILES", "Importing over a vault", testFaultImport},
    {"FAULTS FILES", "Copying a vault", testFaultCopy},
    {"FAULTS FILES", "Never over an existing vault", testFaultExisting},
    {"FAULTS FILES", "Renaming a vault", testFaultRename},

    {"FAULTS BACKUP", "Making a backup", testFaultBackup},
    {"FAULTS BACKUP", "Restoring a backup", testFaultRestore},
    {"FAULTS BACKUP", "Changing the password of backups", testFaultBackupPassword},
    {"FAULTS BACKUP", "Renaming and erasing backups", testFaultBackupFolder},

    {"FAULTS OTHER", "Saving the config", testFaultConf},
    {"FAULTS OTHER", "Changing the default vault", testFaultDefaultVault},
    {"FAULTS OTHER", "First launch", testFaultSetup},
    {"FAULTS OTHER", "Changing entries", testFaultApi},
    {"FAULTS OTHER", "Reading entries", testFaultRead},
    {"FAULTS OTHER", "Reading lists and logs", testFaultLists},
    {"FAULTS OTHER", "Typing a password", testFaultInput},

    {"ROBUSTNESS", "Truncated vaults", testTruncatedVault},
    {"ROBUSTNESS", "300 altered vaults", testAlteredVault},
    {"ROBUSTNESS", "Encrypted but not a vault", testWellEncryptedGarbage},
    {"ROBUSTNESS", "10000 damaged JSON", testDamagedJson},
    {"ROBUSTNESS", "3000 random operations", testRandomOperations},

    {"CLI GENERAL", "Version, help, info", testCliGeneral},
    {"CLI GENERAL", "Help of each command", testCliHelp},
    {"CLI GENERAL", "First launch", testCliFirstLaunch},
    {"CLI GENERAL", "Damaged conf.json", testCliDamagedConf},
    {"CLI GENERAL", "config", testCliConfig},
    {"CLI GENERAL", "generate", testCliGenerate},
    {"CLI GENERAL", "log", testCliLog},
    {"CLI GENERAL", "Fancy mode", testCliFancy},

    {"CLI ENTRIES", "Master password", testCliMasterPassword},
    {"CLI ENTRIES", "create", testCliCreate},
    {"CLI ENTRIES", "create with a generated password", testCliCreateGenerated},
    {"CLI ENTRIES", "show", testCliShow},
    {"CLI ENTRIES", "show with tags and search", testCliSearch},
    {"CLI ENTRIES", "modify", testCliModify},
    {"CLI ENTRIES", "delete", testCliDelete},
    {"CLI ENTRIES", "Invalid arguments refused", testCliBadArguments},
    {"CLI ENTRIES", "No secret in the logs", testCliNoSecretInLogs},

    {"CLI VAULTS", "init and vaults", testCliInit},
    {"CLI VAULTS", "password", testCliChangePassword},
    {"CLI VAULTS", "copy and rename", testCliCopyRename},
    {"CLI VAULTS", "decrypt and encrypt", testCliDecryptEncrypt},
    {"CLI VAULTS", "remove", testCliRemove},
    {"CLI VAULTS", "backups and restore", testCliBackups},
    {"CLI VAULTS", "Vault from a newer CShield", testCliNewerVault},
    {"CLI VAULTS", "Damaged vault", testCliDamagedVault},
    {"CLI VAULTS", "Files readable by the owner only", testCliPermissions},

    {"SPEED", "2000 entries", testSpeedEntries},
    {"SPEED", "Encrypting and decrypting 10 MB", testSpeedEncrypt},
    {"SPEED", "Opening with 600000 rounds", testSpeedRounds},
    {"SPEED", "Thousands of log lines", testSpeedLog},
};

// Un test bloqué plus de TIMEOUT secondes arrête le programme
#define TIMEOUT 60
#ifdef _WIN32
static volatile LONG testNumber = 0;
static DWORD WINAPI watchdog(LPVOID unused){
    (void)unused;
    LONG seen = -1;
    for(int elapsed = 0; elapsed < TIMEOUT; elapsed++){
        if(seen != testNumber){
            seen = testNumber;
            elapsed = 0;
        }
        Sleep(1000);
    }
    ExitProcess(124);
}
#endif

#ifdef __SANITIZE_ADDRESS__
// Les fuites sont déjà comptées après chaque test : pas de second rapport à la fin du programme
const char* __asan_default_options(void);
const char* __asan_default_options(void){
    return "detect_leaks=0";
}
#endif

// tests --list                    : affiche les sections
// tests <section> <premier numéro> : lance les tests de la section
int main(int argc, char** argv){
    if(argc == 2){
        for(size_t i = 0; i < COUNT(LIST); i++){
            if(i == 0 || strcmp(LIST[i].section, LIST[i - 1].section) != 0){
                printf("%s\n", LIST[i].section);
            }
        }
        return 0;
    }
    char* folder = NULL;
    if(argc != 3 || getCShieldDir(&folder) || chdir(folder) != 0){
        return 2;
    }
#ifdef _WIN32
    bt_cp1252ToUtf8(&folder, folder);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);   // pas de fenêtre en cas de plantage
    CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
#endif
    snprintf(base, sizeof(base), "%s", folder);
    free(folder);
    setColumns("100");

    // Les résultats vont sur la sortie d'origine, l'affichage de CShield dans stdout.txt
    FILE* results = fdopen(dup(fileno(stdout)), "w");
    if(results == NULL || freopen("stdout.txt", "w", stdout) == NULL){
        return 2;
    }
    for(int i = atoi(argv[2]); i < (int)COUNT(LIST); i++){
        if(strcmp(LIST[i].section, argv[1]) != 0){
            continue;
        }
        fprintf(results, "%d\t%s\t%s\t", i, LIST[i].section, LIST[i].name);
        fflush(results);   // si le test plante, le lanceur sait lequel c'était
#ifdef _WIN32
        InterlockedIncrement(&testNumber);
#else
        alarm(TIMEOUT);
#endif
        // Remise à zéro : un test ne dépend pas du précédent
        failKind = FAIL_NOTHING;
        failDone = 0;
        failAfter = 0;
        memAlwaysMove = 1;
        memWatch(NULL);
        bt_setFancy(0);
        setColumns("100");
        type("");
        outputStart();
        seed = 12345;
        detail[0] = note[0] = '\0';
        int ready = resetWorld() == 0;
        long memBefore = memLive;
        int filesBefore = filesLive;

        double start = now();
        int state = ready ? LIST[i].run() : fail(__LINE__, "configuration de depart", "");
        double ms = now() - start;

        failKind = FAIL_NOTHING;
        memWatch(NULL);
        resetConf();   // libère la conf que CShield garde en mémoire
        if(state == 0 && memLive != memBefore){
            snprintf(detail, sizeof(detail), "%ld bloc(s) jamais libere(s)", memLive - memBefore);
            state = 1;
        }
        if(state == 0 && filesLive != filesBefore){
            snprintf(detail, sizeof(detail), "%d fichier(s) jamais ferme(s)", filesLive - filesBefore);
            state = 1;
        }
        for(char* c = detail; *c != '\0'; c++){
            if((unsigned char)*c < 0x20) *c = ' ';   // tout tient sur une ligne
        }
        fprintf(results, "%s\t%.3f\t%s\n", state == 0 ? "OK" : state == SKIPPED ? "SKIP" : "KO", ms, detail);
        fflush(results);
    }
    fclose(results);
    return 0;
}

#else
//////////////////////////////////////////// LANCEUR ////////////////////////////////////////////

#ifdef _WIN32
#define EXE ".exe"
#define MAKE "mingw32-make"
#define OPTIONS "-O2"   // pas d'AddressSanitizer avec MinGW
#define YYJSON_OPTIONS ""
#define popen _popen
#define pclose _pclose
#else
#define EXE ""
#define MAKE "make"
#define OPTIONS "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
#define YYJSON_OPTIONS "-O0"   // mêmes contrôles, mais 13 s de compilation au lieu de 100
#endif
#define PARALLEL 4      // commandes lancées en même temps
#define GREEN "\033[32m"
#define RED   "\033[31m"
#define BLUE  "\033[34m"
#define END   "\033[0m"

static char root[1000];   // dossier UNSTABLE ou STABLE
static char tmp[1000];    // dossier temporaire
static int stable;        // 1 : STABLE (yyjson et OpenSSL)

// Démarre une commande : lire son affichage, puis pclose donne son code
static FILE* start(const char* format, ...){
    static char command[30000], full[30100];
    va_list args;
    va_start(args, format);
    vsnprintf(command, sizeof(command), format, args);
    va_end(args);
#ifdef _WIN32
    snprintf(full, sizeof(full), "\"%s\"", command);   // cmd.exe retire les guillemets du bord
#else
    snprintf(full, sizeof(full), "%s", command);
#endif
    fflush(stdout);
    FILE* p = popen(full, "r");
    if(p == NULL){
        printf("Impossible de lancer : %s\n", command);
        exit(2);
    }
    return p;
}

// Attend la fin d'une commande. first reçoit la 1re ligne affichée ("" si rien)
static int finish(FILE* p, char* first, size_t size){
    char line[600];
    first[0] = '\0';
    while(fgets(line, sizeof(line), p) != NULL){
        if(first[0] == '\0'){
            line[strcspn(line, "\r\n")] = '\0';
            snprintf(first, size, "%s", line);
        }
    }
    return pclose(p);
}

static int fileExists(const char* folder, const char* name){
    char path[2100];
    struct stat infos;
    snprintf(path, sizeof(path), "%s/%s", folder, name);
    return stat(path, &infos) == 0;
}

// Contenu d'un fichier, NULL s'il n'existe pas (à libérer)
static char* readAll(const char* path, size_t* size){
    FILE* f = fopen(path, "rb");
    if(f == NULL){
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    *size = (size_t)ftell(f);
    rewind(f);
    char* data = (char*)calloc(*size + 1, 1);
    if(data == NULL || fread(data, 1, *size, f) != *size){
        printf("Impossible de lire %s\n", path);
        exit(2);
    }
    fclose(f);
    return data;
}

static void copyProgram(const char* name, const char* folder){
    char path[2100];
    size_t size = 0;
    snprintf(path, sizeof(path), "%s/%s" EXE, tmp, name);
    char* data = readAll(path, &size);
    snprintf(path, sizeof(path), "%s/%s" EXE, folder, name);
    FILE* f = fopen(path, "wb");
    if(data == NULL || f == NULL || fwrite(data, 1, size, f) != size || fclose(f) != 0){
        printf("Impossible de copier %s\n", name);
        exit(2);
    }
    free(data);
#ifndef _WIN32
    chmod(path, 0700);
#endif
}

static void newFolder(const char* format, ...){
    char path[2100];
    va_list args;
    va_start(args, format);
    vsnprintf(path, sizeof(path), format, args);
    va_end(args);
#ifdef _WIN32
    int state = _mkdir(path);
#else
    int state = mkdir(path, 0700);
#endif
    if(state != 0){
        printf("Impossible de creer %s\n", path);
        exit(2);
    }
}

#ifdef _WIN32
static UINT oldCp, oldInputCp;   // CShield change les pages de code de la console
#endif

static void cleanUp(void){   // tmp a été créé par ce programme
#ifdef _WIN32
    SetConsoleOutputCP(oldCp);
    SetConsoleCP(oldInputCp);
#endif
    if(tmp[0] == '\0' || chdir(root) != 0) return;   // Windows ne supprime pas le dossier courant
#ifdef _WIN32
    pclose(start("rmdir /s /q \"%s\"", tmp));
#else
    pclose(start("rm -rf \"%s\"", tmp));
#endif
}

static void prepareFolders(void){
    char path[900];
#ifdef _WIN32
    if(_fullpath(path, __FILE__, sizeof(path)) == NULL) path[0] = '\0';
    for(char* c = path; *c != '\0'; c++) if(*c == '\\') *c = '/';
#else
    char* real = realpath(__FILE__, NULL);
    snprintf(path, sizeof(path), "%s", real != NULL ? real : "");
    free(real);
#endif
    for(int i = 0; i < 2; i++){   // retire « /test.c » puis « /tests »
        char* slash = strrchr(path, '/');
        if(slash != NULL) *slash = '\0';
    }
    snprintf(root, sizeof(root), "%s", path);
    if(!fileExists(root, "src/CLI/cli.c")){
        printf("src/CLI/cli.c introuvable : lancer le programme depuis le dossier ou il a ete compile\n");
        exit(2);
    }
    stable = fileExists(root, "include/yyJSON");

#ifdef _WIN32
    char temp[MAX_PATH + 1];
    GetTempPathA(sizeof(temp), temp);
    for(char* c = temp; *c != '\0'; c++) if(*c == '\\') *c = '/';   // make et gcc préfèrent les /
    snprintf(tmp, sizeof(tmp), "%scshield_tests_%lu", temp, (unsigned long)GetCurrentProcessId());
    if(!CreateDirectoryA(tmp, NULL)){
#else
    snprintf(tmp, sizeof(tmp), "/tmp/cshield_tests.XXXXXX");
    if(mkdtemp(tmp) == NULL){
#endif
        printf("Impossible de creer %s\n", tmp);
        tmp[0] = '\0';
        exit(2);
    }
    atexit(cleanUp);
}

//////////////////////////////////////////// affichage ////////////////////////////////////////////

typedef struct { char name[100]; double ms; } Duration;
static struct { char name[40]; int ok, ko, skip; double ms; } sections[40];
static int nbSections = 0;
static Duration durations[400];
static int nbDurations = 0;
static char failed[400][100];
static int nbFailed = 0;

static void result(const char* section, const char* name, const char* state, double ms, const char* why){
    if(nbSections == 0 || strcmp(sections[nbSections - 1].name, section) != 0){
        printf("\n##### %s #####\n", section);
        snprintf(sections[nbSections++].name, sizeof(sections[0].name), "%s", section);
    }
    int s = nbSections - 1;
    int dots = 45 - (int)strlen(name);
    printf("%s%.*s: ", name, dots < 1 ? 1 : dots, ".............................................");
    if(strcmp(state, "SKIP") == 0){
        printf(BLUE "(skip)" END "\n");
        sections[s].skip++;
        fflush(stdout);
        return;
    }
    char full[100];
    snprintf(full, sizeof(full), "%s / %s", section, name);
    if(strcmp(state, "OK") == 0){
        printf(GREEN "OK" END " %6.0f ms\n", ms);
        sections[s].ok++;
    }else{
        printf(RED "KO" END " %6.0f ms (%s)\n", ms, why);
        sections[s].ko++;
        if(nbFailed < 400) snprintf(failed[nbFailed++], sizeof(failed[0]), "%s", full);
    }
    fflush(stdout);
    sections[s].ms += ms;
    if(nbDurations < 400){
        snprintf(durations[nbDurations].name, sizeof(durations[0].name), "%s", full);
        durations[nbDurations++].ms = ms;
    }
}

static int slower(const void* a, const void* b){
    double x = ((const Duration*)a)->ms, y = ((const Duration*)b)->ms;
    return (x < y) - (x > y);
}

//////////////////////////////////////////// compilation ////////////////////////////////////////////

static char sources[40][200];   // fichiers .c à compiler, depuis root
static int nbSources = 0;

static void listSources(void){
    static const char* fixed[] = {"src/CLI/cli.c", "src/GUI/gui_session.c", "tests/test.c"};   // tests/test.c : avec -DTESTS
    static const char* libs[2][3] = {{"include/CSON/cson.c", "include/AES-256-GCM/AES.c", NULL},
                                     {"include/yyJSON/yyjson.c", "include/yyJSON/bt_yyJSON_usage.c", "include/OpenSSL/bt_OpenSSL_usage.c"}};
    for(size_t i = 0; i < COUNT(fixed); i++) snprintf(sources[nbSources++], sizeof(sources[0]), "%s", fixed[i]);
    for(size_t i = 0; i < 3 && libs[stable][i] != NULL; i++) snprintf(sources[nbSources++], sizeof(sources[0]), "%s", libs[stable][i]);
    char path[1100];
    snprintf(path, sizeof(path), "%s/include/common", root);
    DIR* d = opendir(path);
    struct dirent* e;
    while(d != NULL && (e = readdir(d)) != NULL){
        size_t length = strlen(e->d_name);
        if(strncmp(e->d_name, "bt_", 3) == 0 && length > 2 && strcmp(e->d_name + length - 2, ".c") == 0 && nbSources < (int)COUNT(sources)){
            snprintf(sources[nbSources++], sizeof(sources[0]), "include/common/%.150s", e->d_name);
        }
    }
    if(d != NULL) closedir(d);
}

// Affiche tout ce qu'une commande de compilation a dit. 1 si elle a échoué
static int buildFailed(FILE* p){
    char line[600];
    while(fgets(line, sizeof(line), p) != NULL) printf("%s", line);
    return pclose(p) != 0;
}

// Compile tout (PARALLEL à la fois), puis fait deux programmes : tests (avec les pannes simulées) et cshield. 1 si échec
static int buildAll(void){
    const char* includes = stable ? "-Iinclude/yyJSON -Iinclude/OpenSSL -Iinclude/common -Isrc/GUI"
                                  : "-Iinclude/CSON -Iinclude/AES-256-GCM -Iinclude/common -Isrc/GUI";
    const char* libs = stable ? "-lcrypto" : "";
    FILE* running[COUNT(sources)];
    char objects[5000] = "";
    int broken = 0;
    if(chdir(root) != 0) return 1;
    for(int i = 0; i < nbSources; i++){
        if(i >= PARALLEL) broken |= buildFailed(running[i - PARALLEL]);
        int isTest = strcmp(sources[i], "tests/test.c") == 0;
        running[i] = start("gcc %s %s %s %s -c \"%s\" -o \"%s/%d.o\" 2>&1", isTest ? "-std=gnu11 -Wall -Wextra -DTESTS" : "-std=c11 -w",
                           OPTIONS, strstr(sources[i], "yyjson.c") != NULL ? YYJSON_OPTIONS : "", includes, sources[i], tmp, i);
        if(i > 2) snprintf(objects + strlen(objects), sizeof(objects) - strlen(objects), " %d.o", i);
    }
    for(int i = nbSources > PARALLEL ? nbSources - PARALLEL : 0; i < nbSources; i++) broken |= buildFailed(running[i]);
    if(broken || chdir(tmp) != 0) return 1;
#ifdef _WIN32
    const char* wrap = "-Wl,--wrap=__imp_MoveFileExA,--wrap=BCryptGenRandom";
    const char* system = "-lbcrypt";
#else
    const char* wrap = "-Wl,--wrap=rename,--wrap=getrandom";
    const char* system = "";
#endif
    FILE* tests = start("gcc %s %s%s -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free,--wrap=fopen,--wrap=fclose,--wrap=fread,--wrap=fwrite,--wrap=ferror "
                        "1.o 2.o%s -o tests" EXE " %s %s 2>&1", OPTIONS, wrap, stable ? ",--wrap=RAND_bytes" : "", objects, libs, system);
    FILE* cli = start("gcc %s 0.o%s -o cshield" EXE " %s %s 2>&1", OPTIONS, objects, libs, system);
    broken = buildFailed(tests);
    return buildFailed(cli) || broken;
}

// Un test de compilation : OK si le code est 0 et que rien n'a été affiché
static int compiles(const char* name, FILE* p, double begin){
    char message[300];
    int code = finish(p, message, sizeof(message));
    result("COMPILATION", name, code == 0 && message[0] == '\0' ? "OK" : "KO", now() - begin, message);
    return code;
}

static FILE* startMake(void){   // pendant que les tests se compilent
    newFolder("%s/build", tmp);
    newFolder("%s/build/gui", tmp);
    return start(MAKE " -s -j%d -C \"%s\" \"BUILD=%s/build\" \"CLI=%s/make_cshield" EXE "\" 2>&1", PARALLEL / 2, root, tmp, tmp);
}

static void testCompilation(FILE* make, double begin, double buildMs){
    char message[300], path[1100];
    int code = compiles("make without warnings", make, begin);

    begin = now();
    code = finish(start("\"%s/make_cshield" EXE "\" --version 2>&1", tmp), message, sizeof(message));
    result("COMPILATION", "Program built by make starts", code == 0 ? "OK" : "KO", now() - begin, message);

    if(finish(start("pkg-config --exists gtk4 libadwaita-1 2>&1"), message, sizeof(message)) != 0){
        result("COMPILATION", "GUI built by make", "SKIP", 0, "");   // GTK4 ou libadwaita absent
    }else{
        begin = now();
        code = finish(start(MAKE " -s -j%d -C \"%s\" -f gui.mk MSYSTEM=UCRT64 \"BUILD=%s/build\" \"CLI=%s/make_cshield" EXE "\" \"GUI=%s/gui" EXE "\" 2>&1",
                            PARALLEL / 2, root, tmp, tmp, tmp), message, sizeof(message));
        result("COMPILATION", "GUI built by make", code == 0 ? "OK" : "KO", now() - begin, message);
    }

#ifdef _WIN32
    (void)buildMs;
    result("COMPILATION", "Tests built with ASan and UBSan", "SKIP", 0, "");
#else
    result("COMPILATION", "Tests built with ASan and UBSan", "OK", buildMs, "");
#endif

    // Le même fichier de tests des deux côtés
    begin = now();
    size_t size = 0, otherSize = 0;
    snprintf(path, sizeof(path), "%s/tests/test.c", root);
    char* mine = readAll(path, &size);
    snprintf(path, sizeof(path), "%s/../%s/tests/test.c", root, stable ? "UNSTABLE" : "STABLE");
    char* other = readAll(path, &otherSize);
    if(other == NULL){
        result("COMPILATION", "Same tests for UNSTABLE and STABLE", "SKIP", 0, "");
    }else{
        int equal = size == otherSize && memcmp(mine, other, size) == 0;
        result("COMPILATION", "Same tests for UNSTABLE and STABLE", equal ? "OK" : "KO", now() - begin, "tests/test.c differe : le recopier");
    }
    free(mine);
    free(other);
}

//////////////////////////////////////////// tests ////////////////////////////////////////////

// Lance la section dans son dossier, à partir du test numéro first. Les résultats vont dans out.log
static FILE* startSection(int number, const char* section, int first){
    return start("\"%s/s%d/tests" EXE "\" \"%s\" %d > \"%s/s%d.out\" 2> \"%s/s%d.err\"", tmp, number, section, first, tmp, number, tmp, number);
}

// Attend la fin de la section et affiche ses résultats. La relance au test suivant tant qu'elle plante
static void finishSection(FILE* p, int number, const char* asked){
    int crashed;
    do{
        int code = pclose(p);
        crashed = 0;
        char path[1100], section[40] = "", name[100] = "";
        size_t size = 0;
        int index = -1;
        snprintf(path, sizeof(path), "%s/s%d.out", tmp, number);
        char* text = readAll(path, &size);
        for(char* line = text; line != NULL && *line != '\0'; ){
            char state[8] = "", why[1000] = "";
            double ms = 0;
            size_t length = strcspn(line, "\n");
            char last = line[length];
            line[length] = '\0';
            int read = sscanf(line, "%d\t%39[^\t]\t%99[^\t]\t%7[^\t]\t%lf\t%999[^\r\n]", &index, section, name, state, &ms, why);
            crashed = read == 3;   // le nom sans le résultat : arrêté pendant ce test
            if(read >= 5) result(section, name, state, ms, why);
            line += length + (last == '\n');
        }
        free(text);
        if(crashed){
            char why[400];
            snprintf(why, sizeof(why), "plantage ou plus de 60 s, code %d", code);
            snprintf(path, sizeof(path), "%s/s%d.err", tmp, number);
            char* errors = readAll(path, &size);
            char* report = errors == NULL ? NULL : strstr(errors, "runtime error: ");
            if(report == NULL && errors != NULL) report = strstr(errors, "AddressSanitizer: ");
            if(report != NULL) snprintf(why, sizeof(why), "%.*s", (int)strcspn(report, "\n"), report);
            free(errors);
            result(section, name, "KO", 0, why);
            p = startSection(number, asked, index + 1);
        }else if(code != 0){
            result(asked, "LAUNCHER", "KO", 0, "le programme de tests s'est mal termine");
        }
    }while(crashed);
}

static char names[40][40];     // sections du programme de tests
static FILE* running[40];
static int nbNames = 0, nbStarted = 0;

static void startNext(void){
    char folder[1100];
    snprintf(folder, sizeof(folder), "%s/s%d", tmp, nbStarted);
    newFolder("%s", folder);
    copyProgram("tests", folder);
    copyProgram("cshield", folder);
    running[nbStarted] = startSection(nbStarted, names[nbStarted], 0);
    nbStarted++;
}

static void startSections(void){
    FILE* p = start("\"%s/tests" EXE "\" --list", tmp);
    while(nbNames < 40 && fgets(names[nbNames], sizeof(names[0]), p) != NULL){
        names[nbNames][strcspn(names[nbNames], "\r\n")] = '\0';
        nbNames++;
    }
    if(pclose(p) != 0) nbNames = 0;
    while(nbStarted < nbNames && nbStarted < PARALLEL) startNext();
}

static void finishSections(void){
    if(nbNames == 0){
        result("LAUNCHER", "Test program starts", "KO", 0, "le programme de tests ne demarre pas");
    }
    for(int i = 0; i < nbNames; i++){
        finishSection(running[i], i, names[i]);
        if(nbStarted < nbNames) startNext();
    }
}

int main(void){
    double begin = now();
#ifdef _WIN32
    oldCp = GetConsoleOutputCP();
    oldInputCp = GetConsoleCP();
    SetConsoleOutputCP(CP_UTF8);
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);   // couleurs dans les anciennes consoles
    DWORD mode;
    if(GetConsoleMode(console, &mode)) SetConsoleMode(console, mode | 0x0004);
#endif
    prepareFolders();
    listSources();

    printf("CShield %s\nCompilation...\n", stable ? "STABLE (yyjson, OpenSSL)" : "UNSTABLE (CSON, AES-256-GCM)");
    double makeBegin = now();
    FILE* make = startMake();
    if(buildAll()){
        printf("La compilation a echoue\n");
        if(stable) printf("STABLE a besoin d'OpenSSL : paquet libssl-dev (Debian), ou mingw-w64-ucrt-x86_64-openssl (MSYS2)\n");
        return 2;
    }
    double buildMs = now() - begin;

    startSections();       // les 4 premières tournent pendant les tests de compilation
    testCompilation(make, makeBegin, buildMs);
    finishSections();

    int ok = 0, ko = 0, skip = 0;
    double ms = 0;
    printf("\n##### SUMMARY #####\n%-18s %6s %6s %6s %6s %10s\n", "Section", "Tests", "OK", "KO", "Skip", "Time");
    for(int i = 0; i < nbSections; i++){
        printf("%-18s %6d %6d %6d %6d %8.2f s\n", sections[i].name, sections[i].ok + sections[i].ko + sections[i].skip,
               sections[i].ok, sections[i].ko, sections[i].skip, sections[i].ms / 1000);
        ok += sections[i].ok;
        ko += sections[i].ko;
        skip += sections[i].skip;
        ms += sections[i].ms;
    }
    printf("%-18s %6d %6d %6d %6d %8.2f s\n", "TOTAL", ok + ko + skip, ok, ko, skip, ms / 1000);

    printf("\nBuild time.........: %.2f s\n", buildMs / 1000);
    printf("Tests time.........: %.2f s\n", ms / 1000);
    printf("Total time.........: %.2f s\n", (now() - begin) / 1000);

    qsort(durations, (size_t)nbDurations, sizeof(Duration), slower);
    printf("\nSlowest tests:\n");
    for(int i = 0; i < 5 && i < nbDurations; i++){
        printf("  %-50s %6.0f ms\n", durations[i].name, durations[i].ms);
    }

    if(ko > 0){
        printf("\nFailed tests:\n");
        for(int i = 0; i < nbFailed; i++) printf("  " RED "%s" END "\n", failed[i]);
        printf("\n" RED "%d KO" END ", %d OK", ko, ok);
    }else{
        printf("\n" GREEN "%d tests OK" END, ok);
    }
    if(skip > 0) printf(", " BLUE "%d skip" END " (other system, or missing on this PC)", skip);
    printf("\n");
    return ko > 0;
}
#endif
