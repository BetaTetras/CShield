// Traces de plantage du GUI dans log/error.log (voir gui_crash.h).
//
// Pendant un plantage la mémoire peut être abîmée : le code qui écrit la trace n'alloue rien
// (tampons statiques, pas de malloc ni de printf) et écrit le fichier avec les appels du système.

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
    #define _GNU_SOURCE         // dladdr (glibc)
#endif

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <unistd.h>
    #include <fcntl.h>
    #include <sys/stat.h>
    #include <dlfcn.h>
    #if defined(__has_include)
        #if __has_include(<execinfo.h>)
            #include <execinfo.h>
            #define CS_HAVE_BACKTRACE 1
        #endif
    #endif
#endif

#include <glib.h>

#include "gui_crash.h"
#include "bt_conf.h"

#define CS_PATH_MAX 1024
#define CS_STEPS 6              // étapes gardées
#define CS_STEP_LEN 120
#define CS_LINE_MAX 3800        // getAllErrorLog lit des lignes de moins de 4096 octets
#define CS_FRAMES 28            // adresses de la pile d'appels
#define CS_GLIB_MAX 40          // messages GLib écrits par lancement, au-delà on n'écrit plus rien

static char logPath[CS_PATH_MAX];       // log/error.log, dans l'encodage de fopen (Windows-1252 sous Windows)
static char logDir[CS_PATH_MAX];
static char markPath[CS_PATH_MAX];      // log/crash.flag : dit au lancement suivant qu'il y a eu un plantage
static int ready = 0;

static char steps[CS_STEPS][CS_STEP_LEN];
static volatile unsigned int stepCount = 0;

static char crashLine[CS_LINE_MAX];     // statique : pas de gros tampon sur une pile peut-être pleine (stack overflow)

static GMutex writeLock;                // messages GLib : ils peuvent venir de plusieurs threads
static int glibCount = 0;
static GHashTable* glibSeen = NULL;     // un même message n'est écrit qu'une fois par lancement

/* ---------- Écriture sans allocation ---------- */

typedef struct{
    char* buf;
    size_t len;
    size_t cap;         // place pour le texte, le '\0' en plus
}Out;

static void put(Out* o,const char* s){
    while(s != NULL && *s != '\0' && o->len < o->cap){
        char c = *s++;
        if(c == '\n' || c == '\r' || c == '\t'){
            c = ' ';        // une trace = une ligne
        }
        o->buf[o->len++] = c;
    }
    o->buf[o->len] = '\0';
}

// parseErrorLogLine coupe la ligne à son 4e '-' : la partie "fichier:ligne fonction()" ne doit pas en contenir
static void putNoDash(Out* o,const char* s){
    while(s != NULL && *s != '\0' && o->len < o->cap){
        char c = *s++;
        if(c == '-' || c == '\n' || c == '\r' || c == ' '){
            c = '_';
        }
        o->buf[o->len++] = c;
    }
    o->buf[o->len] = '\0';
}

static void putHex(Out* o,uint64_t value){
    char tmp[19];
    int i = 18;
    tmp[i] = '\0';
    do{
        tmp[--i] = "0123456789abcdef"[value & 0xF];
        value >>= 4;
    }while(value != 0 && i > 2);
    tmp[--i] = 'x';
    tmp[--i] = '0';
    put(o,tmp + i);
}

static void putDec(Out* o,unsigned long value,int width){
    char tmp[24];
    int i = 23;
    tmp[i] = '\0';
    do{
        tmp[--i] = (char)('0' + value % 10);
        value /= 10;
        width--;
    }while((value != 0 || width > 0) && i > 0);
    put(o,tmp + i);
}

// Même date que bt_logError : "AAAA-MM-JJ HH:MM:SS", heure locale
static void putDate(Out* o){
    unsigned long year,month,day,hour,minute,second;
    #ifdef _WIN32
        SYSTEMTIME now;
        GetLocalTime(&now);
        year = now.wYear; month = now.wMonth; day = now.wDay;
        hour = now.wHour; minute = now.wMinute; second = now.wSecond;
    #else
        time_t t = time(NULL);
        struct tm now;
        if(localtime_r(&t,&now) == NULL){
            put(o,"0000-00-00 00:00:00");
            return;
        }
        year = (unsigned long)now.tm_year + 1900; month = (unsigned long)now.tm_mon + 1; day = (unsigned long)now.tm_mday;
        hour = (unsigned long)now.tm_hour; minute = (unsigned long)now.tm_min; second = (unsigned long)now.tm_sec;
    #endif
    putDec(o,year,4); put(o,"-"); putDec(o,month,2); put(o,"-"); putDec(o,day,2);
    put(o," ");
    putDec(o,hour,2); put(o,":"); putDec(o,minute,2); put(o,":"); putDec(o,second,2);
}

// Début de ligne au format de bt_logError : "[date] - Error : fichier:ligne fonction() - "
static void startLine(Out* o,const char* file,unsigned long line,const char* func){
    o->len = 0;
    o->buf[0] = '\0';
    put(o,"[");
    putDate(o);
    put(o,"] - Error : ");
    putNoDash(o,file);
    put(o,":");
    putDec(o,line,1);
    put(o," ");
    putNoDash(o,func);
    put(o,"() - ");
}

// Ajoute la ligne à log/error.log avec les appels du système (rien n'est alloué)
static void appendLine(Out* o){
    #ifdef _WIN32
        const char* end = "\r\n";       // comme fopen("a") en mode texte dans bt_logError
    #else
        const char* end = "\n";
    #endif
    // Les appelants réservent 3 octets après cap ("\r\n" et '\0') : la fin de ligne tient toujours
    size_t len = o->len;
    char* text = o->buf;
    size_t endLen = strlen(end);
    memcpy(text + len,end,endLen + 1);
    len += endLen;
    #ifdef _WIN32
        CreateDirectoryA(logDir,NULL);
        HANDLE file = CreateFileA(logPath,FILE_APPEND_DATA,FILE_SHARE_READ | FILE_SHARE_WRITE,NULL,
                                  OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        if(file == INVALID_HANDLE_VALUE){
            return;
        }
        DWORD written = 0;
        WriteFile(file,text,(DWORD)len,&written,NULL);
        CloseHandle(file);
    #else
        mkdir(logDir,0700);
        int fd = open(logPath,O_WRONLY | O_APPEND | O_CREAT,0600);
        if(fd < 0){
            return;
        }
        ssize_t written = write(fd,text,len);
        (void)written;
        close(fd);
    #endif
}

static void markCrash(void){
    #ifdef _WIN32
        HANDLE file = CreateFileA(markPath,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        if(file != INVALID_HANDLE_VALUE){
            CloseHandle(file);
        }
    #else
        int fd = open(markPath,O_WRONLY | O_CREAT | O_TRUNC,0600);
        if(fd >= 0){
            close(fd);
        }
    #endif
}

/* ---------- Étapes ---------- */

void cs_crashStep(const char* format,...){
    unsigned int slot = stepCount % CS_STEPS;
    va_list args;
    va_start(args,format);
    g_vsnprintf(steps[slot],CS_STEP_LEN,format,args);
    va_end(args);
    stepCount = stepCount + 1;
}

static void putSteps(Out* o){
    unsigned int count = stepCount;
    unsigned int first = 0;
    if(count > CS_STEPS){
        first = count - CS_STEPS;
    }
    put(o," | last steps: ");
    if(count == 0){
        put(o,"none");
        return;
    }
    for(unsigned int i=first;i<count;i++){
        if(i > first){
            put(o," > ");
        }
        put(o,steps[i % CS_STEPS]);
    }
}

/* ---------- Windows ---------- */

#ifdef _WIN32

static LPTOP_LEVEL_EXCEPTION_FILTER previousFilter = NULL;
static volatile LONG crashing = 0;

static const char* exceptionName(DWORD code){
    switch(code){
        case EXCEPTION_ACCESS_VIOLATION:        return "invalid memory access";
        case EXCEPTION_STACK_OVERFLOW:          return "stack overflow";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:      return "integer division by zero";
        case EXCEPTION_INT_OVERFLOW:            return "integer overflow";
        case EXCEPTION_ILLEGAL_INSTRUCTION:     return "illegal instruction";
        case EXCEPTION_PRIV_INSTRUCTION:        return "privileged instruction";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:   return "array bounds exceeded";
        case EXCEPTION_DATATYPE_MISALIGNMENT:   return "misaligned data";
        case EXCEPTION_IN_PAGE_ERROR:           return "page read error";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:      return "floating point division by zero";
        case EXCEPTION_FLT_INVALID_OPERATION:   return "invalid floating point operation";
        case 0xC0000374:                        return "heap corruption";
        default:                                return "unexpected exception";
    }
}

// "module.dll+0x1234" : le décalage dans le module se retrouve avec addr2line ou nm sur le même .exe/.dll
static void putFrame(Out* o,uint64_t address){
    HMODULE module = NULL;
    char name[MAX_PATH];
    if(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          (LPCSTR)(uintptr_t)address,&module) && module != NULL
       && GetModuleFileNameA(module,name,sizeof name) > 0){
        const char* base = name;
        for(const char* c = name;*c != '\0';c++){
            if(*c == '\\' || *c == '/'){
                base = c + 1;
            }
        }
        put(o,base);
        put(o,"+");
        putHex(o,address - (uint64_t)(uintptr_t)module);
    }else{
        putHex(o,address);
    }
}

static void putCapturedStack(Out* o,ULONG skip){
    void* frames[CS_FRAMES];
    USHORT count = CaptureStackBackTrace(skip,CS_FRAMES,frames,NULL);
    put(o," | stack: ");
    for(USHORT i=0;i<count;i++){
        if(i > 0){
            put(o," < ");
        }
        putFrame(o,(uint64_t)(uintptr_t)frames[i]);
    }
}

#if defined(__x86_64__) || defined(_M_X64)
static CONTEXT walkContext;     // statique, comme crashLine

// Pile d'appels à partir de l'endroit exact du plantage (le contexte de l'exception)
static void putStackFromContext(Out* o,const CONTEXT* context){
    walkContext = *context;
    CONTEXT* c = &walkContext;
    ULONG_PTR lowLimit = 0;
    ULONG_PTR highLimit = 0;
    GetCurrentThreadStackLimits(&lowLimit,&highLimit);  // la pile du thread qui a planté : on n'en sort pas
    uint64_t low = (uint64_t)lowLimit;
    uint64_t high = (uint64_t)highLimit;
    put(o," | stack: ");
    for(int i=0;i<CS_FRAMES && c->Rip != 0;i++){
        if(i > 0){
            put(o," < ");
        }
        putFrame(o,c->Rip);
        DWORD64 imageBase = 0;
        PRUNTIME_FUNCTION function = RtlLookupFunctionEntry(c->Rip,&imageBase,NULL);
        if(function == NULL){
            // Fonction "feuille" : l'adresse de retour est au sommet de la pile
            if(c->Rsp < low || c->Rsp + 8 > high){
                break;
            }
            c->Rip = *(DWORD64*)(uintptr_t)c->Rsp;
            c->Rsp += 8;
        }else{
            PVOID handlerData = NULL;
            DWORD64 establisherFrame = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER,imageBase,c->Rip,function,c,&handlerData,&establisherFrame,NULL);
        }
        if(c->Rsp < low || c->Rsp > high){
            break;
        }
    }
}
#endif

static LONG WINAPI onUnhandledException(EXCEPTION_POINTERS* info){
    if(InterlockedExchange(&crashing,1) == 0 && ready && info != NULL && info->ExceptionRecord != NULL){
        EXCEPTION_RECORD* record = info->ExceptionRecord;
        Out o = {crashLine,0,sizeof crashLine - 3};
        startLine(&o,"src/GUI/gui_crash.c",__LINE__,"onUnhandledException");
        put(&o,"CRASH of the GUI: ");
        put(&o,exceptionName(record->ExceptionCode));
        put(&o," (code ");
        putHex(&o,record->ExceptionCode);
        put(&o,")");
        if(record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && record->NumberParameters >= 2){
            ULONG_PTR kind = record->ExceptionInformation[0];
            if(kind == 0){
                put(&o," while reading ");
            }else if(kind == 1){
                put(&o," while writing ");
            }else{
                put(&o," while executing ");
            }
            putHex(&o,(uint64_t)record->ExceptionInformation[1]);
        }
        put(&o," at ");
        putFrame(&o,(uint64_t)(uintptr_t)record->ExceptionAddress);
        putSteps(&o);
        #if defined(__x86_64__) || defined(_M_X64)
            if(info->ContextRecord != NULL){
                putStackFromContext(&o,info->ContextRecord);
            }
        #else
            putCapturedStack(&o,0);
        #endif
        appendLine(&o);
        markCrash();
    }
    if(previousFilter != NULL){
        return previousFilter(info);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// abort() : assertion ratée, g_error(), erreur fatale de GLib ou de GTK
static void onAbort(int sig){
    (void)sig;
    if(InterlockedExchange(&crashing,1) == 0 && ready){
        Out o = {crashLine,0,sizeof crashLine - 3};
        startLine(&o,"src/GUI/gui_crash.c",__LINE__,"onAbort");
        put(&o,"CRASH of the GUI: abort() was called (failed assertion or fatal GLib/GTK error)");
        putSteps(&o);
        putCapturedStack(&o,1);
        appendLine(&o);
        markCrash();
    }
}

// Paramètre invalide passé à une fonction du runtime C (ex. fclose(NULL)) : Windows arrête le programme sans trace
static void onInvalidParameter(const wchar_t* expression,const wchar_t* function,const wchar_t* file,
                               unsigned int line,uintptr_t reserved){
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    if(InterlockedExchange(&crashing,1) == 0 && ready){
        Out o = {crashLine,0,sizeof crashLine - 3};
        startLine(&o,"src/GUI/gui_crash.c",__LINE__,"onInvalidParameter");
        put(&o,"CRASH of the GUI: invalid parameter passed to a C runtime function");
        putSteps(&o);
        putCapturedStack(&o,1);
        appendLine(&o);
        markCrash();
    }
    abort();
}

#else

/* ---------- Linux et autres systèmes POSIX ---------- */

static volatile sig_atomic_t crashing = 0;
static char alternateStack[64 * 1024];  // le gestionnaire tourne ici : il marche même quand la pile est pleine

static const char* signalName(int sig){
    switch(sig){
        case SIGSEGV:   return "SIGSEGV (invalid memory access)";
        case SIGBUS:    return "SIGBUS (invalid memory access)";
        case SIGFPE:    return "SIGFPE (arithmetic error, such as a division by zero)";
        case SIGILL:    return "SIGILL (illegal instruction)";
        case SIGABRT:   return "SIGABRT (abort: failed assertion or fatal GLib/GTK error)";
        default:        return "unexpected signal";
    }
}

static void onSignal(int sig,siginfo_t* info,void* context){
    (void)context;
    if(!crashing && ready){
        crashing = 1;
        Out o = {crashLine,0,sizeof crashLine - 3};
        startLine(&o,"src/GUI/gui_crash.c",__LINE__,"onSignal");
        put(&o,"CRASH of the GUI: ");
        put(&o,signalName(sig));
        if((sig == SIGSEGV || sig == SIGBUS) && info != NULL){
            put(&o," at address ");
            putHex(&o,(uint64_t)(uintptr_t)info->si_addr);
        }
        putSteps(&o);
        #ifdef CS_HAVE_BACKTRACE
            void* frames[CS_FRAMES];
            int count = backtrace(frames,CS_FRAMES);
            put(&o," | stack: ");
            for(int i=0;i<count;i++){
                if(i > 0){
                    put(&o," < ");
                }
                Dl_info where;
                if(dladdr(frames[i],&where) != 0 && where.dli_fname != NULL){
                    const char* base = strrchr(where.dli_fname,'/');
                    if(base != NULL){
                        put(&o,base + 1);
                    }else{
                        put(&o,where.dli_fname);
                    }
                    put(&o,"+");
                    putHex(&o,(uint64_t)((uintptr_t)frames[i] - (uintptr_t)where.dli_fbase));
                }else{
                    putHex(&o,(uint64_t)(uintptr_t)frames[i]);
                }
            }
        #endif
        appendLine(&o);
        markCrash();
    }
    // SA_RESETHAND a remis l'action par défaut : le signal relancé termine le programme comme sans nous
    raise(sig);
}

#endif

/* ---------- Messages de GLib, GTK et libadwaita ---------- */

static char* fieldString(const GLogField* fields,gsize count,const char* key){
    for(gsize i=0;i<count;i++){
        if(g_strcmp0(fields[i].key,key) == 0 && fields[i].value != NULL){
            if(fields[i].length < 0){
                return g_strdup(fields[i].value);
            }
            return g_strndup(fields[i].value,(gsize)fields[i].length);
        }
    }
    return NULL;
}

static GLogWriterOutput onGLibLog(GLogLevelFlags level,const GLogField* fields,gsize count,gpointer data){
    const char* levelName = NULL;       // les autres niveaux (message, info, debug) ne sont pas tracés
    if(level & G_LOG_LEVEL_ERROR){
        levelName = "ERROR";
    }else if(level & G_LOG_LEVEL_CRITICAL){
        levelName = "CRITICAL";
    }else if(level & G_LOG_LEVEL_WARNING){
        levelName = "WARNING";
    }
    if(levelName != NULL && ready){
        char* domain = fieldString(fields,count,"GLIB_DOMAIN");
        char* message = fieldString(fields,count,"MESSAGE");
        char* file = fieldString(fields,count,"CODE_FILE");
        char* line = fieldString(fields,count,"CODE_LINE");
        char* func = fieldString(fields,count,"CODE_FUNC");
        const char* domainText = "";        // "Gtk-WARNING: ..." quand le domaine est connu
        const char* domainSep = "";
        if(domain != NULL){
            domainText = domain;
            domainSep = "-";
        }
        const char* messageText = "(no message)";
        if(message != NULL){
            messageText = message;
        }
        char* reason = g_strdup_printf("%s%s%s: %s",domainText,domainSep,levelName,messageText);
        g_mutex_lock(&writeLock);
        if(glibSeen == NULL){
            glibSeen = g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
        }
        if(glibCount < CS_GLIB_MAX && !g_hash_table_contains(glibSeen,reason)){
            glibCount++;
            g_hash_table_add(glibSeen,g_strdup(reason));
            char buffer[CS_LINE_MAX];
            Out o = {buffer,0,sizeof buffer - 3};
            // Sans fichier source (message envoyé avec g_log, pas en "structuré") : le domaine, ex. "Gtk:0 g_log()"
            const char* where = "GLib";
            if(file != NULL){
                where = file;
            }else if(domain != NULL){
                where = domain;
            }
            while(g_str_has_prefix(where,"../")){
                where += 3;
            }
            unsigned long lineNumber = 0;
            if(line != NULL){
                lineNumber = strtoul(line,NULL,10);
            }
            const char* funcName = "g_log";
            if(func != NULL){
                funcName = func;
            }
            startLine(&o,where,lineNumber,funcName);
            put(&o,reason);
            if(glibCount == CS_GLIB_MAX){
                put(&o," (the next GLib/GTK messages of this session are not logged)");
            }
            appendLine(&o);
        }
        g_mutex_unlock(&writeLock);
        g_free(reason);
        g_free(domain);
        g_free(message);
        g_free(file);
        g_free(line);
        g_free(func);
    }
    return g_log_writer_default(level,fields,count,data);
}

/* ---------- Mise en place ---------- */

void cs_crashInstall(void){
    char* path = NULL;
    if(getErrorLogPath(&path) == 0 && path != NULL && strlen(path) + 16 < CS_PATH_MAX){
        g_strlcpy(logPath,path,sizeof logPath);
        g_strlcpy(logDir,path,sizeof logDir);
        char* slash = strrchr(logDir,'/');
        char* backslash = strrchr(logDir,'\\');
        if(backslash != NULL && (slash == NULL || backslash > slash)){
            slash = backslash;
        }
        if(slash != NULL){
            *slash = '\0';
            g_snprintf(markPath,sizeof markPath,"%s/crash.flag",logDir);
            ready = 1;
        }
    }
    free(path);

    g_log_set_writer_func(onGLibLog,NULL,NULL);

    #ifdef _WIN32
        ULONG guarantee = 64 * 1024;            // de la place pour écrire la trace d'un "stack overflow"
        SetThreadStackGuarantee(&guarantee);
        previousFilter = SetUnhandledExceptionFilter(onUnhandledException);
        signal(SIGABRT,onAbort);
        _set_invalid_parameter_handler(onInvalidParameter);
    #else
        stack_t alternate;
        memset(&alternate,0,sizeof alternate);
        alternate.ss_sp = alternateStack;
        alternate.ss_size = sizeof alternateStack;
        sigaltstack(&alternate,NULL);
        struct sigaction action;
        memset(&action,0,sizeof action);
        action.sa_sigaction = onSignal;
        action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
        sigemptyset(&action.sa_mask);
        const int signals[] = {SIGSEGV,SIGBUS,SIGFPE,SIGILL,SIGABRT};
        for(size_t i=0;i<sizeof signals / sizeof signals[0];i++){
            sigaction(signals[i],&action,NULL);
        }
        #ifdef CS_HAVE_BACKTRACE
            void* warmUp[1];
            backtrace(warmUp,1);                // charge libgcc maintenant : pendant un plantage, backtrace n'alloue plus
        #endif
    #endif
    cs_crashStep("started");
}

int cs_crashLastRunCrashed(void){
    if(!ready){
        return 0;
    }
    FILE* mark = fopen(markPath,"r");
    if(mark == NULL){
        return 0;
    }
    fclose(mark);
    remove(markPath);
    return 1;
}

static gboolean runCrashTest(gpointer data){
    char* what = data;
    cs_crashStep("crash test (%s)",what);
    if(g_strcmp0(what,"abort") == 0){
        abort();
    }else if(g_strcmp0(what,"critical") == 0){
        g_critical("CShield crash test: this CRITICAL message is expected");
    }else{
        volatile int* volatile nowhere = NULL;  // volatile deux fois : le compilateur garde l'écriture qui plante
        *nowhere = 1;
    }
    g_free(what);
    return G_SOURCE_REMOVE;
}

void cs_crashTestIfAsked(void){
    const char* what = g_getenv("CSHIELD_CRASH_TEST");
    if(what != NULL && what[0] != '\0'){
        g_timeout_add_seconds(1,runCrashTest,g_strdup(what));
    }
}
