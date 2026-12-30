#include <stdio.h>
#include <stdint.h> 
#include <stdlib.h>
#include <errno.h>

#ifdef _WIN32
    #include <direct.h>
#else
   #include <sys/stat.h>
#endif

#include "../../include/yyJSON/bt_yyJSON_usage.h"
#include "../../include/OpenSSL/bt_OpenSSL_usage.h"
#include "../../include/common/bt_api.h"
#include "../../include/common/bt_log.h"
#include "../../include/common/bt_utils.h"
#include "../../include/common/bt_printf.h"
#include "../../include/common/bt_box.h"
#include "../../include/common/bt_help.h"
#include "../../include/common/bt_conf.h"


#define ERR_SYSTEM_MSG "System error, reason is inside 'log/error.log' (CShield folder)"

// Affichages de shw (whichBox)
#define SHW_NOTHING  0      // rien à afficher
#define SHW_SINGLE   1      // --app --id      : bt_boxSingleEntry
#define SHW_APP      2      // --app           : bt_boxMultiEntry
#define SHW_TAGS     3      // --tags          : bt_boxTagsMatching
#define SHW_SEARCH   4      // --search        : bt_boxWordMatching
#define SHW_APPS     6      // sans paramètre  : bt_boxApps
#define SHW_HISTORY  7      // --history       : bt_boxPwdHistory

// Commande dont fillUpEntryFromARGV lit les paramètres
typedef enum {
    crt,
    dlt,
    mdf,
    shw
} method;

static int fillUpEntryFromARGV(CShieldParams* e,char* argv[],int argc,method m);
static int fillUpGenFromARGV(GenParameter* p,char* argv[],int argc);
int AES_GCM_Decrypt_returnCodeHandler(int code);
int AES_GCM_Encrypt_returnCodeHandler(int code);
static int isTagAlreadyHere(char** tags,size_t numberOfTags,char* newTag);
static int whichBox(const CShieldParams* p);
static int isFlag(const char* str);
static int setUp(void);
static int verifyAndCreatingFolder(char** finalPath,char* base,char* nameOfFolder);

// Une commande de cshield : nom, alias (NULL si aucun), fonction qui l'exécute et aide affichée par 'cshield <commande> --help'.
// run reçoit argv entier (argv[1] est la commande) et le nombre de tours PBKDF2 lu dans conf.json. Renvoie 0 si OK, 1 sinon.
typedef struct{
    const char* name;
    const char* alias;
    int (*run)(int argc,char* argv[],int pbkdf2Iterations);
    int (*help)(void);
}CShieldCommand;

static int cmdCreate(int argc,char* argv[],int pbkdf2Iterations);
static int cmdDelete(int argc,char* argv[],int pbkdf2Iterations);
static int cmdModify(int argc,char* argv[],int pbkdf2Iterations);
static int cmdShow(int argc,char* argv[],int pbkdf2Iterations);
static int cmdGenerate(int argc,char* argv[],int pbkdf2Iterations);
static int cmdInit(int argc,char* argv[],int pbkdf2Iterations);
static int cmdVaults(int argc,char* argv[],int pbkdf2Iterations);
static int cmdPassword(int argc,char* argv[],int pbkdf2Iterations);
static int cmdDecrypt(int argc,char* argv[],int pbkdf2Iterations);
static int cmdEncrypt(int argc,char* argv[],int pbkdf2Iterations);
static int cmdRemove(int argc,char* argv[],int pbkdf2Iterations);
static int cmdRename(int argc,char* argv[],int pbkdf2Iterations);
static int cmdCopy(int argc,char* argv[],int pbkdf2Iterations);
static int cmdBackups(int argc,char* argv[],int pbkdf2Iterations);
static int cmdRestore(int argc,char* argv[],int pbkdf2Iterations);
static int cmdConfig(int argc,char* argv[],int pbkdf2Iterations);
static int cmdLog(int argc,char* argv[],int pbkdf2Iterations);

// Pour ajouter une commande : une ligne ici, et sa fonction cmd<Nom> plus bas
static const CShieldCommand commands[] = {
    {"create",   "crt", cmdCreate,   bt_printHelpCrt},
    {"delete",   "dlt", cmdDelete,   bt_printHelpDlt},
    {"modify",   "mdf", cmdModify,   bt_printHelpMdf},
    {"show",     "shw", cmdShow,     bt_printHelpShw},
    {"generate", "gen", cmdGenerate, bt_printHelpGen},
    {"init",     NULL,  cmdInit,     bt_printHelpVaults},
    {"vaults",   NULL,  cmdVaults,   bt_printHelpVaults},
    {"password", NULL,  cmdPassword, bt_printHelpVaults},
    {"decrypt",  NULL,  cmdDecrypt,  bt_printHelpVaults},
    {"encrypt",  NULL,  cmdEncrypt,  bt_printHelpVaults},
    {"remove",   NULL,  cmdRemove,   bt_printHelpVaults},
    {"rename",   NULL,  cmdRename,   bt_printHelpVaults},
    {"copy",     NULL,  cmdCopy,     bt_printHelpVaults},
    {"backups",  NULL,  cmdBackups,  bt_printHelpVaults},
    {"restore",  NULL,  cmdRestore,  bt_printHelpVaults},
    {"config",   NULL,  cmdConfig,   bt_printHelpConfig},
    {"log",      NULL,  cmdLog,      bt_printHelpLog},
};

// La commande dont le nom ou l'alias vaut name, NULL si elle n'existe pas
static const CShieldCommand* findCommand(const char* name){
    for(size_t i=0;i<sizeof(commands)/sizeof(commands[0]);i++){
        if(bt_strcmp(name,commands[i].name) == 0 || (commands[i].alias != NULL && bt_strcmp(name,commands[i].alias) == 0)){
            return &commands[i];
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    #ifndef _WIN32
        umask(0077);    // fichiers créés : lisibles seulement par l'utilisateur
    #endif
    initConsole();
    #ifdef _WIN32
        if(convertARGV(argv,(size_t)argc)){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
    #endif
    int state = 0;

    // Mode d'affichage, avant tout autre message. Sans conf.json (premier lancement) ou s'il est illisible : fancy.
    char* fancyConfPath = NULL;
    if(getConfPath(&fancyConfPath) == 0 && isFileOpenable(fancyConfPath) && isFancyActivated() == 0){
        bt_setFancy(0);
    }
    free(fancyConfPath);

    // 'cshield' sans argument : on affiche l'aide générale (pas de mode interactif, default_vault suffit)
    if(argc == 1){
        return bt_printHelpGeneral();
    }

    // --info, --help et --version : ni conf.json ni mot de passe
    if(isOneOfThemEqual(argv[1],3,"--info","-i","-I")){
        if(bt_printInfo()){
            return 1;
        }
        return 0;
    }else if(isOneOfThemEqual(argv[1],3,"--help","-h","-H")){
        if(bt_printHelpGeneral()){
            return 1;
        }
        return 0;
    }else if(isOneOfThemEqual(argv[1],3,"--version","-v","-V")){
        if(bt_printVersion()){
            return 1;
        }
        return 0;
    }

    const CShieldCommand* cmd = findCommand(argv[1]);
    if(cmd == NULL){
        print_WRN("Unknown command '%s'",argv[1]);
        printf("\n");
        print_INF("You can check commands with 'cshield --help'");
        return 1;
    }

    // 'cshield <commande> --help' : aide de la commande, avant la conf et sans demander de mot de passe.
    // Seulement '--help' : dans une commande, '-h' veut dire '--history'.
    for(int i=2;i<argc;i++){
        if(bt_strcmp(argv[i],"--help") == 0){
            cmd->help();
            return 0;
        }
    }

    // Sans conf.json le setup n'a pas été fait ; un conf.json illisible n'est jamais écrasé, seulement signalé.
    int pbkdf2Iterations = 0;
    char* confPath = NULL;
    if(getConfPath(&confPath)){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    if(isFileOpenable(confPath) == 0){
        if(setUp()){
            print_ERR(ERR_SYSTEM_MSG);
            free(confPath);
            return 1;
        }
    }
    if(isConfReadable()){     // lit conf.json une seule fois : les getters de bt_conf.c reprennent cette lecture
        #ifdef _WIN32
            bt_cp1252ToUtf8(&confPath,confPath);    // pour l'affichage (en cas d'échec, confPath reste tel quel)
        #endif
        print_ERR("Invalid config : %s",confPath);
        free(confPath);
        return 1;
    }
    free(confPath);

    state = getPBKDF2Iterations(&pbkdf2Iterations);
    if(state == 1){
        print_ERR("Cannot read 'pbkdf2_iterations' from conf.json");
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 2){
        print_WRN("'pbkdf2_iterations' is too low in conf.json (minimum 100000), using 600000 instead");
    }else if(state == 3){
        print_WRN("'pbkdf2_iterations' is too high in conf.json (maximum 2147483647), using 600000 instead");
    }

    return cmd->run(argc,argv,pbkdf2Iterations);
}

// Un vault ouvert en mémoire : tout ce qu'il faut pour le lire, le modifier puis le réécrire.
// openVault le remplit, saveVault le réécrit, closeVault efface et libère tout (dans tous les cas).
typedef struct{
    const char* name;           // nom du vault (pas une copie : pointe sur la chaîne donnée à openVault)
    char* pwd;                  // mot de passe maître
    char* path;
    uint8_t* encrypted;
    size_t encryptedSize;
    uint8_t* decrypted;         // JSON en clair, AES_GCM_Decrypt ajoute un '\0' (alloué : decryptedSize + 1)
    size_t decryptedSize;
    JsonValue root;             // JSON_NULL tant que l'appelant n'a pas fait initCson
}CShieldOpenedVault;

static void closeVault(CShieldOpenedVault* v){
    if(v->encrypted != NULL){
        uint8_tToZero(v->encrypted,v->encryptedSize);
    }
    if(v->decrypted != NULL){
        uint8_tToZero(v->decrypted,v->decryptedSize + 1);
    }
    nukeString(v->pwd,bt_strlen(v->pwd));
    free(v->encrypted);
    free(v->decrypted);
    free(v->pwd);
    free(v->path);
    freeValue(&v->root);
    v->encrypted = NULL;
    v->decrypted = NULL;
    v->pwd = NULL;
    v->path = NULL;
    newJsonNull(&v->root);
}

// Affiche le message qui correspond à un retour non nul de bt_fgetss (1 erreur système, 2 saisie vide, 3 annulée)
static void printFgetssError(int state){
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
    }else if(state == 3){
        print_INF("Action canceled");
    }else{
        print_WRN("The entered password is empty");
    }
}

// Demande deux fois un nouveau mot de passe ("<label>" puis "<label> again") et vérifie qu'ils sont identiques.
// context / subContext : affichés devant la question (voir bt_printPromptPassword).
// 0 si OK : *dest reçoit le mot de passe (à effacer avec nukeString puis libérer) ;
// 1 sinon : message déjà affiché, *dest vaut NULL, rien à libérer.
static int askNewPassword(char** dest,const char* context,const char* subContext,const char* label){
    *dest = NULL;
    char labelAgain[64];
    snprintf(labelAgain,sizeof(labelAgain),"%s again",label);

    char* first = NULL;
    if(bt_isFancy()){
        printf("\n\n\n\033[3A");      // réserve 3 lignes sous la question pour la force du mot de passe
    }
    bt_printPromptPassword(context,subContext,label);
    int state = bt_fgetss(&first,1);
    if(state != 0){
        printFgetssError(state);
        return 1;
    }

    char* second = NULL;
    bt_printPromptPassword(context,subContext,labelAgain);
    state = bt_fgetss(&second,0);
    if(state != 0){
        printFgetssError(state);
        nukeString(first,bt_strlen(first));
        free(first);
        return 1;
    }

    int isSame = bt_strcmp(first,second) == 0;
    nukeString(second,bt_strlen(second));
    free(second);
    if(!isSame){
        print_WRN("The two passwords are not the same");
        nukeString(first,bt_strlen(first));
        free(first);
        return 1;
    }
    *dest = first;
    return 0;
}

// Demande le mot de passe maître, lit le vault et le déchiffre en mémoire.
// 0 si OK ; 1 sinon (message déjà affiché, tout est déjà libéré)
static int openVault(CShieldOpenedVault* v,const char* vaultName){
    *v = (CShieldOpenedVault){0};
    v->name = vaultName;
    newJsonNull(&v->root);

    bt_printPromptPassword(vaultName,NULL,"Master password");
    int state = bt_fgetss(&v->pwd,0);
    if(state != 0){
        printFgetssError(state);
        closeVault(v);
        return 1;
    }

    if(getVaultPathFromName(&v->path,vaultName)){
        print_ERR(ERR_SYSTEM_MSG);
        closeVault(v);
        return 1;
    }

    state = readVault(&v->encrypted,&v->encryptedSize,v->path);
    if(state != 0){
        if(state == 2){
            print_ERR("Vault size >= 64 MB");
        }else{
            print_ERR(ERR_SYSTEM_MSG);
        }
        closeVault(v);
        return 1;
    }

    state = AES_GCM_Decrypt(&v->decrypted,&v->decryptedSize,v->encrypted,v->encryptedSize,v->pwd);
    if(AES_GCM_Decrypt_returnCodeHandler(state)){
        if(state == AES_ERR_MDP){
            bt_logAction(ACTION_WRONG_PWD,vaultName,1);
        }
        closeVault(v);
        return 1;
    }

    if(createBackup(vaultName)){
        print_WRN("The backup of '%s' failed, reason is inside 'log/error.log'",vaultName);
    }

    return 0;
}

// Lit le JSON déchiffré dans v->root et vérifie que ce CShield sait le lire (version du vault <= VERSION_CSHIELD).
// 0 si OK ; 1 sinon (message déjà affiché, l'appelant doit encore faire closeVault)
static int parseVault(CShieldOpenedVault* v){
    v->root = initCson((char*)v->decrypted);
    int state = isSupportedVersion(&v->root);
    if(state == API_NEWER_VAULT){
        print_WRN("Vault '%s' was written by a newer version of CShield (v%.1f), update CShield (v%.1f) to open it",
                  v->name,getVersionVault(v->root),VERSION_CSHIELD);
        return 1;
    }else if(state != 0){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    return 0;
}

// Réécrit v->root dans le vault : JSON -> texte -> chiffrement -> fichier.
// 0 si OK ; 1 sinon (message déjà affiché, l'appelant doit encore faire closeVault)
static int saveVault(CShieldOpenedVault* v,int pbkdf2Iterations){
    if(setVaultVersion(&v->root)){      // le vault prend la version de ce CShield
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    char* jsonTmp = NULL;
    if(sprintfValue(&jsonTmp,v->root)){
        print_ERR("An error occurred while converting a JsonValue to a string");
        return 1;
    }
    uint8_tToZero(v->decrypted,v->decryptedSize + 1);
    free(v->decrypted);
    v->decrypted = (uint8_t*)jsonTmp;
    v->decryptedSize = bt_strlen(jsonTmp);

    free(v->encrypted);         // chiffré : pas besoin de l'effacer
    v->encrypted = NULL;
    int state = AES_GCM_Encrypt(&v->encrypted,&v->encryptedSize,v->decrypted,v->decryptedSize,v->pwd,pbkdf2Iterations);
    if(AES_GCM_Encrypt_returnCodeHandler(state)){
        return 1;
    }

    if(writeVault(v->encrypted,v->encryptedSize,v->path)){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    return 0;
}

static int cmdCreate(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    CShieldParams e;

    state = fillUpEntryFromARGV(&e,argv,argc,crt);
    if(state == 1){
        return 1;
    }

    CShieldOpenedVault v;
    if(openVault(&v,e.vault)){
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(parseVault(&v)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(e.newPassword == 1){
        if(askNewPassword(&e.pwd,e.app,e.id,"New password")){
            closeVault(&v);
            bt_freeCShieldParams(&e);
            return 1;
        }
    }else{
        print_WRN("No password provided through '--password' flags. Generate one ?");
        bt_printPromptConfirm("Accept",1);
        state = getValidation(1);
        if(state == 1){
            GenParameter p;
            state = getGenParam(&p);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                closeVault(&v);
                bt_freeCShieldParams(&e);
                return 1;
            }
            state = bt_pwdGen(&e.pwd,p);
            if(state == 1){
                if(!p.uppercase && !p.lowercase && !p.digits && !p.symbols){
                    print_WRN("No character set enabled in conf.json, nothing to generate");
                }else{
                    print_ERR(ERR_SYSTEM_MSG);
                }
                closeVault(&v);
                bt_freeCShieldParams(&e);
                return 1;
            }
        }else if(state == 2){
            print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
            closeVault(&v);
            bt_freeCShieldParams(&e);
            return 1;
        }
    }

    state = addEntry(&v.root,&e);
    if(state != 0){
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
        }else if(state == API_EMPTY_PWD){
            print_WRN("Password empty");
        }else if(state == API_ALREADY_EXISTS){
            print_WRN("Entry already existing");
        }
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(saveVault(&v,pbkdf2Iterations)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    print_SUC("New entry successfully saved");
    bt_logAction(ACTION_ADD,e.vault,1);

    closeVault(&v);
    bt_freeCShieldParams(&e);
    return 0;
}

static int cmdDelete(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    CShieldParams e;

    state = fillUpEntryFromARGV(&e,argv,argc,dlt);
    if(state == 1){
        return 1;
    }
    if(e.id == NULL){
        print_WRN("ID not provided, will proceed to remove ALL entries from '%s'",e.app);
        bt_printPromptConfirm("Continue",0);
        state = getValidation(0);

        if(state == 0){
            print_INF("Action canceled");
            bt_freeCShieldParams(&e);
            return 1;
        }else if(state == 2){
            print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
            bt_freeCShieldParams(&e);
            return 1;
        }
    }

    // 1. On ouvre le vault en mémoire (mot de passe, lecture, déchiffrement)
    CShieldOpenedVault v;
    if(openVault(&v,e.vault)){
        bt_freeCShieldParams(&e);
        return 1;
    }

    // 2. On extrait son JSON avec yyjson pour le manipuler (et on vérifie sa version)
    if(parseVault(&v)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    // 3. On applique l'api
    int numberOfRemovedEntry;
    state = removeEntry(&v.root,&e,&numberOfRemovedEntry);
    if(state == 1 || state == API_NO_APP || state == API_NO_ID){
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
        }else if(state == API_NO_APP){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
        }else{
            print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
        }
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }else if(state == API_APP_REMOVED){
        print_INF("No more IDs inside application '%s', app removed",e.app);
    }

    // 4. On réécrit le vault (JSON -> texte -> chiffrement -> fichier)
    if(saveVault(&v,pbkdf2Iterations)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    // 5. On informe l'utilisateur
    print_SUC("%d entry successfully removed",numberOfRemovedEntry);
    bt_logAction(ACTION_DELETE,e.vault,numberOfRemovedEntry);

    // 6. On clean tout en mémoire
    closeVault(&v);
    bt_freeCShieldParams(&e);
    return 0;
}

static int cmdModify(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    CShieldParams e;

    state = fillUpEntryFromARGV(&e,argv,argc,mdf);
    if(state == 1){
        return 1;
    }if(e.tagsMethod == TAGS_REPLACE){
        print_WRN("New tag(s) provided through '--tags', old tag(s) will be overwritten");
        bt_printPromptConfirm("Continue",0);
        state = getValidation(0);

        if(state == 0){
            print_INF("If you want to add or remove tags you can use flags '--add-tags' or '--remove-tags'");
            bt_freeCShieldParams(&e);
            return 1;
        }else if(state == 2){
            print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
            bt_freeCShieldParams(&e);
            return 1;
        }
    }

    CShieldOpenedVault v;
    if(openVault(&v,e.vault)){
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(parseVault(&v)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(e.newPassword == 1){
        if(askNewPassword(&e.pwd,e.app,e.id,"New password")){
            closeVault(&v);
            bt_freeCShieldParams(&e);
            return 1;
        }
    }

    size_t badtag = (size_t)-1;
    state = modEntry(&v.root,&e,&badtag);
    if(state != 0){
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
        }else if(state == API_NO_APP){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
        }else if(state == API_NO_ID){
            print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
        }else if(state == API_APP_NAME_TAKEN){
            print_WRN("Application name '%s' already inside '%s'",e.newAppName,e.vault);
        }else if(state == API_ID_NAME_TAKEN){
            print_WRN("ID name '%s' already inside '%s'",e.newIDName,e.app);
        }else if(state == API_NEW_PWD_EMPTY){
            print_WRN("New password for the app '%s' in ID '%s' is empty",e.app,e.id);
        }else if(state == API_TAG_ALREADY_HERE){
            print_WRN("Tag '%s' already inside the application '%s' in ID '%s'",e.tags.items[badtag],e.app,e.id);
        }else if(state == API_TAG_NOT_HERE){
            print_WRN("Tag '%s' is not inside the application '%s' in ID '%s'",e.tags.items[badtag],e.app,e.id);
        }
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(saveVault(&v,pbkdf2Iterations)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    print_SUC("Modification successfully saved");
    bt_logAction(ACTION_MODIFY,e.vault,1);

    closeVault(&v);
    bt_freeCShieldParams(&e);
    return 0;
}

static int cmdShow(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    CShieldParams e;

    state = fillUpEntryFromARGV(&e,argv,argc,shw);
    if(state == 1){
        return 1;
    }
    int box = whichBox(&e);
    if(box == SHW_NOTHING){
        print_WRN("Nothing to show: use '--app', '--app' with '--id', '--tags' or '--search'");
        bt_freeCShieldParams(&e);
        return 1;
    }

    CShieldOpenedVault v;
    if(openVault(&v,e.vault)){
        bt_freeCShieldParams(&e);
        return 1;
    }

    if(parseVault(&v)){
        closeVault(&v);
        bt_freeCShieldParams(&e);
        return 1;
    }

    // Une seule sortie : ret passe à 1 en cas d'erreur, le nettoyage est fait une fois en bas
    int ret = 0;
    if(box == SHW_SINGLE){
        CShieldEntry entry;
        state = getSingleEntry(&v.root,&entry,&e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else if(state == API_NO_APP){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
            ret = 1;
        }else if(state == API_NO_ID){
            print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
            ret = 1;
        }else{
            bt_boxSingleEntry(&entry,e.show);
            bt_freeCShieldEntry(&entry);
        }
    }else if(box == SHW_APP){
        CShieldEntry* entries;
        size_t numberOfEntries;
        state = getAllFromApp(&v.root,&entries,&numberOfEntries,&e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else if(state == API_NO_APP){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
            ret = 1;
        }else{
            bt_boxMultiEntry(entries,numberOfEntries,e.show);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }
    }else if(box == SHW_TAGS){
        CShieldEntry* entries;
        size_t numberOfEntries;
        state = getMatchingTags(&v.root,&entries,&numberOfEntries,&e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else{
            bt_boxTagsMatching(entries,numberOfEntries,e.show,e.tags.items,e.tags.count,e.tags.op);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }
    }else if(box == SHW_SEARCH){
        CShieldEntry* entries;
        size_t numberOfEntries;
        state = getMatchingWord(&v.root,&entries,&numberOfEntries,&e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else{
            bt_boxWordMatching(entries,numberOfEntries,e.show,e.searchedWords.items,e.searchedWords.count,e.searchedWords.op);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }
    }else if(box == SHW_APPS){
        CShieldAppInfo* apps = NULL;
        size_t numberOfApp = 0;
        state = getCShieldAllAppsInfo(&v.root,&apps,&numberOfApp);
        if(state){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else{
            state = bt_boxApps(apps,numberOfApp);
            for(size_t i=0;i<numberOfApp;i++){
                bt_freeCShieldAppInfo(&(apps)[i]);
            }
            free(apps);
            if(state){
                print_ERR("Something went wrong while printing bt_boxApps");
                ret = 1;
            }
        }
    }else if(box == SHW_HISTORY){
        CShieldEntry entry;
        state = getCShieldPasswordHistory(&v.root,&entry,&e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            ret = 1;
        }else if(state == API_NO_APP){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
            ret = 1;
        }else if(state == API_NO_ID){
            print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
            ret = 1;
        }else{
            bt_boxPwdHistory(&entry,e.show);
            bt_freeCShieldEntry(&entry);
        }
    }

    closeVault(&v);
    bt_freeCShieldParams(&e);
    return ret;
}

static int cmdGenerate(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    GenParameter genParam;
    if(fillUpGenFromARGV(&genParam,argv,argc)){
        return 1;
    }

    char* generatedString = NULL;
    state = bt_pwdGen(&generatedString,genParam);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }

    print_SUC("Password generated");

    printf("\n  Length  %d\n",genParam.length);
    printf("  A-Z ");if(genParam.uppercase){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
    printf("   a-z ");if(genParam.lowercase){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
    printf("   0-9 ");if(genParam.digits){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
    printf("   sym ");if(genParam.symbols){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
    printf("\n\n");

    printf("  %s\n\n",generatedString);

    nukeString(generatedString,bt_strlen(generatedString));
    free(generatedString);

    return 0;
}

static int cmdInit(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    if(argc > 3 ){
        print_WRN("Too many parameters (%d)",argc);
        return 1;
    }else if(argc < 3){
        // init garde le nom en position : cshield init <vault>
        print_WRN("Vault name missing, usage : cshield init <name>");
        return 1;
    }

    // Le nom est vérifié avant de demander le mot de passe, le fichier n'est créé qu'après :
    // une saisie interrompue ne laisse aucun vault vide sur le disque
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid name: empty, start with '.' or '-', or contain path char / forbidden under Windows");
        return 1;
    }

    char* pathNewVault = NULL;
    state = getVaultPathFromName(&pathNewVault,argv[2]);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    if(vaultAlreadyCreated(argv[2],NULL) == -1){
        print_WRN("Vaults folder not accessible, check 'vaults_dir_path' in conf.json");
        free(pathNewVault);
        return 1;
    }
    if(isFileOpenable(pathNewVault)){
        print_WRN("Vault '%s' already exists",argv[2]);
        free(pathNewVault);
        return 1;
    }

    char* vaultPWD = NULL;
    print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
    if(askNewPassword(&vaultPWD,argv[2],NULL,"New master password")){
        free(pathNewVault);
        return 1;
    }

    state = initNewBlankVault(argv[2]);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(pathNewVault);
        return 1;
    }else if(state == 2){
        print_WRN("Invalid name: empty, start with '.' or '-', or contain path char / forbidden under Windows");
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(pathNewVault);
        return 1;
    }else if(state == 3){
        print_WRN("Vault '%s' already exists",argv[2]);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(pathNewVault);
        return 1;
    }

    state = AES_GCM_Encrypt_File(pathNewVault,vaultPWD,pbkdf2Iterations);
    if(AES_GCM_Encrypt_returnCodeHandler(state)){
        remove(pathNewVault);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(pathNewVault);
        return 1;
    }

    print_SUC("New vault '%s' successfully created",argv[2]);
    bt_logAction(ACTION_VAULT_CREATED,argv[2],0);

    nukeString(vaultPWD,bt_strlen(vaultPWD));
    free(vaultPWD);
    free(pathNewVault);

    return 0;
}

static int cmdVaults(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)argv;
    (void)pbkdf2Iterations;

    if(argc > 2 ){
        print_WRN("Too many parameters (%d)",argc);
        return 1;
    }
    char** listeOfVaultName = NULL;
    size_t* listeOfVaultSize = NULL;
    size_t numberOfVault;
    // Les noms renvoyés sont déjà en UTF-8 (conversion faite dans getAllVaultNameAndSize)
    state = getAllVaultNameAndSize(&listeOfVaultName,&listeOfVaultSize,&numberOfVault);
    if(state){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    state = bt_boxVaults(listeOfVaultName,listeOfVaultSize,numberOfVault);
    bt_deepFree(numberOfVault,(void**)listeOfVaultName);
    free(listeOfVaultSize);
    if(state){
        print_ERR("Something went wrong while printing bt_boxVaults");
        return 1;
    }

    return 0;
}

static int cmdPassword(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    // 1. Vault visé : '--vault <nom>' ou, sans flag, le vault par défaut de conf.json (toujours une copie, à libérer)
    char* vaultName = NULL;
    if(argc == 2){
        if(getDefaultVault(&vaultName)){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
        if(vaultName[0] == '\0'){
            print_INF("No default vault set, use '--vault'");
            free(vaultName);
            return 1;
        }
    }else if(argc == 4 && isOneOfThemEqual(argv[2],2,"--vault","-vlt")){
        if(argv[3][0] == '\0'){
            print_WRN("Vault name missing after vault flag");
            return 1;
        }
        if(bt_strcpy(&vaultName,argv[3])){
            LOG_ERROR("Error while copying a string (bt_strcpy)");
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
    }else{
        print_WRN("Wrong parameters, usage : cshield password [--vault <name>]");
        return 1;
    }

    // 2. On vérifie que le vault existe bien
    state = vaultAlreadyCreated(vaultName,NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultName);
        return 1;
    }else if(state == 0){
        print_WRN("Vault '%s' does not exist",vaultName);
        free(vaultName);
        return 1;
    }

    // 3. On l'ouvre en mémoire (mot de passe actuel, lecture, déchiffrement) pour éviter de l'avoir en clair sur le disque
    CShieldOpenedVault v;
    if(openVault(&v,vaultName)){
        free(vaultName);
        return 1;
    }

    // 4. On demande le nouveau mot de passe (il remplace l'ancien dans v.pwd)
    char* oldPwd = v.pwd;           // gardé pour rechiffrer les sauvegardes, effacé avant chaque return
    v.pwd = NULL;
    print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
    if(askNewPassword(&v.pwd,vaultName,NULL,"New master password")){
        nukeString(oldPwd,bt_strlen(oldPwd));
        free(oldPwd);
        closeVault(&v);
        free(vaultName);
        return 1;
    }

    // 5. On ré-encrypte le vault avec le nouveau mdp
    uint8_tToZero(v.encrypted,v.encryptedSize);
    free(v.encrypted);
    v.encrypted = NULL;
    state = AES_GCM_Encrypt(&v.encrypted,&v.encryptedSize,v.decrypted,v.decryptedSize,v.pwd,pbkdf2Iterations);
    if(AES_GCM_Encrypt_returnCodeHandler(state)){
        nukeString(oldPwd,bt_strlen(oldPwd));
        free(oldPwd);
        closeVault(&v);
        free(vaultName);
        return 1;
    }

    if(writeVault(v.encrypted,v.encryptedSize,v.path)){
        print_ERR(ERR_SYSTEM_MSG);
        nukeString(oldPwd,bt_strlen(oldPwd));
        free(oldPwd);
        closeVault(&v);
        free(vaultName);
        return 1;
    }

    print_SUC("The password of the vault '%s' has been successfully changed",vaultName);
    bt_logAction(ACTION_VAULT_PWD,vaultName,1);

    if(changePasswordBackups(vaultName,oldPwd,v.pwd,pbkdf2Iterations)){
        print_WRN("Some backups of '%s' still use their old password, reason is inside 'log/error.log'",vaultName);
    }
    nukeString(oldPwd,bt_strlen(oldPwd));
    free(oldPwd);

    closeVault(&v);
    free(vaultName);
    return 0;
}

static int cmdDecrypt(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    if(argc < 3 || argv[2][0] == '\0'){
        print_WRN("Vault name missing, usage : cshield decrypt <vault name>");
        return 1;
    }

    char* vaultName = NULL;
    if(bt_strcpy(&vaultName,argv[2])){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    state = vaultAlreadyCreated(vaultName,NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultName);
        return 1;
    }else if(state == 0){
        print_WRN("Vault '%s' does not exist inside vault directory",vaultName);
        free(vaultName);
        return 1;
    }

    // Chemin du .json avant toute question : s'il existe déjà, on s'arrête sans demander le mot de passe
    char* pathJson = NULL;
    if(getVaultPathFromName(&pathJson, vaultName)){
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultName);
        return 1;
    }
    pathJson[bt_strlen(pathJson) - 8] = '\0';              // retire ".cshield" (8 caractères)
    // pathJson est en Windows-1252 sous Windows (pour fopen) : pathJsonDisplay est sa version UTF-8 pour l'affichage et le journal
    char* pathJsonDisplay = NULL;
    if(bt_strcat(&pathJson, ".json")){                     // .../vaults/privé.json
        state = 1;
    }else{
        #ifdef _WIN32
            state = bt_cp1252ToUtf8(&pathJsonDisplay,pathJson);
        #else
            state = bt_strcpy(&pathJsonDisplay,pathJson);
        #endif
    }
    if(state){
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultName);
        free(pathJson);
        free(pathJsonDisplay);
        return 1;
    }
    if(isFileOpenable(pathJson)){
        print_WRN("'%s' already exists, move or delete it before decrypting",pathJsonDisplay);
        free(vaultName);
        free(pathJson);
        free(pathJsonDisplay);
        return 1;
    }

    print_WRN("Do you really want to decrypt '%s' vault ?",vaultName);
    bt_printPromptConfirm("Accept",0);
    state = getValidation(0);
    if(state == 0 || state == 2){
        if(state == 0){
            print_INF("Action canceled");
        }else{
            print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
        }
        free(vaultName);
        free(pathJson);
        free(pathJsonDisplay);
        return 1;
    }

    CShieldOpenedVault v;
    if(openVault(&v,vaultName)){
        free(vaultName);
        free(pathJson);
        free(pathJsonDisplay);
        return 1;
    }

    if(writeVault(v.decrypted,v.decryptedSize,pathJson)){
        print_ERR(ERR_SYSTEM_MSG);
        closeVault(&v);
        free(vaultName);
        free(pathJson);
        free(pathJsonDisplay);
        return 1;
    }

    bt_logVaultAction(ACTION_DECRYPT,vaultName,pathJsonDisplay);
    print_SUC("The vault '%s' has been successfully decrypted to '%s'",vaultName,pathJsonDisplay);
    print_WRN("This file is NOT encrypted : delete it (or re-encrypt it with 'cshield encrypt ... -e') once done");

    closeVault(&v);
    free(vaultName);
    free(pathJson);
    free(pathJsonDisplay);
    return 0;
}

static int cmdEncrypt(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;

    // 1. Paramètres : cshield encrypt <file.json> <vault name> [--erase|-e] [--replace|-r]
    if(argc < 4 || argc > 6 || argv[2][0] == '\0' || argv[3][0] == '\0'){
        print_WRN("Wrong parameters, usage : cshield encrypt <file.json> <vault name> [--erase|-e] [--replace|-r]");
        return 1;
    }
    int erase = 0;
    int replace = 0;
    for(int i=4;i<argc;i++){
        if(isOneOfThemEqual(argv[i],2,"--erase","-e")){
            erase = 1;
        }else if(isOneOfThemEqual(argv[i],2,"--replace","-r")){
            replace = 1;
        }else{
            print_WRN("Unknown flag '%s', only '--erase' / '-e' and '--replace' / '-r' are known",argv[i]);
            return 1;
        }
    }

    if(!isValidVaultName(argv[3])){
        print_WRN("Invalid vault name '%s'",argv[3]);
        return 1;
    }

    int alreadyExisting = vaultAlreadyCreated(argv[3],NULL);
    if(alreadyExisting == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(alreadyExisting == 1 && replace == 0){
        print_WRN("A vault named '%s' already exists",argv[3]);
        return 1;
    }else if(alreadyExisting == 1 && replace == 1){
        print_WRN("The vault '%s' will be overwritten, continue?",argv[3]);
        bt_printPromptConfirm("Accept",0);
        state = getValidation(0);
        if(state == 2){
            print_WRN("Not a valid response (must answer 'Y' or 'N'), action canceled");
            return 1;
        }else if(state == 0){
            print_INF("Action canceled");
            return 1;
        }
    }else if(alreadyExisting == 0 && replace == 1){
        print_INF("No vault named '%s', it will be created",argv[3]);
    }

    char* vaultName = NULL;
    if(bt_strcpy(&vaultName,argv[3])){
        LOG_ERROR("Error while copying a string (bt_strcpy)");
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }

    // 2. Chemin du vault à créer (dans le dossier des vaults), avant le mdp pour s'arrêter tôt
    char* vaultPath = NULL;
    if(getVaultPathFromName(&vaultPath,vaultName)){
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultName);
        return 1;
    }

    // 3. Chemin du json : argv est en UTF-8, mais sous Windows fopen attend du Windows-1252
    char* jsonPath = NULL;
    #ifdef _WIN32
        state = bt_utf8ToCp1252(&jsonPath,argv[2]);
    #else
        state = bt_strcpy(&jsonPath,argv[2]);
    #endif
    if(state == 1){
        LOG_ERROR("Error while copying the json path");
        print_ERR(ERR_SYSTEM_MSG);
        free(vaultPath);
        free(vaultName);
        return 1;
    }else if(state == 2){
        print_WRN("The path '%s' contains unsupported characters",argv[2]);
        free(vaultPath);
        free(vaultName);
        return 1;
    }
    if(!isFileOpenable(jsonPath)){
        print_WRN("Cannot open '%s'",argv[2]);
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }

    // 4. Le json doit avoir la structure d'un vault
    JsonValue json = initCsonFromFile(jsonPath);
    CShieldIntegrityRes res = {0};
    state = checkIntegrity(&json,&res);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
    }else if(state == 2){
        print_WRN("Invalid vault : %s",res.integrityErrorMsg);
        if(res.appConcerned != NULL){
            print_INF("App : %s",res.appConcerned);
        }
        if(res.idConcerned != NULL){
            print_INF("ID : %s",res.idConcerned);
        }
        if(res.fieldConcerned != NULL){
            print_INF("Field : %s",res.fieldConcerned);
        }
    }
    freeValue(&json);        // après l'affichage : res pointe dans json
    if(state){
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }

    // 5. Mot de passe du nouveau vault (2 fois)
    char* vaultPWD = NULL;
    print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
    if(askNewPassword(&vaultPWD,vaultName,NULL,"New master password")){
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }

    // 6. Lecture du json, chiffrement, écriture du vault
    uint8_t* vault_Encrypted_b = NULL;
    size_t vault_Encrypted_b_size = 0;

    uint8_t* vault_Decrypted_b = NULL;
    size_t vault_Decrypted_b_size = 0;

    state = readVault(&vault_Decrypted_b,&vault_Decrypted_b_size,jsonPath);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }else if(state == 2){
        print_ERR("Vault size >= 64 MB");
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        free(vaultPWD);
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }

    state = AES_GCM_Encrypt(&vault_Encrypted_b,&vault_Encrypted_b_size,vault_Decrypted_b,vault_Decrypted_b_size,vaultPWD,pbkdf2Iterations);
    nukeString(vaultPWD,bt_strlen(vaultPWD));
    free(vaultPWD);
    uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
    free(vault_Decrypted_b);
    if(AES_GCM_Encrypt_returnCodeHandler(state)){
        uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
        free(vault_Encrypted_b);
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }

    state = writeVault(vault_Encrypted_b,vault_Encrypted_b_size,vaultPath);
    uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
    free(vault_Encrypted_b);
    if(state == 1){
        print_ERR(ERR_SYSTEM_MSG);
        free(jsonPath);
        free(vaultPath);
        free(vaultName);
        return 1;
    }
    if(alreadyExisting == 1){
        bt_logVaultAction(ACTION_ENCRYPT_REPLACE,vaultName,argv[2]);
    }else{
        bt_logVaultAction(ACTION_ENCRYPT,vaultName,argv[2]);
    }

    if(erase == 0){
        print_WRN("Do you want to safe-erase the unencrypted JSON file?");
        bt_printPromptConfirm("Accept",1);
        state = getValidation(1);
        if(state == 1){
            erase = 1;
        }else if(state == 2){
            // Le vault est déjà créé : on ne fait que garder le json
            print_WRN("Not a valid response (must answer 'Y' or 'N'), the JSON file is kept");
        }
    }

    if(erase == 1){
        state = eraseVault(jsonPath);
        if(state == 2){
            print_WRN("The unencrypted JSON file was deleted but could not be overwritten first (%s)",argv[2]);
        }else if(state){
            print_WRN("The unencrypted JSON file could not be erased, delete '%s' manually",argv[2]);
        }else{
            print_INF("Unencrypted JSON file safe-erased (%s)",argv[2]);
        }
    }

    if(alreadyExisting == 1){
        print_SUC("The vault '%s' has been successfully replaced from '%s'",vaultName,argv[2]);
    }else{
        print_SUC("The vault '%s' has been successfully created from '%s'",vaultName,argv[2]);
    }


    free(jsonPath);
    free(vaultPath);
    free(vaultName);

    return 0;
}

static int cmdRemove(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    // cshield remove <vault name> : vérifie le mot de passe (en mémoire), demande confirmation, puis écrase et supprime le vault
    if(argc != 3 || argv[2][0] == '\0'){
        print_WRN("Vault name missing, usage : cshield remove <vault name>");
        return 1;
    }
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid vault name '%s'",argv[2]);
        return 1;
    }

    state = vaultAlreadyCreated(argv[2],NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 0){
        print_WRN("No vault named '%s'",argv[2]);
        return 1;
    }

    // 1. Le vault est-il celui par défaut ?
    int isDefault = 0;
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault)){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    if(bt_strcmp(defaultVault,argv[2]) == 0){
        isDefault = 1;
    }
    free(defaultVault);

    // 2. Mot de passe du vault, vérifié EN MÉMOIRE : rien n'est jamais écrit en clair sur le disque
    CShieldOpenedVault v;
    if(openVault(&v,argv[2])){
        return 1;
    }
    char* vaultPath = v.path;       // on garde seulement le chemin (pour eraseVault), le reste est effacé tout de suite
    v.path = NULL;
    closeVault(&v);

    // 3. Confirmation
    print_WRN("The vault '%s' and all its backups will be safe-erased, NO RECOVERY POSSIBLE",argv[2]);
    bt_printPromptConfirm("Accept",0);
    state = getValidation(0);
    if(state == 2){
        print_WRN("Not a valid response (must answer 'Y' or 'N'), action canceled");
        free(vaultPath);
        return 1;
    }else if(state == 0){
        print_INF("Action canceled");
        free(vaultPath);
        return 1;
    }

    // 4. Vault par défaut : on demande le nouveau AVANT d'effacer, mais on ne l'applique qu'APRÈS un effacement réussi
    char* newDefaultVault = NULL;       // UTF-8, "" = plus de vault par défaut
    if(isDefault == 1){
        print_WRN("'%s' is your default vault",argv[2]);
        print_INF("Enter the name of the new default vault (leave empty for no default vault)");
        bt_printPromptText(NULL,"New default vault");
        char input[256];
        if(fgets_safe(input)){
            print_ERR(ERR_SYSTEM_MSG);
            free(vaultPath);
            return 1;
        }
        #ifdef _WIN32
            state = bt_cp1252ToUtf8(&newDefaultVault,input);   // la console Windows lit en Windows-1252
        #else
            state = bt_strcpy(&newDefaultVault,input);
        #endif
        if(state){
            print_ERR(ERR_SYSTEM_MSG);
            free(vaultPath);
            return 1;
        }

        if(newDefaultVault[0] != '\0'){
            if(bt_strcmp(newDefaultVault,argv[2]) == 0){
                print_WRN("'%s' is the vault being erased, action canceled",argv[2]);
                free(newDefaultVault);
                free(vaultPath);
                return 1;
            }
            state = vaultAlreadyCreated(newDefaultVault,NULL);
            if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                free(newDefaultVault);
                free(vaultPath);
                return 1;
            }else if(state == 0){
                print_WRN("No vault named '%s', action canceled",newDefaultVault);
                free(newDefaultVault);
                free(vaultPath);
                return 1;
            }
        }
    }

    // 5. Effacement
    state = eraseVault(vaultPath);
    free(vaultPath);
    if(state == 1){
        print_ERR("The vault '%s' could not be erased",argv[2]);
        free(newDefaultVault);
        return 1;
    }else if(state == 2){
        print_WRN("The vault '%s' was deleted but could not be overwritten first",argv[2]);
    }
    bt_logVaultAction(ACTION_REMOVE,argv[2],NULL);
    print_SUC("The vault '%s' has been successfully safe-erased",argv[2]);

    if(eraseAllBackups(argv[2])){
        print_WRN("Some backups of '%s' could not be erased, reason is inside 'log/error.log'",argv[2]);
    }else{
        print_SUC("The backups of '%s' have been successfully safe-erased",argv[2]);
    }

    // 6. Mise à jour de default_vault, seulement maintenant que le vault n'existe plus
    if(isDefault == 1){
        if(setDefaultVault(newDefaultVault)){
            print_ERR("Impossible to change 'default_vault' in conf.json");
            free(newDefaultVault);
            return 1;
        }
        if(newDefaultVault[0] == '\0'){
            print_INF("No default vault anymore : use '--vault <name>'");
        }else{
            print_INF("'%s' is now your default vault",newDefaultVault);
        }
        free(newDefaultVault);
    }

    return 0;
}

static int cmdRename(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    // cshield rename <old name> <new name> : renomme le fichier du vault, puis met à jour default_vault si besoin
    if(argc != 4 || argv[2][0] == '\0' || argv[3][0] == '\0'){
        print_WRN("Invalid parameters, usage : cshield rename <old name> <new name>");
        return 1;
    }
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid old vault name '%s'",argv[2]);
        return 1;
    }
    if(!isValidVaultName(argv[3])){
        print_WRN("Invalid new vault name '%s'",argv[3]);
        return 1;
    }

    state = vaultAlreadyCreated(argv[2],NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 0){
        print_WRN("No vault named '%s'",argv[2]);
        return 1;
    }

    state = vaultAlreadyCreated(argv[3],NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 1){
        print_WRN("A vault named '%s' already exists",argv[3]);
        return 1;
    }

    int isDefault = 0;
    char* defaultVault = NULL;
    if(getDefaultVault(&defaultVault)){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    if(bt_strcmp(defaultVault,argv[2]) == 0){
        isDefault = 1;
    }
    free(defaultVault);

    if(renameVault(argv[2],argv[3])){
        print_ERR("Impossible to rename the vault '%s'",argv[2]);
        return 1;
    }
    bt_logVaultAction(ACTION_RENAME,argv[2],argv[3]);
    print_SUC("The vault '%s' has been successfully renamed to '%s'",argv[2],argv[3]);

    if(renameBackups(argv[2],argv[3])){
        print_WRN("The backups of '%s' could not be renamed, reason is inside 'log/error.log'",argv[2]);
    }

    // Seulement maintenant que le fichier est renommé : sinon la conf pointerait vers un vault absent
    if(isDefault){
        if(setDefaultVault(argv[3])){
            print_ERR("Impossible to change 'default_vault' in conf.json");
            return 1;
        }
        print_INF("'%s' is now your default vault",argv[3]);
    }

    return 0;
}

static int cmdCopy(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    // cshield copy <vault name> <new vault name> : copie le fichier chiffré tel quel (même mot de passe)
    if(argc != 4 || argv[2][0] == '\0' || argv[3][0] == '\0'){
        print_WRN("Wrong parameters, usage : cshield copy <vault name> <new vault name>");
        return 1;
    }
    // Avant les tests d'existence : un nom comme "../x" n'est jamais trouvé dans le dossier des vaults
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid vault name '%s'",argv[2]);
        return 1;
    }
    if(!isValidVaultName(argv[3])){
        print_WRN("Invalid new vault name '%s'",argv[3]);
        return 1;
    }

    state = vaultAlreadyCreated(argv[2],NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 0){
        print_WRN("No vault named '%s'",argv[2]);
        return 1;
    }

    state = vaultAlreadyCreated(argv[3],NULL);
    if(state == -1){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state == 1){
        print_WRN("A vault named '%s' already exists",argv[3]);
        return 1;
    }

    // copyVault écrit avec writeVault, qui écrase : l'absence de argv[3] vient d'être vérifiée
    if(copyVault(argv[2],argv[3])){
        print_ERR("Impossible to copy the vault '%s'",argv[2]);
        return 1;
    }

    bt_logVaultAction(ACTION_COPY,argv[2],argv[3]);
    print_SUC("The vault '%s' has been successfully copied to '%s'",argv[2],argv[3]);

    return 0;
}

static int cmdRestore(int argc,char* argv[],int pbkdf2Iterations){
    (void)pbkdf2Iterations;
    // cshield restore <vault> <date>

    if(argc != 4 || argv[2][0] == '\0'){
        print_WRN("Wrong parameters, usage : cshield restore <vault> <date>");
        return 1;
    }
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid vault name '%s'",argv[2]);
        return 1;
    }
    if(!isValidDate(argv[3])){
        print_WRN("Invalid date '%s', should be 'YYYY-MM-DD'",argv[3]);
        return 1;
    }

    char* pwd = NULL;
    bt_printPromptPassword(argv[2],NULL,"Master password of the backup");
    int state = bt_fgetss(&pwd,0);
    if(state != 0){
        printFgetssError(state);
        return 1;
    }
    print_WRN("The vault '%s' will be replaced by its backup of %s, newer changes will be LOST",argv[2],argv[3]);
    bt_printPromptConfirm("Accept",0);
    state = getValidation(0);
    if(state == 2){
        print_WRN("Not a valid response (must answer 'Y' or 'N'), action canceled");
        nukeString(pwd,bt_strlen(pwd));
        free(pwd);
        return 1;
    }else if(state == 0){
        print_INF("Action canceled");
        nukeString(pwd,bt_strlen(pwd));
        free(pwd);
        return 1;
    }

    state = restorBackup(argv[2],argv[3],pwd);
    nukeString(pwd,bt_strlen(pwd));
    free(pwd);
    if(state == 2){
        print_WRN("No backup of '%s' on %s, see 'cshield backups %s'",argv[2],argv[3],argv[2]);
        return 1;
    }else if(state == 3){
        print_WRN("Wrong password");
        return 1;
    }else if(state != 0){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    print_SUC("The vault '%s' has been successfully restored from its backup of %s",argv[2],argv[3]);
    return 0;
}
static int cmdBackups(int argc,char* argv[],int pbkdf2Iterations){
    (void)pbkdf2Iterations;

    // cshield backups <vault name> : liste les sauvegardes. On ne vérifie pas que le vault existe : s'il est perdu, elles sont encore là
    if(argc != 3 || argv[2][0] == '\0'){
        print_WRN("Wrong parameters, usage : cshield backups <vault name>");
        return 1;
    }
    if(!isValidVaultName(argv[2])){
        print_WRN("Invalid vault name '%s'",argv[2]);
        return 1;
    }

    // 1. Dossier des sauvegardes de ce vault
    char* backupsPath = NULL;
    if(getBackupsPathFromVaultName(&backupsPath,argv[2])){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }

    // 2. Nom et taille de chaque sauvegarde
    char** listOfBackups = NULL;
    size_t* sizes = NULL;
    size_t nbOfBackups = 0;
    if(getAllBackupsFromVault(backupsPath,&listOfBackups,&sizes,&nbOfBackups)){
        print_ERR(ERR_SYSTEM_MSG);
        free(backupsPath);
        return 1;
    }
    free(backupsPath);

    // 3. Affichage
    int state = bt_boxBackups(argv[2],listOfBackups,sizes,nbOfBackups);
    bt_deepFree(nbOfBackups,(void**)listOfBackups);
    free(sizes);
    if(state){
        print_ERR("Something went wrong while printing bt_boxBackups");
        return 1;
    }

    return 0;
}

static int cmdConfig(int argc,char* argv[],int pbkdf2Iterations){
    int state = 0;
    (void)pbkdf2Iterations;

    CShieldConf conf;
    state = fillUpConfFromARGV(&conf,argv,argc);
    if(state == 2){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }else if(state){
        return 1;
    }

    // Forme des deux chemins avant de regarder le disque (un chemin relatif changerait selon le dossier courant)
    const char* pathsToCheck[] = {conf.vaults_dir_path,conf.log_action_path};
    for(size_t i=0;i<2;i++){
        state = isValidPath(pathsToCheck[i]);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
        }else if(state == 2){
            print_WRN("'%s' is too long",pathsToCheck[i]);
        }else if(state == 3){
            print_WRN("A path cannot be empty");
        }else if(state == 4){
            #ifdef _WIN32
                print_WRN("'%s' must be an absolute path (ex: C:/CShield/vaults)",pathsToCheck[i]);
            #else
                print_WRN("'%s' must be an absolute path (ex: /home/user/CShield/vaults)",pathsToCheck[i]);
            #endif
        }else if(state == 5){
            print_WRN("'%s' contains a forbidden character (* ? \" < > | or ':' after the drive letter)",pathsToCheck[i]);
        }
        if(state){
            bt_freeCShieldConf(&conf);
            return 1;
        }
    }

    // Le dossier d'abord : le vault par défaut est cherché dans le NOUVEAU dossier des vaults
    if(isValidFolder(conf.vaults_dir_path)){
        print_WRN("Folder '%s' is not accessible right now",conf.vaults_dir_path);
        bt_freeCShieldConf(&conf);
        return 1;
    }

    // Paramètres donnés : fillUpConfFromARGV a validé argv, chaque flag est suivi de sa valeur (donc un flag tous les 2)
    int defaultVaultGiven = 0;
    int vaultsPathGiven = 0;
    for(int i=2;i<argc;i+=2){
        if(bt_strcmp(argv[i],"--default_vault") == 0){
            defaultVaultGiven = 1;
        }else if(bt_strcmp(argv[i],"--vaults_dir_path") == 0){
            vaultsPathGiven = 1;
        }
    }

    // Vault par défaut absent : refusé s'il vient d'être donné, sinon simple avertissement après l'enregistrement
    int defaultVaultMissing = 0;
    if(conf.default_vault[0] != '\0'){
        state = vaultAlreadyCreated(conf.default_vault,conf.vaults_dir_path);
        if(state == -1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_freeCShieldConf(&conf);
            return 1;
        }else if(state == 0 && defaultVaultGiven){
            print_WRN("No vault named '%s' in '%s'",conf.default_vault,conf.vaults_dir_path);
            bt_freeCShieldConf(&conf);
            return 1;
        }else if(state == 0){
            defaultVaultMissing = 1;
        }
    }

    if(isValidFile(conf.log_action_path)){
        print_WRN("File '%s' cannot be opened for writing, check that its folder exists",conf.log_action_path);
        bt_freeCShieldConf(&conf);
        return 1;
    }

    // Ancien dossier des vaults, lu avant que conf.json soit réécrit
    char* oldVaultsPath = NULL;
    if(getVaultsPath(&oldVaultsPath)){
        print_ERR(ERR_SYSTEM_MSG);
        bt_freeCShieldConf(&conf);
        return 1;
    }

    if(setUpNewConf(conf)){
        print_ERR(ERR_SYSTEM_MSG);
        free(oldVaultsPath);
        bt_freeCShieldConf(&conf);
        return 1;
    }
    print_SUC("The new configuration has been successfully saved");

    if(vaultsPathGiven && bt_strcmp(oldVaultsPath,conf.vaults_dir_path) != 0){
        print_WRN("Vaults are not moved automatically, those in '%s' must be moved by hand to '%s'",oldVaultsPath,conf.vaults_dir_path);
    }
    if(defaultVaultMissing){
        print_WRN("Your default vault '%s' is not in '%s', change it with 'cshield config --default_vault <name>'",conf.default_vault,conf.vaults_dir_path);
    }
    free(oldVaultsPath);
    bt_freeCShieldConf(&conf);

    return 0;
}

static int cmdLog(int argc,char* argv[],int pbkdf2Iterations){
    (void)pbkdf2Iterations;

    CShieldLogFilter filter;
    if(fillUpFilterLogFromARGV(&filter,argv,argc)){
        return 1;
    }
    if(filter.length == -1){
        filter.length = 20;
    }
    size_t output_size = 0;
    if(filter.error == 1){
        CShieldLogError* errors = NULL;
        size_t nbrOfError = 0;
        if(getAllErrorLog(&errors,&nbrOfError) == 1){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
        CShieldLogError* output_err = NULL;
        if(applyFilterErrorLog(filter,errors,nbrOfError,&output_err,&output_size)){
            print_ERR(ERR_SYSTEM_MSG);
            for(size_t i=0;i<nbrOfError;i++){
                bt_multiFree(3,errors[i].date,errors[i].where,errors[i].reason);
            }
            free(errors);
            return 1;
        }

        // output_err partage ses chaînes avec errors : on libère seulement son tableau
        int state = bt_boxErrorLog(output_err,output_size,nbrOfError);
        free(output_err);
        for(size_t i=0;i<nbrOfError;i++){
            bt_multiFree(3,errors[i].date,errors[i].where,errors[i].reason);
        }
        free(errors);
        if(state){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
    }else{
        CShieldLogAction* actions = NULL;
        size_t nbrOfAction = 0;
        if(getAllActionLog(&actions,&nbrOfAction) == 1){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
        CShieldLogAction* output_act = NULL;    
        if(applyFilterActionLog(filter,actions,nbrOfAction,&output_act,&output_size)){
            print_ERR(ERR_SYSTEM_MSG);
            for(size_t i=0;i<nbrOfAction;i++){
                bt_multiFree(3,actions[i].date,actions[i].vault,actions[i].action);
            }
            free(actions);
            return 1;
        }

        // output_act partage ses chaînes avec actions : on libère seulement son tableau
        int state = bt_boxActionLog(output_act,output_size,nbrOfAction);
        free(output_act);
        for(size_t i=0;i<nbrOfAction;i++){
            bt_multiFree(3,actions[i].date,actions[i].vault,actions[i].action);
        }
        free(actions);
        if(state){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
    }

    return 0;
}

// La valeur qui suit argv[i] manque : fin de argv, chaîne vide, ou un argument qui commence par '-'
static int isValueMissing(char* argv[],int argc,int i){
    return i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0';
}

// Flag inutile pour cette commande : saute aussi sa valeur, si l'argument suivant n'est pas un flag connu
static void skipValue(char* argv[],int argc,int* i){
    if(*i+1 < argc && !isFlag(argv[*i+1])){
        (*i)++;
    }
}

// Flag inutile pour cette commande : saute aussi toutes ses valeurs, jusqu'au prochain argument qui commence par '-'
static void skipList(char* argv[],int argc,int* i){
    while(*i+1 < argc && argv[*i+1][0] != '-'){
        (*i)++;
    }
}

// Flag déjà donné : WRN et 1. Sinon le marque comme donné (*used = 1) et renvoie 0.
static int isAlreadyUsed(int* used,const char* flag){
    if(*used){
        print_WRN("Parameter '%s' already used",flag);
        return 1;
    }
    *used = 1;
    return 0;
}

// Compte les arguments de la liste qui suit argv[i] (--tags ou --search), jusqu'au prochain argument qui commence par '-'.
// Un seul --and ou --or est accepté dans la liste (operatorAllowed à 0 : refusé), il est compté dans *nbOfArgs.
// 0 OK, 1 paramètre invalide (WRN affiché).
static int countTerms(char* argv[],int argc,int i,const char* flag,int operatorAllowed,size_t* nbOfArgs,int* hasOperator,char* op){
    *nbOfArgs = 0;
    *hasOperator = 0;
    *op = '&';
    for(int j=i+1;j<argc;j++){
        if(argv[j][0] == '-'){
            if(!isOneOfThemEqual(argv[j],2,"--and","--or")){
                break;
            }
            if(!operatorAllowed){
                print_WRN("Flags '--and' or '--or' are only valid for the show method");
                return 1;
            }
            if(*hasOperator){
                print_WRN("Only one operator is allowed inside %s flag",flag);
                return 1;
            }
            *hasOperator = 1;
            if(bt_strcmp(argv[j],"--or") == 0){
                *op = '|';
            }
        }
        (*nbOfArgs)++;
    }
    return 0;
}

// Copie dans list les nbOfArgs arguments qui suivent argv[i] (sans --and / --or). isTags : refuse aussi un tag vide ou en double.
// 0 OK, 1 paramètre invalide ou erreur mémoire (message affiché). list est remplie au fur et à mesure : à libérer dans tous les cas.
static int copyTerms(CShieldTermList* list,char* argv[],int i,size_t nbOfArgs,int hasOperator,char op,int isTags){
    size_t nbOfTerms = nbOfArgs - (size_t)hasOperator;
    if(nbOfTerms == 0){
        if(isTags){
            print_WRN("No tag provided after tags flag");
        }else{
            print_WRN("No word provided after search flag");
        }
        return 1;
    }
    list->items = calloc(nbOfTerms,sizeof(char*));
    if(list->items == NULL){
        if(isTags){
            print_ERR("Error while allocating tags memory");
        }else{
            print_ERR("Error while allocating words memory");
        }
        return 1;
    }
    list->count = nbOfTerms;
    list->op = op;

    size_t index = 0;
    for(size_t j=0;j<nbOfArgs;j++){
        char* term = argv[(size_t)i+1+j];
        if(isTags && term[0] == '\0'){
            print_WRN("Empty tag");
            return 1;
        }
        if(isOneOfThemEqual(term,2,"--and","--or")){
            continue;
        }
        if(isTags && isTagAlreadyHere(list->items,index,term)){
            print_WRN("Duplicated tag ('%s')",term);
            return 1;
        }
        if(bt_strcpy(&list->items[index],term)){
            if(isTags){
                print_ERR("Error while allocating a tag memory");
            }else{
                print_ERR("Error while allocating a words memory");
            }
            return 1;
        }
        index++;
    }
    return 0;
}

// Lit les paramètres de crt, mdf, dlt et shw. En cas d'erreur, renvoie 1 sans rien libérer : fillUpEntryFromARGV s'en charge.
static int readEntryArgs(CShieldParams* e,char* argv[],int argc,method m){
    int state = 0;

    int paramVAULT = 0;
    int paramAPP = 0;
    int paramID = 0;
    int paramNOTE = 0;
    int paramLINK = 0;
    int paramTAGS = 0;
    int paramNewApp = 0;
    int paramNewID = 0;
    int paramNewPwd = 0;
    int paramSEARCH = 0;
    int paramSHOW = 0;
    int paramHISTORY = 0;

    for(int i=2;i<argc;i++){
        if(isOneOfThemEqual(argv[i],2,"--vault","-vlt")){
            if(isValueMissing(argv,argc,i)){
                print_WRN("Vault name missing after vault flag");
                return 1;
            }
            if(isAlreadyUsed(&paramVAULT,argv[i])){
                return 1;
            }
            state = vaultAlreadyCreated(argv[i+1],NULL);
            if(state == 0){
                print_WRN("Vault '%s' does not exist",argv[i+1]);
                return 1;
            }else if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }
            // Copie : e->vault est toujours alloué (comme le vault par défaut), donc toujours à libérer
            if(bt_strcpy(&e->vault,argv[i+1])){
                LOG_ERROR("Error while copying a string (bt_strcpy)");
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--app","-a")){
            if(isValueMissing(argv,argc,i)){
                if(m == shw){
                    // 'shw --app' sans nom = liste des apps (comme 'shw' seul) : e->app reste NULL
                    continue;
                }
                print_WRN("App name missing after app flag");
                return 1;
            }
            if(isAlreadyUsed(&paramAPP,argv[i])){
                return 1;
            }
            e->app = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--id","-i")){
            if(m == mdf && paramNewApp == 1){
                print_WRN("The parameter '--id' is useless when changing the name of an app");
                skipValue(argv,argc,&i);
                continue;
            }
            if(isValueMissing(argv,argc,i)){
                print_WRN("ID name missing after ID flag");
                return 1;
            }
            if(isAlreadyUsed(&paramID,argv[i])){
                return 1;
            }
            e->id = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--note","-n")){
            const char* useless = NULL;
            if(m == dlt){
                useless = "The parameter '--note' is useless for the dlt method";
            }else if(m == mdf && paramNewApp == 1){
                useless = "The parameter '--note' is useless while changing the name of an app";
            }else if(m == mdf && paramNewID == 1){
                useless = "The parameter '--note' is useless while changing the name of an ID";
            }else if(m == shw){
                useless = "The parameter '--note' is useless while exposing an entry";
            }
            if(useless != NULL){
                print_WRN("%s",useless);
                skipValue(argv,argc,&i);
                continue;
            }
            if(i+1 >= argc || isFlag(argv[i+1])){
                print_WRN("Note missing after '--note' flag");
                return 1;
            }
            if(isAlreadyUsed(&paramNOTE,argv[i])){
                return 1;
            }
            e->note = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--link","-l")){
            const char* useless = NULL;
            if(m == dlt){
                useless = "The parameter '--link' is useless for the dlt method";
            }else if(m == mdf && paramNewApp == 1){
                useless = "The parameter '--link' is useless while changing the name of an app";
            }else if(m == mdf && paramNewID == 1){
                useless = "The parameter '--link' is useless while changing the name of an ID";
            }else if(m == shw){
                useless = "The parameter '--link' is useless while exposing an entry";
            }
            if(useless != NULL){
                print_WRN("%s",useless);
                skipValue(argv,argc,&i);
                continue;
            }
            if(i+1 >= argc || isFlag(argv[i+1])){
                print_WRN("Link missing after '--link' flag");
                return 1;
            }
            if(isAlreadyUsed(&paramLINK,argv[i])){
                return 1;
            }
            e->link = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],6,"--tags","-t","--add-tags","-at","--remove-tags","-rt")){
            int isTagChange = isOneOfThemEqual(argv[i],4,"--add-tags","-at","--remove-tags","-rt");
            if(m == dlt){
                print_WRN("The parameter '--tags' is useless for the dlt method");
                skipList(argv,argc,&i);
                continue;
            }else if(m == mdf){
                if(paramNewApp == 1){
                    print_WRN("The parameter '--tags' is useless while changing the name of an app");
                }
                if(paramNewID == 1){
                    print_WRN("The parameter '--tags' is useless while changing the name of an ID");
                }
                if(paramNewApp == 1 || paramNewID == 1){
                    skipList(argv,argc,&i);
                    continue;
                }
                if(paramTAGS != 0){
                    print_WRN("Multiple tag flags used, only one method allowed");
                    return 1;
                }
                if(isOneOfThemEqual(argv[i],2,"--add-tags","-at")){
                    paramTAGS = TAGS_ADD;
                }else if(isOneOfThemEqual(argv[i],2,"--remove-tags","-rt")){
                    paramTAGS = TAGS_REMOVE;
                }else{
                    paramTAGS = TAGS_REPLACE;
                }
                e->tagsMethod = paramTAGS;
            }else if(m == crt || m == shw){
                if(isTagChange){
                    if(m == crt){
                        print_WRN("Tag modification flags do not apply to the create method");
                    }else{
                        print_WRN("Tag modification flags do not apply to the show method");
                    }
                    skipList(argv,argc,&i);
                    continue;
                }
                if(paramTAGS == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    return 1;
                }
                if(m == shw && paramHISTORY == 1){
                    print_WRN("The parameter '--tags' is useless while displaying the password history");
                }
                paramTAGS = 1;
            }

            size_t nbOfArgs;
            int hasOperator;
            char op;
            if(countTerms(argv,argc,i,"--tags",m == shw,&nbOfArgs,&hasOperator,&op)){
                return 1;
            }
            if(copyTerms(&e->tags,argv,i,nbOfArgs,hasOperator,op,1)){
                return 1;
            }
            i += (int)nbOfArgs;
        }else if(isOneOfThemEqual(argv[i],2,"--search","-se")){
            size_t nbOfArgs;
            int hasOperator;
            char op;
            if(countTerms(argv,argc,i,"--search",1,&nbOfArgs,&hasOperator,&op)){
                return 1;
            }
            if(m == crt || m == mdf || m == dlt){
                const char* action;
                if(m == crt){
                    action = "creating";
                }else if(m == mdf){
                    action = "modifying";
                }else{
                    action = "deleting";
                }
                print_WRN("The parameter '--search' is useless while %s an entry",action);
                i += (int)nbOfArgs;
                continue;
            }
            if(isAlreadyUsed(&paramSEARCH,argv[i])){
                return 1;
            }
            if(copyTerms(&e->searchedWords,argv,i,nbOfArgs,hasOperator,op,0)){
                return 1;
            }
            i += (int)nbOfArgs;
        }else if(isOneOfThemEqual(argv[i],2,"--show","-sh")){
            if(m == crt || m == mdf || m == dlt){
                const char* action;
                if(m == crt){
                    action = "creating";
                }else if(m == mdf){
                    action = "modifying";
                }else{
                    action = "deleting";
                }
                print_WRN("The parameter '--show' is useless while %s an entry",action);
                continue;
            }
            if(isAlreadyUsed(&paramSHOW,argv[i])){
                return 1;
            }
            e->show = 1;
        }else if(isOneOfThemEqual(argv[i],2,"--password","-p")){
            if(m == dlt || m == shw){
                if(m == dlt){
                    print_WRN("The parameter '--password' is useless while deleting an entry");
                }else{
                    print_WRN("The parameter '--password' is useless while exposing an entry");
                }
                if(i+1 < argc && argv[i+1][0] != '-'){
                    print_INF("Password is NEVER entered through parameters");
                    i++;
                }
                continue;
            }
            if(m == mdf){
                if(paramNewApp == 1){
                    print_WRN("The parameter '--password' is useless while changing the name of an app");
                }
                if(paramNewID == 1){
                    print_WRN("The parameter '--password' is useless while changing the name of an ID");
                }
            }
            if(isAlreadyUsed(&paramNewPwd,argv[i])){
                return 1;
            }
            if(i+1 < argc && argv[i+1][0] != '-'){
                print_WRN("No password goes through parameters, secure input done later");
                i++;
            }
            e->newPassword = 1;
        }else if(isOneOfThemEqual(argv[i],2,"--history","-h")){
            if(m != shw){
                print_WRN("Flag '--history' is useless outside the shw method");
                continue;
            }
            if(isAlreadyUsed(&paramHISTORY,argv[i])){
                return 1;
            }
            if(paramNOTE == 1 || paramLINK == 1 || paramTAGS == 1){
                print_WRN("Parameters other than '--app' and '--id' are useless with the flag '--history'");
            }
            e->history = 1;
        }else if(m == mdf && isOneOfThemEqual(argv[i],2,"--new-app","-na")){
            if(isValueMissing(argv,argc,i)){
                print_WRN("App name missing after new app name flag");
                return 1;
            }
            if(paramNewID == 1){
                print_WRN("Parameter conflict, '--new-id' already typed");
                return 1;
            }
            if(isAlreadyUsed(&paramNewApp,argv[i])){
                return 1;
            }
            if(paramID == 1 || paramNOTE == 1 || paramLINK == 1 || paramTAGS != 0 || paramNewPwd == 1){
                print_WRN("All parameters other than '--app' and '--new-app' are useless while changing the name of an app");
            }
            e->newAppName = argv[i+1];
            i++;
        }else if(m == mdf && isOneOfThemEqual(argv[i],2,"--new-id","-ni")){
            if(isValueMissing(argv,argc,i)){
                print_WRN("ID missing after new ID name flag");
                return 1;
            }
            if(paramNewApp == 1){
                print_WRN("Parameter conflict, '--new-app' already typed");
                return 1;
            }
            if(isAlreadyUsed(&paramNewID,argv[i])){
                return 1;
            }
            if(paramNOTE == 1 || paramLINK == 1 || paramTAGS != 0 || paramNewApp == 1 || paramNewPwd == 1){
                print_WRN("All parameters other than '--app', '--id' and '--new-id' are useless while changing the ID of an entry");
            }
            e->newIDName = argv[i+1];
            i++;
        }else{
            // Commande non reconnue
            print_WRN("Argument '%s' does not exist for the command '%s'",argv[i],argv[1]);
            return 1;
        }
    }

    // Sans --vault : le vault par défaut de conf.json
    if(paramVAULT == 0){
        if(getDefaultVault(&e->vault)){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
        if(e->vault[0] == '\0'){
            print_INF("No default vault set, use '--vault'");
            return 1;
        }
        state = vaultAlreadyCreated(e->vault,NULL);
        if(state == -1){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }else if(state == 0){
            print_WRN("Default vault '%s' (default_vault in conf.json) does not exist",e->vault);
            return 1;
        }
    }

    // Vérification selon la commande
    if(m == crt){
        if(paramAPP == 0 && paramID == 0){
            print_WRN("--app and --id parameters missing");
            return 1;
        }else if(paramAPP == 0){
            print_WRN("--app parameter missing");
            return 1;
        }else if(paramID == 0){
            print_WRN("--id parameter missing");
            return 1;
        }
    }else if(m == dlt){
        if(paramAPP == 0){
            print_WRN("--app parameter missing");
            return 1;
        }
    }else if(m == mdf){
        if(paramAPP == 0){
            print_WRN("--app parameter missing");
            return 1;
        }
        if(paramNewApp == 0 && paramID == 0){
            print_WRN("--id parameter missing");
            return 1;
        }
        if(paramNewApp == 0 && paramNewID == 0 && paramNOTE == 0 && paramLINK == 0 && paramTAGS == 0 && paramNewPwd == 0){
            print_WRN("Nothing to modify, use '--note', '--link', '--tags', '--add-tags', '--remove-tags', '--password', '--new-app' or '--new-id'");
            return 1;
        }

        // Renommage : le reste est ignoré (modEntry ne fait qu'une action)
        if(paramNewApp == 1){
            e->id = NULL;
        }
        if(paramNewApp == 1 || paramNewID == 1){
            e->note = NULL;
            e->link = NULL;
            bt_freeCShieldTermList(&e->tags);
            e->newPassword = 0;
            e->tagsMethod = 0;
        }
    }else if(m == shw){
        if(paramHISTORY == 1){
            if(paramAPP == 0){
                print_WRN("--app parameter missing");
                return 1;
            }else if(paramID == 0){
                print_WRN("--id parameter missing");
                return 1;
            }
            if(paramSEARCH == 1){
                print_WRN("The parameter '--search' is useless while displaying the password history");
            }
        }else{
            if(paramTAGS == 1 && paramSEARCH == 1){
                print_WRN("Parameter conflict, '--search' and '--tags' can't be used together");
                return 1;
            }
            if((paramTAGS == 1 || paramSEARCH == 1) && (paramAPP == 1 || paramID == 1)){
                print_WRN("'--app' and '--id' can't be used with '--tags' or '--search'");
                return 1;
            }
        }
    }

    return 0;
}

// Remplit e depuis argv (à partir de argv[2]) pour crt, mdf, dlt et shw. 0 OK (libérer avec bt_freeCShieldParams),
// 1 paramètre invalide ou erreur (message affiché) : e est alors déjà libéré.
static int fillUpEntryFromARGV(CShieldParams* e,char* argv[],int argc,method m){
    *e = (CShieldParams){0};
    if(readEntryArgs(e,argv,argc,m)){
        bt_freeCShieldParams(e);
        return 1;
    }
    return 0;
}

// Remplit p depuis "generator" de conf.json, puis les flags de argv (à partir de argv[2]) : --length change la longueur,
// --uppercase, --lowercase, --digits et --symbols inversent le réglage de conf.json. 0 OK, 1 paramètre invalide ou erreur (message affiché).
static int fillUpGenFromARGV(GenParameter* p,char* argv[],int argc){
    if(getGenParam(p)){
        print_ERR(ERR_SYSTEM_MSG);
        return 1;
    }
    int lenP = 0,upP = 0,lowP = 0,digP = 0,symP = 0;
    for(int i=2;i<argc;i++){
        if(isOneOfThemEqual(argv[i],2,"--length","-len")){
            if(isAlreadyUsed(&lenP,argv[i])){
                return 1;
            }
            if(i+1 >= argc){
                print_WRN("Length value missing after '%s' flag",argv[i]);
                return 1;
            }
            if(argv[i+1][0] == '-'){
                print_WRN("Must enter a valid number after '%s' flag",argv[i]);
                return 1;
            }
            int lengthARGV;
            int state = bt_strtoi(argv[i+1],&lengthARGV);
            if(state == 1){
                print_WRN("Not a valid entry for '%s' value",argv[i]);
                return 1;
            }else if(state == 2){
                print_WRN("Not an integer");
                return 1;
            }else if(state == 3){
                print_WRN("Length too long to fit in an integer (2147483648 chars... Seriously ?)");
                return 1;
            }
            if(lengthARGV == 0){
                print_WRN("You can't have a password with a length of 0 char");
                return 1;
            }
            p->length = lengthARGV;
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--uppercase","-up")){
            if(isAlreadyUsed(&upP,argv[i])){
                return 1;
            }
            p->uppercase = !p->uppercase;
        }else if(isOneOfThemEqual(argv[i],2,"--lowercase","-low")){
            if(isAlreadyUsed(&lowP,argv[i])){
                return 1;
            }
            p->lowercase = !p->lowercase;
        }else if(isOneOfThemEqual(argv[i],2,"--digits","-dig")){
            if(isAlreadyUsed(&digP,argv[i])){
                return 1;
            }
            p->digits = !p->digits;
        }else if(isOneOfThemEqual(argv[i],2,"--symbols","-sym")){
            if(isAlreadyUsed(&symP,argv[i])){
                return 1;
            }
            p->symbols = !p->symbols;
        }else{
            print_WRN("Flag '%s' unknown or useless while generating a password",argv[i]);
            return 1;
        }
    }

    if(!p->uppercase && !p->lowercase && !p->digits && !p->symbols){
        print_WRN("No character set enabled, nothing to generate");
        return 1;
    }
    return 0;
}

// Affichage de shw selon les paramètres donnés : une des valeurs SHW_*
static int whichBox(const CShieldParams* p){
    if(p->history == 1){
        return SHW_HISTORY;
    }else if(p->tags.items != NULL){
        return SHW_TAGS;
    }else if(p->searchedWords.items != NULL){
        return SHW_SEARCH;
    }else if(p->app != NULL && p->id != NULL){
        return SHW_SINGLE;
    }else if(p->app != NULL && p->id == NULL){
        return SHW_APP;
    }else if(p->app == NULL && p->id == NULL){
        return SHW_APPS;
    }
    return SHW_NOTHING;
}

int AES_GCM_Decrypt_returnCodeHandler(int code){
    if(code == AES_ERR_PARAM){
        print_ERR("One of the parameters of AES_GCM_Decrypt is a null pointer");
        return 1;
    }else if(code == AES_ERR_VERSION){
        print_WRN("The encrypted file version is not the same as the AES version");
        return 1;
        // A changée pour compatiblitée plus tard
    }else if(code == AES_ERR_MEMOIRE){
        print_ERR("Error occurred while allocating memory");
        return 1;
    }else if(code == AES_ERR_MDP){
        print_WRN("Wrong password");

        return 1;
    }else if(code == AES_ERR_AUTH){
        print_ERR("Vault altered while encrypted");
        return 1;
    }else if(code == AES_ERR_FORMAT){
        print_ERR("The vault file is not valid encrypted data (too short or corrupted)");
        return 1;
    }else if(code != AES_OK){
        print_ERR("An unknown error occurred...");
        return 1;
    }

    return 0;
}

int AES_GCM_Encrypt_returnCodeHandler(int code){
    if(code == AES_ERR_PARAM){
        print_ERR("One of the parameters of AES_GCM_Encrypt is a null pointer");
        return 1;
    }else if(code == AES_ERR_TAILLE){
        print_ERR("The size of the vault exceeds 64 GB");
        return 1;
    }else if(code == AES_ERR_ALEA){
        print_ERR("An error occurred during random generation (urandom or BCryptGenRandom)");
        return 1;
    }else if(code == AES_ERR_MEMOIRE){
        print_ERR("Error occurred while allocating memory");
        return 1;
    }else if(code != AES_OK){
        print_ERR("An unknown error occurred...");
        return 1;
    }

    return 0;
}

static int isTagAlreadyHere(char** tags,size_t numberOfTags,char* newTag){
    for(size_t i=0;i<numberOfTags;i++){
        if(bt_strcmp(tags[i],newTag) == 0){
            return 1;
        }
    }

    return 0;
}

static int isFlag(const char* str){
    return isOneOfThemEqual(str,30,"--app","-a","--id","-i","--note","-n","--link","-l","--tags","-t",
                            "--add-tags","-at","--remove-tags","-rt","--new-app","-na",
                            "--new-id","-ni","--password","-p","--search","-se",
                            "--and","--or","--show","-sh","--history","-h","--vault","-vlt");
}

static int verifyAndCreatingFolder(char** finalPath,char* base,char* nameOfFolder){
    char* folder = NULL;
    if(bt_strcpy(&folder,base) || bt_strcat(&folder,"/") || bt_strcat(&folder,nameOfFolder)){
        LOG_ERROR("Something went wrong while creating a path");
        free(folder);
        return 1;
    }

    #ifdef _WIN32
        int state = _mkdir(folder);
    #else
        int state = mkdir(folder, 0700);
    #endif
    if(state != 0 && errno != EEXIST){
        LOG_ERROR("Impossible to create a folder (mkdir)");
        free(folder);
        return 1;
    }
    // Le dossier de l'exe est en Windows-1252 : UTF-8 pour l'affichage et pour conf.json (seul format lu par CSON)
    #ifdef _WIN32
        if(bt_cp1252ToUtf8(&folder,folder)){
            LOG_ERROR("Conversion of a path to UTF-8 failed (bt_cp1252ToUtf8)");
            free(folder);
            return 1;
        }
    #endif
    if(state == 0){
        print_SUC("Folder '%s' created",folder);
    }

    if(finalPath != NULL){
        *finalPath = folder;
    }else{
        free(folder);
    }
    return 0;
}

static int setUp(void){
    char* dir = NULL;
    if(getCShieldDir(&dir)){
        LOG_ERROR("Something went wrong during the setup ...");
        return 1;
    }

    char* vaultPath = NULL;
    char* logPath = NULL;
    if(verifyAndCreatingFolder(&vaultPath,dir,"vaults")){
        free(dir);
        return 1;
    }

    if(verifyAndCreatingFolder(&logPath,dir,"log")){
        free(dir);
        free(vaultPath);
        return 1;
    }

    if(verifyAndCreatingFolder(NULL,dir,".config")){
        free(dir);
        free(vaultPath);
        free(logPath);
        return 1;
    }
    free(dir);

    char conf_json[] = "{\"version\":" VERSION_CSHIELD_STR ",\"default_vault\":\"\",\"vaults_dir_path\":\"\",\"log_action\":false,\"log_action_path\":\"\",\"pbkdf2_iterations\":600000,\"fancy\":true,\"backups\":5,\"generator\":{\"length\":20,\"uppercase\":true,\"lowercase\":true,\"digits\":true,\"symbols\":true}}";   // tableau (initCson écrit dedans), taille calculée par le compilateur
    JsonValue conf_v = initCson(conf_json);
    if(conf_v.type == JSON_ERROR){
        LOG_ERROR("Something went wrong during the initialisation of a JsonValue");
        free(vaultPath);
        free(logPath);
        return 1;
    }

    if(bt_strcat(&logPath,"/action.log")){
        LOG_ERROR("Something went wrong during the concatenation of a string (log action)");
        freeValue(&conf_v);
        free(vaultPath);
        free(logPath);
        return 1;
    }

    // Les chaînes "" d'origine sont libérées puis remplacées : conf_v devient propriétaire
    // de vaultPath et logPath, ils seront libérés par freeValue(&conf_v)
    JsonObject* conf_obj = conf_v.value.object;
    char** vaultDirStr = &conf_obj->listeOfPair[getIndexFromObjectWithKey(conf_obj,"vaults_dir_path")].value.value.string;
    char** logActionStr = &conf_obj->listeOfPair[getIndexFromObjectWithKey(conf_obj,"log_action_path")].value.value.string;
    free(*vaultDirStr);
    *vaultDirStr = vaultPath;
    free(*logActionStr);
    *logActionStr = logPath;

    char* path_confJson = NULL;
    if(getConfPath(&path_confJson)){
        LOG_ERROR("Something went wrong while creating the path of the config");
        freeValue(&conf_v);
        return 1;
    }
    FILE* conf_f = fopen(path_confJson,"wx");
    if(conf_f == NULL){
        LOG_ERROR("Impossible to create conf.json (fopen)");
        free(path_confJson);
        freeValue(&conf_v);
        return 1;
    }
    if(fprintfValue(conf_f,conf_v)){
        LOG_ERROR("Something went wrong while writing inside conf.json");
        fclose(conf_f);
        free(path_confJson);
        freeValue(&conf_v);
        return 1;
    }
    #ifdef _WIN32
        bt_cp1252ToUtf8(&path_confJson,path_confJson);  // le fichier est déjà ouvert : seulement pour l'affichage
    #endif
    print_SUC("JSON config (%s) successfully created",path_confJson);

    fclose(conf_f);
    free(path_confJson);
    freeValue(&conf_v);
    return 0;
}
