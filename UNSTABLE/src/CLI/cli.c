#include <stdio.h>
#include <stdint.h> 
#include <stdlib.h>
#include <errno.h>

#ifdef _WIN32
    #include <direct.h>
#else
   #include <sys/stat.h>
#endif

#include "../../include/CSON/cson.h"
#include "../../include/AES-256-GCM/AES.h"
#include "../../include/common/bt_api.h"
#include "../../include/common/bt_log.h"
#include "../../include/common/bt_utils.h"
#include "../../include/common/bt_printf.h"
#include "../../include/common/bt_conf.h"


#define ERR_SYSTEM_MSG "System error, reason is inside 'log/error.log' (CShield folder)"

typedef enum {
    crt,
    dlt,
    mdf,
    shw,
    gen,
    mng,
    inf
} methode;

static int fillUpEntryFromARGV(CShieldParams* e,char* argv[],int argc,methode m);
int AES_GCM_Decrypt_returnCodeHandler(int code);
int AES_GCM_Encrypt_returnCodeHandler(int code);
static int isTagAlreadyHere(char** tags,size_t numberOfTags,char* newTag);
static int witchBox(CShieldParams p);
static int isFlag(const char* str);
static int setUp();
static int verifyAndCreatingFolder(char** finalPath,char* base,char* nameOfFolder);

int main(int argc, char *argv[]) {
    #ifndef _WIN32
        umask(0077);    // fichiers créés : lisibles seulement par l'utilisateur
    #endif
    initConsole();
    #ifdef _WIN32
        if(convertARGV(argv,argc)){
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

    methode m;

    if(isOneOfThemEqual(argv[1],2,"create","crt")){
        m = crt;
    }else if(isOneOfThemEqual(argv[1],2,"delete","dlt")){
        m = dlt;
    }else if(isOneOfThemEqual(argv[1],2,"modify","mdf")){
        m = mdf;
    }else if(isOneOfThemEqual(argv[1],2,"show","shw")){
        m = shw;
    }else if(isOneOfThemEqual(argv[1],2,"generate","gen")){
        m = gen;
    }else if(isOneOfThemEqual(argv[1],3,"--info","-i","-I") ||
             isOneOfThemEqual(argv[1],3,"--help","-h","-H") ||
             isOneOfThemEqual(argv[1],3,"--version","-v","-V")){
        m = inf;
    }else if(isOneOfThemEqual(argv[1],10,"init","vaults","password","decrypt","encrypt","remove","rename","copy","config","log")){
        m = mng;
    }else{
        print_WRN("Unknown command '%s'",argv[1]);
        printf("\n");
        print_INF("You can check commands with 'cshield --help'");
        return 1;
    }

    int tourPBKDF2 = 0;

    // 'cshield <commande> --help' : aide de la commande, avant la conf et sans demander de mot de passe.
    // Seulement '--help' : dans une commande, '-h' veut dire '--history'.
    if(m != inf){
        for(int i=2;i<argc;i++){
            if(bt_strcmp(argv[i],"--help") == 0){
                if(m == crt){
                    bt_printHelpCrt();
                }else if(m == mdf){
                    bt_printHelpMdf();
                }else if(m == dlt){
                    bt_printHelpDlt();
                }else if(m == shw){
                    bt_printHelpShw();
                }else if(m == gen){
                    bt_printHelpGen();
                }else if(bt_strcmp(argv[1],"config") == 0){
                    bt_printHelpConfig();
                }else if(bt_strcmp(argv[1],"log") == 0){
                    bt_printHelpLog();
                }else{
                    bt_printHelpVaults();   // init, vaults, password, decrypt, encrypt, remove, rename, copy
                }
                return 0;
            }
        }
    }

    // Sans conf.json le setup n'a pas été fait ; un conf.json illisible n'est jamais écrasé, seulement signalé.
    if(m != inf){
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
        JsonValue conf;
        if(getConf(&conf)){
            #ifdef _WIN32
                bt_cp1252ToUtf8(&confPath,confPath);    // pour l'affichage (en cas d'échec, confPath reste tel quel)
            #endif
            print_ERR("Invalid config : %s",confPath);
            free(confPath);
            return 1;
        }
        freeValue(conf);
        free(confPath);

        state = getPBKDF2Tours(&tourPBKDF2);
        if(state == 1){
            print_ERR("Cannot read 'pbkdf2_iterations' from conf.json");
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }else if(state == 2){
            print_WRN("'pbkdf2_iterations' is too low in conf.json (minimum 100000), using 600000 instead");
        }else if(state == 3){
            print_WRN("'pbkdf2_iterations' is too high in conf.json (maximum 2147483647), using 600000 instead");
        }
    }

    switch (m){
    case crt:{
        CShieldParams e;

        state = fillUpEntryFromARGV(&e,argv,argc,m);
        if(state == 1){
            return 1;
        }

        char* vaultPWD = NULL;
        char* vaultPath = NULL;

        // Entrée du mot de passe
        bt_printPromptPassword(e.vault,NULL,"Master password");
        state = bt_fgetss(&vaultPWD);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state != 0){
            if(state == 3){
                print_INF("Action canceled");
            }else{
                print_WRN("The entered password is empty");
            }
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = getVaultPathFromName(&vaultPath,e.vault);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        uint8_t* b_encryptedVault = NULL;
        uint8_t* b_decryptedVault = NULL;
        size_t size_encryptedVault;
        size_t size_decryptedVault;
        state = readVault(&b_encryptedVault,&size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 2){
            print_ERR("Vault size >= 64 MB");
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = AES_GCM_Decrypt(&b_decryptedVault,&size_decryptedVault,b_encryptedVault,size_encryptedVault,vaultPWD);
        if(AES_GCM_Decrypt_returnCodeHandler(state)){
            if(state == AES_ERR_MDP){
                bt_logAction('@',e.vault,1);
            }
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        if(e.newPassword == 1){
            bt_printPromptPassword(e.app,e.id,"New password");
            state = bt_fgetss(&e.pwd);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }

            char* buffer = NULL;
            bt_printPromptPassword(e.app,e.id,"New password again");
            state = bt_fgetss(&buffer);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
            if(bt_strcmp(e.pwd,buffer) != 0){
                print_WRN("The two passwords are not the same");
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                nukeString(buffer,bt_strlen(buffer));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                free(buffer);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
            nukeString(buffer,bt_strlen(buffer));
            free(buffer);
        }else{
            print_WRN("No password provided through '--password' flags. Generate one ?");
            bt_printPromptConfirm("Accept",1);
            state = getValidation(1);
            if(state == 1){
                GenParameter p;
                state = getGenParam(&p);
                if(state == 1){
                    print_ERR(ERR_SYSTEM_MSG);
                    uint8_tToZero(b_encryptedVault,size_encryptedVault);
                    uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                    nukeString(vaultPWD,bt_strlen(vaultPWD));
                    free(b_encryptedVault);
                    free(b_decryptedVault);
                    free(vaultPWD);
                    free(vaultPath);
                    bt_deepFree(e.nbOfTags,(void**)e.tags);
                    free(e.vault);
                    return 1;
                }
                state = bt_pwdGen(&e.pwd,p);
                if(state == 1){
                    if(!p.uppercase && !p.lowercase && !p.digits && !p.symbols){
                        print_WRN("No character set enabled in conf.json, nothing to generate");
                    }else{
                        print_ERR(ERR_SYSTEM_MSG);
                    }
                    uint8_tToZero(b_encryptedVault,size_encryptedVault);
                    uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                    nukeString(vaultPWD,bt_strlen(vaultPWD));
                    free(b_encryptedVault);
                    free(b_decryptedVault);
                    free(vaultPWD);
                    free(vaultPath);
                    bt_deepFree(e.nbOfTags,(void**)e.tags);
                    free(e.vault);
                    return 1;
                }
            }else if(state == 2){
                print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
        }

        JsonValue vaultRoot = initCson((char*)b_decryptedVault);

        state = addEntry(&vaultRoot,e);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 2){
            print_WRN("Password empty");
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 3){
            print_WRN("Entry already existing");
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        char* jsonTmp = NULL;
        if(sprintfValue(&jsonTmp,vaultRoot)){
            print_ERR("An error occurred while converting a JsonValue to a string");
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }
        uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
        free(b_decryptedVault);
        b_decryptedVault = (uint8_t*)jsonTmp;
        size_decryptedVault = bt_strlen(jsonTmp);

        free(b_encryptedVault);
        b_encryptedVault = NULL;
        state = AES_GCM_Encrypt(&b_encryptedVault,&size_encryptedVault,b_decryptedVault,size_decryptedVault,vaultPWD,tourPBKDF2);
        if(AES_GCM_Encrypt_returnCodeHandler(state)){
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = writeVault(b_encryptedVault,size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        print_SUC("New entry successfully saved");
        bt_logAction('+',e.vault,1);

        uint8_tToZero(b_encryptedVault,size_encryptedVault);
        uint8_tToZero(b_decryptedVault,size_decryptedVault);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        nukeString(e.pwd,bt_strlen(e.pwd));

        free(b_encryptedVault);
        free(b_decryptedVault);
        free(vaultPWD);
        free(vaultPath);
        free(e.pwd);
        freeValue(vaultRoot);
        bt_deepFree(e.nbOfTags,(void**)e.tags);
        free(e.vault);

        break;
    }
    case dlt:{
        CShieldParams e;

        state = fillUpEntryFromARGV(&e,argv,argc,m);
        if(state == 1){
            return 1;
        }
        if(e.id == NULL){
            print_WRN("ID not provided, will proceed to remove ALL entries from '%s'",e.app);
            bt_printPromptConfirm("Continue",0);
            state = getValidation(0);

            if(state == 0){
                print_INF("Action canceled");
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state == 2){
                print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
        }

        // 1. On récupére le path du vault et le mdp
        char* vaultPWD = NULL;
        char* vaultPath = NULL;

        bt_printPromptPassword(e.vault,NULL,"Master password");
        state = bt_fgetss(&vaultPWD);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state != 0){
            if(state == 3){
                print_INF("Action canceled");
            }else{
                print_WRN("The entered password is empty");
            }
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }
        state = getVaultPathFromName(&vaultPath,e.vault);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        // 2. On récupére le vault en mémoire
        uint8_t* b_encryptedVault = NULL;
        uint8_t* b_decryptedVault = NULL;
        size_t size_encryptedVault;
        size_t size_decryptedVault;
        state = readVault(&b_encryptedVault,&size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 2){
            print_ERR("Vault size >= 64 MB");
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        // 3. On décrypte le vault en mémoire
        state = AES_GCM_Decrypt(&b_decryptedVault,&size_decryptedVault,b_encryptedVault,size_encryptedVault,vaultPWD);
        if(AES_GCM_Decrypt_returnCodeHandler(state)){
            if(state == AES_ERR_MDP){
                bt_logAction('@',e.vault,1);
            }
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        // 4. On extract son JSON avec CSON pour le manipuler
        JsonValue vaultRoot = initCson((char*)b_decryptedVault);

        // 5. On applique l'api
        int numberOfRemovedEntry;
        state = removeEntry(&vaultRoot,e,&numberOfRemovedEntry);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 2){
            print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 3){
            print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 4){
            print_INF("No more IDs inside application '%s', app removed",e.app);
        }

        // 6. On réecrit le Json de CSON en char en mémoire
        char* jsonTmp = NULL;
        if(sprintfValue(&jsonTmp,vaultRoot)){
            print_ERR("An error occurred while converting a JsonValue to a string");
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }
        uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
        free(b_decryptedVault);
        b_decryptedVault = (uint8_t*)jsonTmp;
        size_decryptedVault = bt_strlen(jsonTmp);

        // 7. On ré-encrypte
        free(b_encryptedVault);
        b_encryptedVault = NULL;
        state = AES_GCM_Encrypt(&b_encryptedVault,&size_encryptedVault,b_decryptedVault,size_decryptedVault,vaultPWD,tourPBKDF2);
        if(AES_GCM_Encrypt_returnCodeHandler(state)){
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        // 8. On le replace dans l'ancien path
        state = writeVault(b_encryptedVault,size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        // 9. On informe l'utilisateur
        print_SUC("%d entry successfully removed",numberOfRemovedEntry);
        bt_logAction('-',e.vault,numberOfRemovedEntry);

        // 10. On clean tout en mémoire
        uint8_tToZero(b_encryptedVault,size_encryptedVault);
        uint8_tToZero(b_decryptedVault,size_decryptedVault);
        nukeString(vaultPWD,bt_strlen(vaultPWD));

        free(b_encryptedVault);
        free(b_decryptedVault);
        free(vaultPWD);
        free(vaultPath);
        freeValue(vaultRoot);
        bt_deepFree(e.nbOfTags,(void**)e.tags);
        free(e.vault);

        break;
    }
    case mdf:{
        CShieldParams e;

        state = fillUpEntryFromARGV(&e,argv,argc,m);
        if(state == 1){
            return 1;
        }if(e.tagsMethode == 1){
            print_WRN("New tag(s) provided through '--tags', old tag(s) will be overwritten");
            bt_printPromptConfirm("Continue",0);
            state = getValidation(0);

            if(state == 0){
                print_INF("If you want to add or remove tags you can use flags '--add-tags' or '--remove-tags'");
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state == 2){
                print_WRN("Not a valid response, action canceled (must answer 'Y' or 'N')");
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
        }

        char* vaultPWD = NULL;
        char* vaultPath = NULL;

        // Entrée du mot de passe
        bt_printPromptPassword(e.vault,NULL,"Master password");
        state = bt_fgetss(&vaultPWD);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state != 0){
            if(state == 3){
                print_INF("Action canceled");
            }else{
                print_WRN("The entered password is empty");
            }
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = getVaultPathFromName(&vaultPath,e.vault);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        uint8_t* b_encryptedVault = NULL;
        uint8_t* b_decryptedVault = NULL;
        size_t size_encryptedVault;
        size_t size_decryptedVault;
        state = readVault(&b_encryptedVault,&size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }else if(state == 2){
            print_ERR("Vault size >= 64 MB");
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = AES_GCM_Decrypt(&b_decryptedVault,&size_decryptedVault,b_encryptedVault,size_encryptedVault,vaultPWD);
        if(AES_GCM_Decrypt_returnCodeHandler(state)){
            if(state == AES_ERR_MDP){
                bt_logAction('@',e.vault,1);
            }
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        if(e.newPassword == 1){
            bt_printPromptPassword(e.app,e.id,"New password");
            state = bt_fgetss(&e.pwd);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }

            char* buffer = NULL;
            bt_printPromptPassword(e.app,e.id,"New password again");
            state = bt_fgetss(&buffer);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
            if(bt_strcmp(e.pwd,buffer) != 0){
                print_WRN("The two passwords are not the same");
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(e.pwd,bt_strlen(e.pwd));
                nukeString(buffer,bt_strlen(buffer));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                free(e.pwd);
                free(buffer);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                return 1;
            }
            nukeString(buffer, bt_strlen(buffer)); free(buffer);
        }

        JsonValue vaultRoot = initCson((char*)b_decryptedVault);

        size_t badtag = (size_t)-1;
        state = modEntry(&vaultRoot,e,&badtag);
        if(state != 0){
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
            }else if(state == 2){
                print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
            }else if(state == 3){
                print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
            }else if(state == 4){
                print_WRN("Application name '%s' already inside '%s'",e.newAppName,e.vault);
            }else if(state == 5){
                print_WRN("ID name '%s' already inside '%s'",e.newIDName,e.app);
            }else if(state == 6){
                print_WRN("New password for the app '%s' in ID '%s' is empty",e.app,e.id);
            }else if(state == 7){
                print_WRN("Tag '%s' already inside the application '%s' in ID '%s'",e.tags[badtag],e.app,e.id);
            }else if(state == 8){
                print_WRN("Tag '%s' is not inside the application '%s' in ID '%s'",e.tags[badtag],e.app,e.id);
            }
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        char* jsonTmp = NULL;
        if(sprintfValue(&jsonTmp,vaultRoot)){
            print_ERR("An error occurred while converting a JsonValue to a string");
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }
        uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
        free(b_decryptedVault);
        b_decryptedVault = (uint8_t*)jsonTmp;
        size_decryptedVault = bt_strlen(jsonTmp);

        free(b_encryptedVault);
        b_encryptedVault = NULL;
        state = AES_GCM_Encrypt(&b_encryptedVault,&size_encryptedVault,b_decryptedVault,size_decryptedVault,vaultPWD,tourPBKDF2);
        if(AES_GCM_Encrypt_returnCodeHandler(state)){
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        state = writeVault(b_encryptedVault,size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            nukeString(e.pwd,bt_strlen(e.pwd));
            free(b_encryptedVault);
            free(b_decryptedVault);
            free(vaultPWD);
            free(vaultPath);
            free(e.pwd);
            freeValue(vaultRoot);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            return 1;
        }

        print_SUC("Modification successfully saved");
        bt_logAction('*',e.vault,1);

        uint8_tToZero(b_encryptedVault,size_encryptedVault);
        uint8_tToZero(b_decryptedVault,size_decryptedVault);
        nukeString(vaultPWD,bt_strlen(vaultPWD));
        nukeString(e.pwd,bt_strlen(e.pwd));

        free(b_encryptedVault);
        free(b_decryptedVault);
        free(vaultPWD);
        free(vaultPath);
        free(e.pwd);
        freeValue(vaultRoot);
        bt_deepFree(e.nbOfTags,(void**)e.tags);
        free(e.vault);

        break;
    }
    case shw:{
        CShieldParams e;

        state = fillUpEntryFromARGV(&e,argv,argc,m);
        if(state == 1){
            return 1;
        }
        int box = witchBox(e);
        if(box == 0){
            print_WRN("Nothing to show: use '--app', '--app' with '--id', '--tags' or '--search'");
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }

        char* vaultPWD = NULL;
        char* vaultPath = NULL;

        // Entrée du mot de passe
        bt_printPromptPassword(e.vault,NULL,"Master password");
        state = bt_fgetss(&vaultPWD);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }else if(state != 0){
            if(state == 3){
                print_INF("Action canceled");
            }else{
                print_WRN("The entered password is empty");
            }
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }
        state = getVaultPathFromName(&vaultPath,e.vault);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }

        uint8_t* b_encryptedVault = NULL;
        uint8_t* b_decryptedVault = NULL;
        size_t size_encryptedVault;
        size_t size_decryptedVault;
        state = readVault(&b_encryptedVault,&size_encryptedVault,vaultPath);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }else if(state == 2){
            print_ERR("Vault size >= 64 MB");
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }

        state = AES_GCM_Decrypt(&b_decryptedVault,&size_decryptedVault,b_encryptedVault,size_encryptedVault,vaultPWD);
        if(AES_GCM_Decrypt_returnCodeHandler(state)){
            if(state == AES_ERR_MDP){
                bt_logAction('@',e.vault,1);
            }
            uint8_tToZero(b_encryptedVault,size_encryptedVault);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(b_encryptedVault);
            free(vaultPWD);
            free(vaultPath);
            bt_deepFree(e.nbOfTags,(void**)e.tags);
            free(e.vault);
            bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
            return 1;
        }

        JsonValue vaultRoot = initCson((char*)b_decryptedVault);

        if(box == 1){
            CShieldEntry entry;
            state = getSingleEntry(&vaultRoot,&entry,e);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }else if(state == 2){
                print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }else if(state == 3){
                print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            bt_boxSingleEntry(&entry,e.show);
            bt_freeCShieldEntry(&entry);
        }else if(box == 2){
            CShieldEntry* entries;
            size_t numberOfEntries;
            state = getAllFromApp(&vaultRoot,&entries,&numberOfEntries,e);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }else if(state == 2){
                print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            bt_boxMultiEntry(entries,numberOfEntries,e.show);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }else if(box == 3){
            CShieldEntry* entries;
            size_t numberOfEntries;
            state = getMatchingTags(&vaultRoot,&entries,&numberOfEntries,e);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            bt_boxTagsMatching(entries,numberOfEntries,e.show,e.tags,e.nbOfTags,e.OpeLogTAGS);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }else if(box == 4){
            CShieldEntry* entries;
            size_t numberOfEntries;
            state = getMatchingWord(&vaultRoot,&entries,&numberOfEntries,e);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            bt_boxWordMatching(entries,numberOfEntries,e.show,e.searchedWords,e.nbOfSearchedWord,e.OpeLogWORD);
            for(size_t i=0;i<numberOfEntries;i++){
                bt_freeCShieldEntry(&entries[i]);
            }
            free(entries);
        }else if(box == 6){
            CShieldAppInfo* apps = NULL;
            size_t numberOfApp = 0;
            state = getCShieldAllAppsInfo(&vaultRoot,&apps,&numberOfApp);
            if(state){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            state = bt_boxApps(apps,numberOfApp);
            for(size_t i=0;i<numberOfApp;i++){
                bt_freeCShieldAppInfo(&(apps)[i]);
            }
            free(apps);
            if(state){
                print_ERR("Something went wrong while printing bt_boxApps");
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }
        }else if(box == 7){
            CShieldEntry entry;
            state = getCShieldPasswordHistory(&vaultRoot,&entry,e);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }else if(state == 2){
                print_WRN("No application named '%s' inside '%s'",e.app,e.vault);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }else if(state == 3){
                print_WRN("No ID '%s' in the application '%s' inside '%s'",e.id,e.app,e.vault);
                uint8_tToZero(b_encryptedVault,size_encryptedVault);
                uint8_tToZero(b_decryptedVault,size_decryptedVault + 1);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(b_encryptedVault);
                free(b_decryptedVault);
                free(vaultPWD);
                free(vaultPath);
                freeValue(vaultRoot);
                bt_deepFree(e.nbOfTags,(void**)e.tags);
                free(e.vault);
                bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);
                return 1;
            }

            bt_boxPwdHistory(&entry,e.show);
            bt_freeCShieldEntry(&entry);
        }

        uint8_tToZero(b_encryptedVault,size_encryptedVault);
        uint8_tToZero(b_decryptedVault,size_decryptedVault);
        nukeString(vaultPWD,bt_strlen(vaultPWD));

        free(b_encryptedVault);
        free(b_decryptedVault);
        free(vaultPWD);
        free(vaultPath);
        freeValue(vaultRoot);
        bt_deepFree(e.nbOfTags,(void**)e.tags);
        free(e.vault);
        bt_deepFree(e.nbOfSearchedWord,(void**)e.searchedWords);

        break;
    }
    case gen:{
        CShieldParams e;

        state = fillUpEntryFromARGV(&e,argv,argc,m);
        if(state == 1){
            return 1;
        }

        char* generatedString = NULL;
        state = bt_pwdGen(&generatedString,e.genParam);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }

        print_SUC("Password generated");

        printf("\n  Length  %d\n",e.genParam.lenght);
        printf("  A-Z ");if(e.genParam.uppercase){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
        printf("   a-z ");if(e.genParam.lowercase){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
        printf("   0-9 ");if(e.genParam.digits){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
        printf("   sym ");if(e.genParam.symbols){printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));}else{printf_RGB(248,113,113,"%s",bt_sym("✗","no"));}
        printf("\n\n");

        printf("  %s\n\n",generatedString);

        nukeString(generatedString,bt_strlen(generatedString));
        free(generatedString);

        break;
    }
    case mng:{
        if(bt_strcmp(argv[1],"init") == 0){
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
            if(argv[2][0] == '\0' || argv[2][0] == '.' || argv[2][0] == '-' || bt_strpbrk(argv[2],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid name: empty, start with '.' or '-', or contain path char / forbidden under Windows");
                return 1;
            }

            char* pathNewVault = NULL;
            state = getVaultPathFromName(&pathNewVault,argv[2]);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }
            if(vaultAreadyCreated(argv[2],NULL) == -1){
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
            char* buffer = NULL;
            print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
            bt_printPromptPassword(argv[2],NULL,"New master password");
            state = bt_fgetss(&vaultPWD);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                free(pathNewVault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                free(pathNewVault);
                return 1;
            }
            bt_printPromptPassword(argv[2],NULL,"New master password again");
            state = bt_fgetss(&buffer);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(pathNewVault);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(pathNewVault);
                return 1;
            }

            if(bt_strcmp(vaultPWD,buffer) != 0){
                print_WRN("The two passwords are not the same");
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(buffer,bt_strlen(buffer));
                free(vaultPWD);
                free(buffer);
                free(pathNewVault);
                return 1;
            }
            nukeString(buffer,bt_strlen(buffer));
            free(buffer);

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

            state = AES_GCM_Encrypt_File(pathNewVault,vaultPWD,tourPBKDF2);
            if(AES_GCM_Encrypt_returnCodeHandler(state)){
                remove(pathNewVault);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(pathNewVault);
                return 1;
            }

            print_SUC("New vault '%s' successfully created",argv[2]);
            bt_logAction('v',argv[2],0);

            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(pathNewVault);

        }else if(bt_strcmp(argv[1],"vaults") == 0){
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
            if(bt_boxVaults(listeOfVaultName,listeOfVaultSize,numberOfVault)){
                print_ERR("Something went wrong while printing bt_boxVaults");
                return 1;
            }

            bt_deepFree(numberOfVault,(void**)listeOfVaultName);
            free(listeOfVaultSize);

            break;
        }else if(bt_strcmp(argv[1],"password") == 0){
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
            state = vaultAreadyCreated(vaultName,NULL);
            if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultName);
                return 1;
            }else if(state == 0){
                print_WRN("Vault '%s' does not exist",vaultName);
                free(vaultName);
                return 1;
            }

            // 3. On récupére son path
            char* vaultPath = NULL;
            state = getVaultPathFromName(&vaultPath,vaultName);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultName);
                return 1;
            }

            // 4. On demande le mdp du vault
            char* vaultPWD = NULL;
            char* buffer = NULL;
            bt_printPromptPassword(vaultName,NULL,"Master password");
            state = bt_fgetss(&vaultPWD);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            // 5. On décrypte en mémoire pour eviter de l'avoir dans le DD
            uint8_t* vault_Encrypted_b = NULL;
            size_t vault_Encrypted_b_size;

            uint8_t* vault_Decrypted_b = NULL;
            size_t vault_Decrypted_b_size;
            state = readVault(&vault_Encrypted_b,&vault_Encrypted_b_size,vaultPath);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state == 2){
                print_ERR("Vault size >= 64 MB");
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            state = AES_GCM_Decrypt(&vault_Decrypted_b,&vault_Decrypted_b_size,vault_Encrypted_b,vault_Encrypted_b_size,vaultPWD);
            if(AES_GCM_Decrypt_returnCodeHandler(state)){
                if(state == AES_ERR_MDP){
                    bt_logAction('@',vaultName,1);
                }
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            // 6. On demande le nouveau mot de passe
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
            bt_printPromptPassword(vaultName,NULL,"New master password");
            state = bt_fgetss(&vaultPWD);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                free(vaultPath);
                free(vaultName);
                return 1;
            }
            bt_printPromptPassword(vaultName,NULL,"New master password again");
            state = bt_fgetss(&buffer);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            if(bt_strcmp(vaultPWD,buffer) != 0){
                print_WRN("The two passwords are not the same");
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(buffer,bt_strlen(buffer));
                free(vaultPWD);
                free(buffer);
                free(vaultPath);
                free(vaultName);
                return 1;
            }
            nukeString(buffer,bt_strlen(buffer));
            free(buffer);

            // 7. On ré-encrypte le vault avec le nouveau mdp
            uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
            free(vault_Encrypted_b);
            vault_Encrypted_b = NULL;
            state = AES_GCM_Encrypt(&vault_Encrypted_b,&vault_Encrypted_b_size,vault_Decrypted_b,vault_Decrypted_b_size,vaultPWD,tourPBKDF2);
            if(AES_GCM_Encrypt_returnCodeHandler(state)){
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            state = writeVault(vault_Encrypted_b,vault_Encrypted_b_size,vaultPath);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            print_SUC("The password of the vault '%s' has been successfully changed",vaultName);
            bt_logAction('!',vaultName,1);

            uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
            free(vault_Encrypted_b);
            uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
            free(vault_Decrypted_b);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            free(vaultName);
        }else if(bt_strcmp(argv[1],"decrypt") == 0){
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
            state = vaultAreadyCreated(vaultName,NULL);
            if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultName);
                return 1;
            }else if(state == 0){
                print_WRN("Vault '%s' does not exist inside vault directory",vaultName);
                free(vaultName);
                return 1;
            }

            // Chemins avant toute question : si le .json existe déjà, on s'arrête sans demander le mot de passe
            char* vaultPath = NULL;
            if(getVaultPathFromName(&vaultPath,vaultName)){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultName);
                return 1;
            }
            char* pathJson = NULL;
            if(getVaultPathFromName(&pathJson, vaultName)){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultPath);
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
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }
            if(isFileOpenable(pathJson)){
                print_WRN("'%s' already exists, move or delete it before decrypting",pathJsonDisplay);
                free(vaultPath);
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
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }

            char* vaultPWD = NULL;
            bt_printPromptPassword(vaultName,NULL,"Master password");
            state = bt_fgetss(&vaultPWD);
            if(state != 0){
                if(state == 1){
                    print_ERR(ERR_SYSTEM_MSG);
                }else if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }

            uint8_t* vault_Encrypted_b = NULL;
            size_t vault_Encrypted_b_size = 0;

            uint8_t* vault_Decrypted_b = NULL;
            size_t vault_Decrypted_b_size = 0;

            state = readVault(&vault_Encrypted_b,&vault_Encrypted_b_size,vaultPath);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }else if(state == 2){
                print_ERR("Vault size >= 64 MB");
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }

            state = AES_GCM_Decrypt(&vault_Decrypted_b,&vault_Decrypted_b_size,vault_Encrypted_b,vault_Encrypted_b_size,vaultPWD);
            if(AES_GCM_Decrypt_returnCodeHandler(state)){
                if(state == AES_ERR_MDP){
                    bt_logAction('@',vaultName,1);
                }
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }

            state = writeVault(vault_Decrypted_b,vault_Decrypted_b_size,pathJson);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
                free(vault_Decrypted_b);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(vaultPath);
                free(vaultName);
                free(pathJson);
                free(pathJsonDisplay);
                return 1;
            }

            bt_logVaultAction('d',vaultName,pathJsonDisplay);
            print_SUC("The vault '%s' has been successfully decrypted to '%s'",vaultName,pathJsonDisplay);
            print_WRN("This file is NOT encrypted : delete it (or re-encrypt it with 'cshield encrypt ... -e') once done");
            uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
            free(vault_Encrypted_b);
            uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size);
            free(vault_Decrypted_b);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            free(vaultPath);
            free(vaultName);
            free(pathJson);
            free(pathJsonDisplay);
        }else if(bt_strcmp(argv[1],"encrypt") == 0){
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

            if(argv[3][0] == '.' || argv[3][0] == '-' || bt_strpbrk(argv[3],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid vault name '%s'",argv[3]);
                return 1;
            }

            int alreadyExisting = vaultAreadyCreated(argv[3],NULL);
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
            freeValue(json);        // après l'affichage : res pointe dans json
            if(state){
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            // 5. Mot de passe du nouveau vault (2 fois)
            char* vaultPWD = NULL;
            char* buffer = NULL;
            print_INF("Remember or write down your master key, if you lose it, NO RECOVERY IS POSSIBLE");
            bt_printPromptPassword(vaultName,NULL,"New master password");
            state = bt_fgetss(&vaultPWD);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }
            bt_printPromptPassword(vaultName,NULL,"New master password again");
            state = bt_fgetss(&buffer);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }

            if(bt_strcmp(vaultPWD,buffer) != 0){
                print_WRN("The two passwords are not the same");
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                nukeString(buffer,bt_strlen(buffer));
                free(vaultPWD);
                free(buffer);
                free(jsonPath);
                free(vaultPath);
                free(vaultName);
                return 1;
            }
            nukeString(buffer,bt_strlen(buffer));
            free(buffer);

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

            state = AES_GCM_Encrypt(&vault_Encrypted_b,&vault_Encrypted_b_size,vault_Decrypted_b,vault_Decrypted_b_size,vaultPWD,tourPBKDF2);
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
            bt_logVaultAction(alreadyExisting == 1 ? 'E' : 'e',vaultName,argv[2]);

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
        }else if(bt_strcmp(argv[1],"remove") == 0){
            // cshield remove <vault name> : vérifie le mot de passe (en mémoire), demande confirmation, puis écrase et supprime le vault
            if(argc != 3 || argv[2][0] == '\0'){
                print_WRN("Vault name missing, usage : cshield remove <vault name>");
                return 1;
            }
            if(argv[2][0] == '.' || bt_strpbrk(argv[2],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid vault name '%s'",argv[2]);
                return 1;
            }

            state = vaultAreadyCreated(argv[2],NULL);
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

            char* vaultPath = NULL;
            if(getVaultPathFromName(&vaultPath,argv[2])){
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }

            // 2. Mot de passe du vault
            char* vaultPWD = NULL;
            bt_printPromptPassword(argv[2],NULL,"Master password");
            state = bt_fgetss(&vaultPWD);
            if(state == 1){
                print_ERR(ERR_SYSTEM_MSG);
                free(vaultPath);
                return 1;
            }else if(state != 0){
                if(state == 3){
                    print_INF("Action canceled");
                }else{
                    print_WRN("The entered password is empty");
                }
                free(vaultPath);
                return 1;
            }

            // 3. Vérification du mot de passe EN MÉMOIRE : rien n'est jamais écrit en clair sur le disque
            uint8_t* vault_Encrypted_b = NULL;
            size_t vault_Encrypted_b_size = 0;

            uint8_t* vault_Decrypted_b = NULL;
            size_t vault_Decrypted_b_size = 0;

            state = readVault(&vault_Encrypted_b,&vault_Encrypted_b_size,vaultPath);
            if(state){
                if(state == 2){
                    print_ERR("Vault size >= 64 MB");
                }else{
                    print_ERR(ERR_SYSTEM_MSG);
                }
                nukeString(vaultPWD,bt_strlen(vaultPWD));
                free(vaultPWD);
                uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
                free(vault_Encrypted_b);
                free(vaultPath);
                return 1;
            }

            state = AES_GCM_Decrypt(&vault_Decrypted_b,&vault_Decrypted_b_size,vault_Encrypted_b,vault_Encrypted_b_size,vaultPWD);
            nukeString(vaultPWD,bt_strlen(vaultPWD));
            free(vaultPWD);
            uint8_tToZero(vault_Encrypted_b,vault_Encrypted_b_size);
            free(vault_Encrypted_b);
            if(vault_Decrypted_b != NULL){
                uint8_tToZero(vault_Decrypted_b,vault_Decrypted_b_size + 1);   // +1 : AES_GCM_Decrypt ajoute un '\0'
                free(vault_Decrypted_b);
            }
            if(AES_GCM_Decrypt_returnCodeHandler(state)){
                if(state == AES_ERR_MDP){
                    bt_logAction('@',argv[2],1);
                }
                free(vaultPath);
                return 1;
            }

            // 4. Confirmation
            print_WRN("The vault '%s' will be safe-erased, NO RECOVERY POSSIBLE",argv[2]);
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

            // 5. Vault par défaut : on demande le nouveau AVANT d'effacer, mais on ne l'applique qu'APRÈS un effacement réussi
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
                    state = vaultAreadyCreated(newDefaultVault,NULL);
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

            // 6. Effacement
            state = eraseVault(vaultPath);
            free(vaultPath);
            if(state == 1){
                print_ERR("The vault '%s' could not be erased",argv[2]);
                free(newDefaultVault);
                return 1;
            }else if(state == 2){
                print_WRN("The vault '%s' was deleted but could not be overwritten first",argv[2]);
            }
            bt_logVaultAction('x',argv[2],NULL);
            print_SUC("The vault '%s' has been successfully safe-erased",argv[2]);

            // 7. Mise à jour de default_vault, seulement maintenant que le vault n'existe plus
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
        }else if(bt_strcmp(argv[1],"rename") == 0){
            // cshield rename <old name> <new name> : renomme le fichier du vault, puis met à jour default_vault si besoin
            if(argc != 4 || argv[2][0] == '\0' || argv[3][0] == '\0'){
                print_WRN("Invalid parameters, usage : cshield rename <old name> <new name>");
                return 1;
            }
            if(argv[2][0] == '.' || bt_strpbrk(argv[2],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid old vault name '%s'",argv[2]);
                return 1;
            }
            if(argv[3][0] == '.' || argv[3][0] == '-' || bt_strpbrk(argv[3],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid new vault name '%s'",argv[3]);
                return 1;
            }

            state = vaultAreadyCreated(argv[2],NULL);
            if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }else if(state == 0){
                print_WRN("No vault named '%s'",argv[2]);
                return 1;
            }

            state = vaultAreadyCreated(argv[3],NULL);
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
            bt_logVaultAction('r',argv[2],argv[3]);
            print_SUC("The vault '%s' has been successfully renamed to '%s'",argv[2],argv[3]);

            // Seulement maintenant que le fichier est renommé : sinon la conf pointerait vers un vault absent
            if(isDefault){
                if(setDefaultVault(argv[3])){
                    print_ERR("Impossible to change 'default_vault' in conf.json");
                    return 1;
                }
                print_INF("'%s' is now your default vault",argv[3]);
            }

        }else if(bt_strcmp(argv[1],"copy") == 0){
            // cshield copy <vault name> <new vault name> : copie le fichier chiffré tel quel (même mot de passe)
            if(argc != 4 || argv[2][0] == '\0' || argv[3][0] == '\0'){
                print_WRN("Wrong parameters, usage : cshield copy <vault name> <new vault name>");
                return 1;
            }
            // Avant les tests d'existence : un nom comme "../x" n'est jamais trouvé dans le dossier des vaults
            if(argv[2][0] == '.' || bt_strpbrk(argv[2],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid vault name '%s'",argv[2]);
                return 1;
            }
            if(argv[3][0] == '.' || argv[3][0] == '-' || bt_strpbrk(argv[3],"/\\:*?\"<>|") != -1){
                print_WRN("Invalid new vault name '%s'",argv[3]);
                return 1;
            }

            state = vaultAreadyCreated(argv[2],NULL);
            if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                return 1;
            }else if(state == 0){
                print_WRN("No vault named '%s'",argv[2]);
                return 1;
            }

            state = vaultAreadyCreated(argv[3],NULL);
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

            bt_logVaultAction('c',argv[2],argv[3]);
            print_SUC("The vault '%s' has been successfully copied to '%s'",argv[2],argv[3]);
        }else if(bt_strcmp(argv[1],"config") == 0){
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
                state = isValidePaht(pathsToCheck[i]);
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
            if(isValideFolder(conf.vaults_dir_path)){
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
                state = vaultAreadyCreated(conf.default_vault,conf.vaults_dir_path);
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

            if(isValideFile(conf.log_action_path)){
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
        }else if(bt_strcmp(argv[1],"log") == 0){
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
            
        }
        break;
    }
    case inf:{
        if(isOneOfThemEqual(argv[1],3,"--info","-i","-I")){
            if(bt_printInfo()){
                return 1;
            }
        }else if(isOneOfThemEqual(argv[1],3,"--help","-h","-H")){
            if(bt_printHelpGeneral()){
                return 1;
            }
        }else if(isOneOfThemEqual(argv[1],3,"--version","-v","-V")){
            if(bt_printVersion()){
                return 1;
            }
        }
        break;
    }

    default:
        break;
    }

    return 0;
}

static int fillUpEntryFromARGV(CShieldParams* e,char* argv[],int argc,methode m){
    int state = 0;

    int paramVAULT = 0;
    int paramAPP = 0;
    int paramID = 0;
    int paramNOTE = 0;
    int paramTAGS = 0;
    size_t numOfTags = 0;
    char** tags = NULL;

    int paramNewApp = 0;
    int paramNewID = 0;
    int paramNewPwd = 0;

    int paramSEARCH = 0;
    int paramSHOW = 0;
    size_t numOfSearchedWord = 0;
    char** searchedWords = NULL;

    int paramHISTORY = 0;

    *e = (CShieldParams){0};

    if(m == gen){
        GenParameter genParam;
        state = getGenParam(&genParam);
        if(state == 1){
            print_ERR(ERR_SYSTEM_MSG);
            return 1;
        }
        int len=genParam.lenght,up=genParam.uppercase,low=genParam.lowercase,dig=genParam.digits,sym=genParam.symbols;
        int lenP=0,upP=0,lowP=0,digP=0,symP=0;
        for(int i=2;i<argc;i++){
            if(isOneOfThemEqual(argv[i],2,"--length","-len")){
                if(lenP == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    return 1;
                }
                lenP = 1;
                if(i+1 >= argc){
                    print_WRN("Length value missing after '%s' flag",argv[i]);
                    return 1;
                }
                if(argv[i+1][0] == '-'){
                    print_WRN("Must enter a valid number after '%s' flag",argv[i]);
                    return 1;
                }
                int lengthARGV;
                state = bt_strtoi(argv[i+1],&lengthARGV);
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
                len = lengthARGV;
                i++;
            }else if(isOneOfThemEqual(argv[i],2,"--uppercase","-up")){
                if(upP == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    return 1;
                }
                upP = 1; 
                if(up == 1){
                    up = 0;
                }else{
                    up = 1;
                }
            }else if(isOneOfThemEqual(argv[i],2,"--lowercase","-low")){
                if(lowP == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    return 1;
                }
                lowP = 1; 
                if(low == 1){
                    low = 0;
                }else{
                    low = 1;
                }
            }else if(isOneOfThemEqual(argv[i],2,"--digits","-dig")){
                if(digP == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    return 1;
                }
                digP = 1; 
                if(dig == 1){
                    dig = 0;
                }else{
                    dig = 1;
                }
            }else if(isOneOfThemEqual(argv[i],2,"--symbols","-sym")){
                if(symP == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    return 1;
                }
                symP = 1; 
                if(sym == 1){
                    sym = 0;
                }else{
                    sym = 1;
                }
            }else{
                print_WRN("Flag '%s' unknown or useless while generating a password",argv[i]);
                return 1;
            }
        }

        if(!up && !low && !dig && !sym){
            print_WRN("No character set enabled, nothing to generate");
            return 1;
        }

        e->genParam.lenght = len;
        e->genParam.uppercase = up;
        e->genParam.lowercase = low;
        e->genParam.digits = dig;
        e->genParam.symbols = sym;
        return 0;
    }

    for(int i=2;i<argc;i++){
        if(isOneOfThemEqual(argv[i],2,"--vault","-vlt")){
            if(i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0' ){
                print_WRN("Vault name missing after vault flag");
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            if(paramVAULT == 1){
                // Param deja entrée
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags); 
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramVAULT = 1;
            state = vaultAreadyCreated(argv[i+1],NULL);
            if(state == 0){
                print_WRN("Vault '%s' does not exist",argv[i+1]);
                bt_deepFree(numOfTags, (void**)tags); 
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }else if(state == -1){
                print_ERR(ERR_SYSTEM_MSG);
                bt_deepFree(numOfTags, (void**)tags); 
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            // Copie : e->vault est toujours alloué (comme le vault par défaut), donc toujours à libérer
            if(bt_strcpy(&e->vault,argv[i+1])){
                LOG_ERROR("Error while copying a string (bt_strcpy)");
                print_ERR(ERR_SYSTEM_MSG);
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--app","-a")){
            if(i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0' ){
                if(m == shw){
                    // 'shw --app' sans nom = liste des apps (comme 'shw' seul) : e->app reste NULL
                    continue;
                }
                // Il manque l'app dans la commande
                print_WRN("App name missing after app flag");
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            if(paramAPP == 1){
                // Param deja entrée
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags); 
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramAPP = 1;
            e->app = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--id","-i")){
            if(m == mdf){
                if(paramNewApp == 1){
                    print_WRN("The parameter '--id' is useless when changing the name of an app");
                    if(i+1 < argc && !isFlag(argv[i+1])){
                        i++;
                    }
                    continue;
                }
            }
            if(i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0' ){
                // Il manque l'id dans la commande
                print_WRN("ID name missing after ID flag");
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            if(paramID == 1){
                // Param deja entrée
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramID = 1;
            e->id = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],2,"--note","-n")){
            if(m == dlt){
                print_WRN("The parameter '--note' is useless for the dlt method");
                if(i+1 < argc && !isFlag(argv[i+1])){
                    i++;
                }
                continue;
            }else if(m == mdf){
                if(paramNewApp == 1){
                    print_WRN("The parameter '--note' is useless while changing the name of an app");
                    if(i+1 < argc && !isFlag(argv[i+1])){
                        i++;
                    }
                    continue;
                }if(paramNewID == 1){
                    print_WRN("The parameter '--note' is useless while changing the name of an ID");
                    if(i+1 < argc && !isFlag(argv[i+1])){
                        i++;
                    }
                    continue;
                }
            }else if(m == shw){
                print_WRN("The parameter '--note' is useless while exposing an entry");
                if(i+1 < argc && !isFlag(argv[i+1])){
                    i++;
                }
                continue;
            }
            if(i+1 >= argc){
                // Il manque la note dans la commande
                print_WRN("Note missing after '--note' flag");
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
            if(isFlag(argv[i+1])){
                print_WRN("Note missing after '--note' flag");
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
            if(paramNOTE == 1){
                // Param deja entrée
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
            paramNOTE = 1;
            e->note = argv[i+1];
            i++;
        }else if(isOneOfThemEqual(argv[i],6,"--tags","-t","--add-tags","-at","--remove-tags","-rt")){
            if(m == dlt){
                print_WRN("The parameter '--tags' is useless for the dlt method");
                for(int j=i+1;j<argc;j++){
                    if((argv[j])[0] == '-'){
                        break;
                    }
                    i ++;
                }
                continue;
            }else if(m == mdf){
                if(paramNewApp == 1){
                    print_WRN("The parameter '--tags' is useless while changing the name of an app");
                }
                if(paramNewID == 1){
                    print_WRN("The parameter '--tags' is useless while changing the name of an ID");
                }
                if(paramNewApp == 1 || paramNewID == 1){
                    for(int j=i+1;j<argc;j++){
                        if((argv[j])[0] == '-'){
                            break;
                        }
                        i ++;
                    }
                    continue;
                }
                if(isOneOfThemEqual(argv[i],2,"--add-tags","-at")){
                    if(paramTAGS != 0){
                        print_WRN("Multiple tag flags used, only one method allowed");
                        bt_deepFree(numOfTags, (void**)tags);
                        free(e->vault);
                        return 1;
                    }
                    paramTAGS = 2;
                    e->tagsMethode = paramTAGS;
                }else if(isOneOfThemEqual(argv[i],2,"--remove-tags","-rt")){
                    if(paramTAGS != 0){
                        print_WRN("Multiple tag flags used, only one method allowed");
                        bt_deepFree(numOfTags, (void**)tags);
                        free(e->vault);
                        return 1;
                    }
                    paramTAGS = 3;
                    e->tagsMethode = paramTAGS;
                }else{
                    if(paramTAGS != 0){
                        print_WRN("Multiple tag flags used, only one method allowed");
                        bt_deepFree(numOfTags, (void**)tags);
                        free(e->vault);
                        return 1;
                    }
                    paramTAGS = 1;
                    e->tagsMethode = paramTAGS;
                }
            }else if(m == crt){
                if(isOneOfThemEqual(argv[i],4,"--add-tags","-at","--remove-tags","-rt")){
                    print_WRN("Tag modification flags do not apply to the create method");
                    for(int j=i+1;j<argc;j++){
                        if((argv[j])[0] == '-'){
                            break;
                        }
                        i ++;
                    }
                    continue;
                }
                if(paramTAGS == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                paramTAGS = 1;
            }else if(m == shw){
                if(isOneOfThemEqual(argv[i],4,"--add-tags","-at","--remove-tags","-rt")){
                    print_WRN("Tag modification flags do not apply to the show method");
                    for(int j=i+1;j<argc;j++){
                        if((argv[j])[0] == '-'){
                            break;
                        }
                        i ++;
                    }
                    continue;
                }
                if(paramTAGS == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    free(e->vault);
                    return 1;
                }
                if(paramHISTORY == 1){
                    print_WRN("The parameter '--tags' is useless while displaying the password history");
                }
                paramTAGS = 1;
            }
            // Calcule du nombre de tag + opeLogique si methode shw
            char opeLogique = '&';
            int containOperator = 0;
            for(int j=i+1;j<argc;j++){
                if((argv[j])[0] == '-'){
                    if(isOneOfThemEqual(argv[j],2,"--and","--or")){
                        if(m != shw){
                            print_WRN("Flags '--and' or '--or' are only valid for the show method");
                            bt_deepFree(numOfTags, (void**)tags);
                            bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                            free(e->vault);
                            return 1;
                        }else{
                            if(bt_strcmp(argv[j],"--and") == 0){
                                if(!containOperator){
                                    containOperator = 1;
                                    numOfTags ++;
                                    continue;
                                }else{
                                    print_WRN("Only one operator is allowed inside --tags flag");
                                    bt_deepFree(numOfTags, (void**)tags);
                                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                                    free(e->vault);
                                    return 1;
                                }
                            }else if(bt_strcmp(argv[j],"--or") == 0){
                                if(!containOperator){
                                    opeLogique = '|';
                                    containOperator = 1;
                                    numOfTags ++;
                                    continue;
                                }else{
                                    print_WRN("Only one operator is allowed inside --tags flag");
                                    bt_deepFree(numOfTags, (void**)tags);
                                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                                    free(e->vault);
                                    return 1;
                                }
                            }
                        }
                    }
                    break;
                }
                numOfTags ++;
            }
            if(numOfTags-containOperator == 0){
                print_WRN("No tag provided after tags flag");
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            char** tmp = realloc(tags,(numOfTags-containOperator) * sizeof(char*));
            if(tmp == NULL){
                print_ERR("Error while allocating tags memory");
                bt_deepFree(numOfTags-containOperator, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            tags = tmp;
            for(size_t j=0;j<numOfTags-containOperator;j++){
                tags[j] = NULL;
            }
            // Allocation de tout les tags
            size_t indexTags = 0;
            for(size_t j=0;j<numOfTags;j++){
                if(argv[i+1+j][0] == '\0'){
                    print_WRN("Empty tag");
                    bt_deepFree(numOfTags-containOperator, (void**)tags);
                    bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                    free(e->vault);
                    return 1;
                }
                if(isOneOfThemEqual(argv[i+1+j],2,"--and","--or")){
                    continue;
                }else{
                    if(isTagAlreadyHere(tags,indexTags,argv[i+1+j])){
                        print_WRN("Duplicated tag ('%s')",argv[i+1+j]);
                        bt_deepFree(numOfTags-containOperator, (void**)tags);
                        bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                        free(e->vault);
                        return 1;
                    }
                
                    state = bt_strcpy(&tags[indexTags], argv[i+1+j]);
                    if(state == 1){
                        print_ERR("Error while allocating a tag memory");
                        bt_deepFree(numOfTags-containOperator, (void**)tags);
                        bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                        free(e->vault);
                        return 1;
                    }
                    indexTags ++;
                }
            }

            i += numOfTags;
            numOfTags -= containOperator;
            e->OpeLogTAGS = opeLogique;
            e->nbOfTags = numOfTags;
            e->tags = tags;
        }else if(isOneOfThemEqual(argv[i],2,"--search","-se")){
            // Calculer le nombre de word + opé potentiel
            numOfSearchedWord = 0;
            char opeLogique = '&';
            int containOperator = 0;
            for(int j=i+1;j<argc;j++){
                if((argv[j])[0] == '-'){
                    if(bt_strcmp(argv[j],"--and") == 0){
                        if(!containOperator){
                            containOperator = 1;
                            numOfSearchedWord ++;
                            continue;
                        }else{
                            print_WRN("Only one operator is allowed inside --search flag");
                            bt_deepFree(numOfTags, (void**)tags);
                            bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                            free(e->vault);
                            return 1;
                        }
                    }else if(bt_strcmp(argv[j],"--or") == 0){
                        if(!containOperator){
                            opeLogique = '|';
                            containOperator = 1;
                            numOfSearchedWord ++;
                            continue;
                        }else{
                            print_WRN("Only one operator is allowed inside --search flag");
                            bt_deepFree(numOfTags, (void**)tags);
                            bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                            free(e->vault);
                            return 1;
                        }
                    }
                    break;
                }
                numOfSearchedWord ++;
            }
            if(m == crt){
                print_WRN("The parameter '--search' is useless while creating an entry");
                i+= numOfSearchedWord;
                continue;
            }else if(m == mdf){
                print_WRN("The parameter '--search' is useless while modifying an entry");
                i+= numOfSearchedWord;
                continue;
            }else if(m == dlt){
                print_WRN("The parameter '--search' is useless while deleting an entry");
                i+= numOfSearchedWord;
                continue;
            }
            if(paramSEARCH == 1){
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramSEARCH = 1;

            if(numOfSearchedWord-containOperator == 0){
                print_WRN("No word provided after search flag");
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
            char** tmp = realloc(searchedWords,(numOfSearchedWord-containOperator) * sizeof(char*));
            if(tmp == NULL){
                print_ERR("Error while allocating words memory");
                bt_deepFree(numOfSearchedWord, (void**)searchedWords);
                bt_deepFree(numOfTags,(void**)tags);
                free(e->vault);
                return 1;
            }
            searchedWords = tmp;
            for(size_t j=0;j<numOfSearchedWord-containOperator;j++){
                searchedWords[j] = NULL;
            }
            size_t indexSearchedWord = 0;
            for(size_t j=0;j<numOfSearchedWord;j++){
                if(isOneOfThemEqual(argv[i+1+j],2,"--and","--or")){
                    continue;
                }else{
                    state = bt_strcpy(&searchedWords[indexSearchedWord], argv[i+1+j]);
                    if(state == 1){
                        print_ERR("Error while allocating a words memory");
                        bt_deepFree(numOfSearchedWord-containOperator, (void**)searchedWords);
                        bt_deepFree(numOfTags,(void**)tags);
                        free(e->vault);
                        return 1;
                    }
                    indexSearchedWord++;
                }

            }

            i += numOfSearchedWord;
            e->OpeLogWORD = opeLogique;
            e->nbOfSearchedWord = numOfSearchedWord-containOperator;
            e->searchedWords = searchedWords;
        }else if(isOneOfThemEqual(argv[i],2,"--show","-sh")){
            if(m == crt){
                print_WRN("The parameter '--show' is useless while creating an entry");
                continue;
            }else if(m == mdf){
                print_WRN("The parameter '--show' is useless while modifying an entry");
                continue;
            }else if(m == dlt){
                print_WRN("The parameter '--show' is useless while deleting an entry");
                continue;
            }
            if(paramSHOW == 1){
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramSHOW = 1;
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
                }if(paramNewID == 1){
                    print_WRN("The parameter '--password' is useless while changing the name of an ID");
                }
            }

            if(paramNewPwd == 1){
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
            if(i+1 < argc){
                if(argv[i+1][0] != '-'){
                    print_WRN("No password goes through parameters, secure input done later");
                    i++;
                }
            }
            paramNewPwd = 1;
            e->newPassword = 1;
            continue;
        }else if(isOneOfThemEqual(argv[i],2,"--history","-h")){
            if(m != shw){
                print_WRN("Flag '--history' is useless outside the shw method");
                continue;
            }
            if(paramHISTORY == 1){
                // Param deja entrée
                print_WRN("Parameter '%s' already used",argv[i]);
                bt_deepFree(numOfTags, (void**)tags); 
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            paramHISTORY = 1;
            if(paramNOTE == 1 || paramTAGS == 1){
                print_WRN("Parameters other than '--app' and '--id' are useless with the flag '--history'");
            }
            e->history = 1;
        }else if(m == mdf){
            if(isOneOfThemEqual(argv[i],2,"--new-app","-na")){
                if(i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0'){
                    // Il manque le nom de la nouvelle app
                    print_WRN("App name missing after new app name flag");
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                if(paramNewID == 1){
                    print_WRN("Parameter conflict, '--new-id' already typed");
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                if(paramNewApp == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                paramNewApp = 1;
                if(paramID == 1 || paramNOTE == 1 || paramTAGS != 0 || paramNewPwd == 1){
                    print_WRN("All parameters other than '--app' and '--new-app' are useless while changing the name of an app");
                }
                e->newAppName = argv[i+1];
                i++;
            }else if(isOneOfThemEqual(argv[i],2,"--new-id","-ni")){
                if(i+1 >= argc || argv[i+1][0] == '-' || argv[i+1][0] == '\0'){
                    // Il manque le nouvel ID dans la commande
                    print_WRN("ID missing after new ID name flag");
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                if(paramNewApp == 1){
                    print_WRN("Parameter conflict, '--new-app' already typed");
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                if(paramNewID == 1){
                    print_WRN("Parameter '%s' already used",argv[i]);
                    bt_deepFree(numOfTags, (void**)tags);
                    free(e->vault);
                    return 1;
                }
                paramNewID = 1;
                if(paramNOTE == 1 || paramTAGS != 0 || paramNewApp == 1 || paramNewPwd == 1){
                    print_WRN("All parameters other than '--app', '--id' and '--new-id' are useless while changing the ID of an entry");
                }
                e->newIDName = argv[i+1];
                i++;
            }else{
                // Commande non reconnue
                print_WRN("Argument '%s' does not exist for the command '%s'",argv[i],argv[1]);
                bt_deepFree(numOfTags, (void**)tags);
                free(e->vault);
                return 1;
            }
        }else{
            // Commande non reconnue
            print_WRN("Argument '%s' does not exist for the command '%s'",argv[i],argv[1]);
            bt_deepFree(numOfTags, (void**)tags);
            bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
            free(e->vault);
            return 1;
        }
    }

    // Vérification du vault
    if(paramVAULT == 0){
        char* buffer_vault = NULL;
        if(getDefaultVault(&buffer_vault)){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }
        if(bt_strcmp(buffer_vault,"\0") == 0){
            print_INF("No default vault set, use '--vault'");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(buffer_vault);
            free(e->vault);
            return 1;
        }
        state = vaultAreadyCreated(buffer_vault,NULL);
        if(state == -1){
            print_ERR(ERR_SYSTEM_MSG);
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(buffer_vault);
            free(e->vault);
            return 1;
        }else if(state == 0){
            print_WRN("Default vault '%s' (default_vault in conf.json) does not exist",buffer_vault);
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(buffer_vault);
            free(e->vault);
            return 1;
        }
        e->vault = buffer_vault;
    }
    

    // Vérification selon le type de methode
    if(m == crt){
        if(paramAPP == 0 && paramID == 0){
            print_WRN("--app and --id parameters missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }else if(paramAPP == 0){
            print_WRN("--app parameter missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }else if(paramID == 0){
            print_WRN("--id parameter missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }
    }if(m == dlt){
        if(paramAPP == 0){
            print_WRN("--app parameter missing");
            free(e->vault);
            return 1;
        }
    }if(m == mdf){
        if(paramAPP == 0){
            print_WRN("--app parameter missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }
        if(paramNewID == 1 && paramID == 0){
            print_WRN("--id parameter missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }
        if(paramNewApp == 0 && paramNewID == 0 && paramID == 0){
            print_WRN("--id parameter missing");
            bt_deepFree(e->nbOfTags,(void**)tags);
            free(e->vault);
            return 1;
        }
        if(paramNewApp == 0 && paramNewID == 0 && paramNOTE == 0 && paramTAGS == 0 && paramNewPwd == 0){
            print_WRN("Nothing to modify, use '--note', '--tags', '--add-tags', '--remove-tags', '--password', '--new-app' or '--new-id'");
            free(e->vault);
            return 1;
        }

        if(paramNewApp == 1){
            e->id = NULL;
            e->note = NULL;
            bt_deepFree(e->nbOfTags,(void**)tags);
            e->tags = NULL;
            e->nbOfTags = 0;
            e->newPassword = 0;
            e->tagsMethode = 0;
        }else if(paramNewID == 1){
            e->note = NULL;
            bt_deepFree(e->nbOfTags,(void**)tags);
            e->tags = NULL;
            e->nbOfTags = 0;
            e->newPassword = 0;
            e->tagsMethode = 0;
        }
    }if(m == shw){
        if(paramHISTORY == 1){
            if(paramAPP == 0){
                print_WRN("--app parameter missing");
                bt_deepFree(e->nbOfTags,(void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }else if(paramID == 0){
                print_WRN("--id parameter missing");
                bt_deepFree(e->nbOfTags,(void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            if(paramSEARCH == 1){
                print_WRN("The parameter '--search' is useless while displaying the password history");
            }
        }else{
            if(paramTAGS == 1 && paramSEARCH == 1){
                print_WRN("Parameter conflict, '--search' and '--tags' can't be used together");
                bt_deepFree(e->nbOfTags,(void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
            if((paramTAGS == 1 || paramSEARCH == 1) && (paramAPP == 1 || paramID == 1)){
                print_WRN("'--app' and '--id' can't be used with '--tags' or '--search'");
                bt_deepFree(e->nbOfTags,(void**)tags);
                bt_deepFree(e->nbOfSearchedWord,(void**)searchedWords);
                free(e->vault);
                return 1;
            }
        }
    }

    return 0;
}

static int witchBox(CShieldParams p){    
    if(p.history == 1){
        return 7;
    }else if(p.tags != NULL){
        return 3;
    }else if(p.searchedWords != NULL){
        return 4;
    }else if(p.app != NULL && p.id != NULL){
        return 1;
    }else if(p.app != NULL && p.id == NULL){
        return 2;
    }else if(p.app == NULL && p.id == NULL){
        return 6;
    }
    return 0;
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
    return isOneOfThemEqual(str,28,"--app","-a","--id","-i","--note","-n","--tags","-t",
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
        int etat = _mkdir(folder);
    #else
        int etat = mkdir(folder, 0700);
    #endif
    if(etat != 0 && errno != EEXIST){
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
    if(etat == 0){
        print_SUC("Folder '%s' created",folder);
    }

    if(finalPath != NULL){
        *finalPath = folder;
    }else{
        free(folder);
    }
    return 0;
}

static int setUp(){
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

    char conf_json[] = "{\"version\":0.1,\"default_vault\":\"\",\"vaults_dir_path\":\"\",\"log_action\":false,\"log_action_path\":\"\",\"pbkdf2_iterations\":600000,\"fancy\":true,\"generator\":{\"length\":20,\"uppercase\":true,\"lowercase\":true,\"digits\":true,\"symbols\":true}}";   // tableau (initCson écrit dedans), taille calculée par le compilateur
    JsonValue conf_v = initCson(conf_json);
    if(conf_v.type == JSON_ERROR){
        LOG_ERROR("Something went wrong during the initialisation of a JsonValue");
        free(vaultPath);
        free(logPath);
        return 1;
    }

    if(bt_strcat(&logPath,"/action.log")){
        LOG_ERROR("Something went wrong during the concatenation of a string (log action)");
        freeValue(conf_v);
        free(vaultPath);
        free(logPath);
        return 1;
    }

    // Les chaînes "" d'origine sont libérées puis remplacées : conf_v devient propriétaire
    // de vaultPath et logPath, ils seront libérés par freeValue(conf_v)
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
        freeValue(conf_v);
        return 1;
    }
    FILE* conf_f = fopen(path_confJson,"wx");
    if(conf_f == NULL){
        LOG_ERROR("Impossible to create conf.json (fopen)");
        free(path_confJson);
        freeValue(conf_v);
        return 1;
    }
    if(fprintfValue(conf_f,conf_v)){
        LOG_ERROR("Something went wrong while writing inside conf.json");
        fclose(conf_f);
        free(path_confJson);
        freeValue(conf_v);
        return 1;
    }
    #ifdef _WIN32
        bt_cp1252ToUtf8(&path_confJson,path_confJson);  // le fichier est déjà ouvert : seulement pour l'affichage
    #endif
    print_SUC("JSON config (%s) successfully created",path_confJson);

    fclose(conf_f);
    free(path_confJson);
    freeValue(conf_v);
    return 0;
}
