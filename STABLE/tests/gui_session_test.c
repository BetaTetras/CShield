// Tests de src/GUI/gui_session.c (la couche sans affichage du GUI).
// Lancés par tests/gui_session_test.sh : l'exécutable est placé dans un dossier temporaire,
// car CShield range conf.json, vaults/ et log/ à côté de l'exécutable.
// Laisse derrière lui le vault "interop" (une entrée Interop / moi, mot de passe "secret-interop")
// pour que le script vérifie que la CLI le relit.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
    #include <direct.h>
#endif

#include "gui_session.h"
#include "bt_api.h"
#include "bt_utils.h"
#include "bt_log.h"

#define ITERATIONS 100000           // minimum accepté par conf.json : les tests restent rapides

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg) do{ \
    checks++; \
    if(!(cond)){ \
        failures++; \
        printf("  ÉCHEC ligne %d : %s\n", __LINE__, msg); \
    } \
}while(0)

static const char* PWD = "Motdepasse123!";

// Ajoute une entrée app/id (mot de passe pwd, note, un tag) dans le vault ouvert
static int addSimpleEntry(CsSession* s,const char* app,const char* id,const char* pwd,const char* note,const char* tag){
    char* tags[1] = {(char*)tag};
    char* pwdCopy = NULL;
    bt_strcpy(&pwdCopy,pwd);
    CShieldParams p = {0};
    p.app = (char*)app;
    p.id = (char*)id;
    p.pwd = pwdCopy;
    p.note = (char*)note;
    if(tag != NULL){
        p.tags.items = tags;
        p.tags.count = 1;
    }
    int state = addEntry(cs_sessionRoot(s),&p);
    nukeString(pwdCopy,bt_strlen(pwdCopy));
    free(pwdCopy);
    return state;
}

// Lit app/id avec son mot de passe. 0 si trouvée (libérer e avec bt_freeCShieldEntry)
static int readEntry(CsSession* s,const char* app,const char* id,CShieldEntry* e){
    memset(e,0,sizeof(*e));
    CShieldParams p = {0};
    p.app = (char*)app;
    p.id = (char*)id;
    p.show = 1;
    return getSingleEntry(cs_sessionRoot(s),e,&p);
}

static void testSetup(void){
    printf("Premier lancement\n");
    CHECK(cs_setupIfNeeded() == 0, "cs_setupIfNeeded crée la configuration");
    char* confPath = NULL;
    CHECK(getConfPath(&confPath) == 0 && isFileOpenable(confPath), "conf.json existe");
    free(confPath);
    CHECK(cs_setupIfNeeded() == 0, "un deuxième appel ne fait rien");
    CHECK(isConfReadable() == 0, "conf.json se lit");
}

static void testCreate(void){
    printf("Création de vault\n");
    CHECK(cs_vaultCreate("perso",PWD,ITERATIONS) == CS_OK, "création de 'perso'");
    CHECK(cs_vaultCreate("perso",PWD,ITERATIONS) == CS_ERR_EXISTS, "'perso' existe déjà");
    CHECK(cs_vaultCreate("a/b",PWD,ITERATIONS) == CS_ERR_INVALID_NAME, "nom avec '/' refusé");
    CHECK(cs_vaultCreate("-x",PWD,ITERATIONS) == CS_ERR_INVALID_NAME, "nom commençant par '-' refusé");
    CHECK(cs_vaultCreate("vide","",ITERATIONS) == CS_ERR_EMPTY_PASSWORD, "mot de passe vide refusé");
    CHECK(vaultAlreadyCreated("vide",NULL) == 0, "aucun fichier laissé pour 'vide'");
}

static void testOpen(void){
    printf("Ouverture\n");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("absent",PWD,&s) == CS_ERR_NOT_FOUND && s == NULL, "vault absent");
    CHECK(cs_sessionOpen("perso","mauvais",&s) == CS_ERR_BAD_PASSWORD && s == NULL, "mauvais mot de passe");
    CHECK(cs_sessionOpen("perso","",&s) == CS_ERR_EMPTY_PASSWORD && s == NULL, "mot de passe vide");
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK && s != NULL, "bon mot de passe");
    CHECK(cs_sessionCheckPassword(s,PWD) == 1, "cs_sessionCheckPassword : bon");
    CHECK(cs_sessionCheckPassword(s,"Motdepasse123") == 0, "cs_sessionCheckPassword : préfixe refusé");
    CHECK(cs_sessionCheckPassword(s,"Motdepasse123!!") == 0, "cs_sessionCheckPassword : plus long refusé");
    CHECK(strcmp(cs_sessionVault(s),"perso") == 0, "nom du vault");
    cs_sessionClose(s);
}

static void testSaveAndReopen(void){
    printf("Ajout, sauvegarde et relecture\n");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK, "ouverture");
    CHECK(addSimpleEntry(s,"Google","perso","secret1","note \"1\"","mail") == 0, "addEntry");
    CHECK(addSimpleEntry(s,"Gé\"o\\gle","mo\"i","secret2",NULL,"été") == 0, "addEntry avec caractères spéciaux");
    CHECK(cs_sessionSave(s,ITERATIONS) == CS_OK, "sauvegarde");
    cs_sessionClose(s);

    s = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK, "réouverture");
    CShieldEntry e;
    CHECK(readEntry(s,"Google","perso",&e) == 0, "entrée relue");
    CHECK(e.pwd != NULL && strcmp(e.pwd,"secret1") == 0, "mot de passe relu");
    CHECK(e.note != NULL && strcmp(e.note,"note \"1\"") == 0, "note relue");
    CHECK(e.nbOfTags == 1 && strcmp(e.tags[0],"mail") == 0, "tag relu");
    bt_freeCShieldEntry(&e);
    CHECK(readEntry(s,"Gé\"o\\gle","mo\"i",&e) == 0 && e.pwd != NULL && strcmp(e.pwd,"secret2") == 0, "caractères spéciaux relus");
    bt_freeCShieldEntry(&e);
    cs_sessionClose(s);
}

static void testRollback(void){
    printf("Retour en arrière après une modification en partie faite\n");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK, "ouverture");
    CHECK(cs_sessionSnapshot(s) == CS_OK, "snapshot");

    // modEntry change d'abord la note, puis échoue sur le tag déjà présent (retour 7)
    char* tags[1] = {"mail"};
    CShieldParams p = {0};
    p.app = "Google";
    p.id = "perso";
    p.note = "note modifiée";
    p.tags.items = tags;
    p.tags.count = 1;
    p.tagsMethod = TAGS_ADD;
    size_t badTag = (size_t)-1;
    CHECK(modEntry(cs_sessionRoot(s),&p,&badTag) == API_TAG_ALREADY_HERE && badTag == 0, "modEntry renvoie 7");

    CShieldEntry e;
    CHECK(readEntry(s,"Google","perso",&e) == 0 && strcmp(e.note,"note modifiée") == 0, "la note a bien été changée avant l'échec");
    bt_freeCShieldEntry(&e);

    CHECK(cs_sessionRollback(s) == CS_OK, "rollback");
    CHECK(readEntry(s,"Google","perso",&e) == 0 && strcmp(e.note,"note \"1\"") == 0, "note d'origine après le rollback");
    bt_freeCShieldEntry(&e);
    CHECK(cs_sessionRollback(s) == CS_ERR_SYSTEM, "pas de deuxième rollback sans snapshot");
    cs_sessionClose(s);
}

static void testConflict(void){
    printf("Vault modifié par ailleurs pendant la session\n");
    CsSession* a = NULL;
    CsSession* b = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&a) == CS_OK, "ouverture A");
    CHECK(cs_sessionOpen("perso",PWD,&b) == CS_OK, "ouverture B");
    CHECK(addSimpleEntry(b,"Steam","main","s3",NULL,NULL) == 0, "B ajoute une entrée");
    CHECK(cs_sessionSave(b,ITERATIONS) == CS_OK, "B sauvegarde");
    CHECK(addSimpleEntry(a,"Discord","main","s4",NULL,NULL) == 0, "A ajoute une entrée");
    CHECK(cs_sessionSave(a,ITERATIONS) == CS_ERR_CONFLICT, "A ne peut pas écraser le travail de B");
    CHECK(addSimpleEntry(b,"Netflix","famille","s5",NULL,NULL) == 0 && cs_sessionSave(b,ITERATIONS) == CS_OK,
          "B peut encore sauvegarder (il a écrit en dernier)");
    cs_sessionClose(a);
    cs_sessionClose(b);

    CsSession* s = NULL;
    CShieldEntry e;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK, "réouverture");
    CHECK(readEntry(s,"Steam","main",&e) == 0, "l'entrée de B est là");
    bt_freeCShieldEntry(&e);
    CHECK(readEntry(s,"Discord","main",&e) != 0, "celle de A n'a pas été écrite");
    bt_freeCShieldEntry(&e);
    cs_sessionClose(s);
}

static void testChangePassword(void){
    printf("Changement du mot de passe maître\n");
    const char* newPwd = "Nouveau456?";
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_OK, "ouverture");
    CHECK(cs_sessionChangePassword(s,"",ITERATIONS) == CS_ERR_EMPTY_PASSWORD, "nouveau mot de passe vide refusé");
    CHECK(cs_sessionCheckPassword(s,PWD) == 1, "l'ancien est toujours en place");
    CHECK(cs_sessionChangePassword(s,newPwd,ITERATIONS) == CS_OK, "changement");
    CHECK(cs_sessionCheckPassword(s,newPwd) == 1, "le nouveau est en place");
    cs_sessionClose(s);

    s = NULL;
    CHECK(cs_sessionOpen("perso",PWD,&s) == CS_ERR_BAD_PASSWORD, "l'ancien ne marche plus");
    CHECK(cs_sessionOpen("perso",newPwd,&s) == CS_OK, "le nouveau marche");
    CShieldEntry e;
    CHECK(readEntry(s,"Google","perso",&e) == 0 && strcmp(e.pwd,"secret1") == 0, "les entrées sont toujours là");
    bt_freeCShieldEntry(&e);
    cs_sessionClose(s);
}

static void testTampered(void){
    printf("Vault abîmé\n");
    CHECK(cs_vaultCreate("abime",PWD,ITERATIONS) == CS_OK, "création de 'abime'");
    char* path = NULL;
    uint8_t* data = NULL;
    size_t size = 0;
    CHECK(getVaultPathFromName(&path,"abime") == 0 && readVault(&data,&size,path) == 0, "lecture du fichier");
    if(data != NULL && size > 10){
        data[size - 5] ^= 0x01;     // un bit du tag GCM
        CHECK(writeVault(data,size,path) == 0, "écriture du fichier abîmé");
        CsSession* s = NULL;
        CHECK(cs_sessionOpen("abime",PWD,&s) == CS_ERR_TAMPERED && s == NULL, "vault abîmé détecté");
    }
    free(data);
    free(path);
}

// 1 si le fichier existe (chemin en UTF-8, noms ASCII dans les tests)
static int fileExists(const char* path){
    FILE* f = fopen(path,"rb");
    if(f == NULL){
        return 0;
    }
    fclose(f);
    return 1;
}

// Écrit text dans path. 0 si OK.
static int writeText(const char* path,const char* text){
    FILE* f = fopen(path,"wb");
    if(f == NULL){
        return 1;
    }
    size_t n = strlen(text);
    int ok = fwrite(text,1,n,f) == n;
    if(fclose(f) == 0 && ok){
        return 0;
    }
    return 1;
}

// Chemin dans le dossier de l'exécutable (à libérer)
static char* pathInCShieldDir(const char* name){
    char* dir = NULL;
    if(getCShieldDir(&dir) || bt_strcat(&dir,"/") || bt_strcat(&dir,name)){
        free(dir);
        return NULL;
    }
    return dir;
}

static int defaultVaultIs(const char* name){
    char* current = NULL;
    int same = getDefaultVault(&current) == 0 && current != NULL && strcmp(current,name) == 0;
    free(current);
    return same;
}

static void testVaultManagement(void){
    printf("Gestion des vaults (decrypt, encrypt, copy, rename, remove)\n");

    // Journal des actions activé, pour vérifier que les opérations y sont bien écrites
    CShieldConf conf;
    CHECK(readConfStruct(&conf) == 0, "lecture de conf.json");
    conf.log_action = 1;
    CHECK(setUpNewConf(conf) == 0, "journal des actions activé");
    bt_freeCShieldConf(&conf);

    CHECK(cs_vaultCreate("gestion",PWD,ITERATIONS) == CS_OK, "création de 'gestion'");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("gestion",PWD,&s) == CS_OK, "ouverture de 'gestion'");
    CHECK(addSimpleEntry(s,"Gestion","moi","secret-gestion","note","tag") == 0, "entrée dans 'gestion'");
    CHECK(cs_sessionSave(s,ITERATIONS) == CS_OK, "sauvegarde");
    cs_sessionClose(s);
    s = NULL;

    // decrypt
    char* json = NULL;
    CHECK(cs_vaultExport("inconnu",PWD,&json) == CS_ERR_NOT_FOUND, "export d'un vault inconnu refusé");
    free(json);
    json = NULL;
    CHECK(cs_vaultExport("gestion","mauvais",&json) == CS_ERR_BAD_PASSWORD, "export avec un mauvais mot de passe refusé");
    CHECK(json != NULL && !fileExists(json), "rien n'est écrit avec un mauvais mot de passe");
    free(json);
    json = NULL;
    CHECK(cs_vaultExport("gestion",PWD,&json) == CS_OK, "export de 'gestion'");
    CHECK(json != NULL && fileExists(json), "le .json est écrit");
    if(json != NULL){
        JsonValue v = initCsonFromFile(json);      //TODO
        CShieldIntegrityRes res = {0};
        CHECK(checkIntegrity(&v,&res) == 0, "le .json a la structure d'un vault");
        freeValue(&v);
    }
    char* again = NULL;
    CHECK(cs_vaultExport("gestion",PWD,&again) == CS_ERR_EXISTS, "deuxième export refusé (le .json existe déjà)");
    free(again);

    // encrypt
    int replaced = -1;
    CsJsonProblem problem = {0};
    CHECK(cs_vaultImport(json,"../x",PWD,0,ITERATIONS,&replaced,&problem) == CS_ERR_INVALID_NAME, "import : nom invalide refusé");
    CHECK(cs_vaultImport(json,"importe","",0,ITERATIONS,&replaced,&problem) == CS_ERR_EMPTY_PASSWORD, "import : mot de passe vide refusé");
    char* missing = pathInCShieldDir("absent.json");
    CHECK(cs_vaultImport(missing,"importe","Import#1",0,ITERATIONS,&replaced,&problem) == CS_ERR_BAD_PATH, "import : fichier absent refusé");
    free(missing);
    char* bad = pathInCShieldDir("pas_un_vault.json");
    CHECK(bad != NULL && writeText(bad,"{\"foo\":1}") == 0, "écriture d'un JSON qui n'est pas un vault");
    CHECK(cs_vaultImport(bad,"importe","Import#1",0,ITERATIONS,&replaced,&problem) == CS_ERR_INVALID_JSON, "import : JSON invalide refusé");
    CHECK(problem.message != NULL, "la raison est donnée");
    cs_jsonProblemClear(&problem);
    CHECK(vaultAlreadyCreated("importe",NULL) == 0, "aucun vault créé après un import refusé");
    free(bad);

    CHECK(cs_vaultImport(json,"importe","Import#1",0,ITERATIONS,&replaced,&problem) == CS_OK && replaced == 0, "import dans 'importe'");
    CHECK(cs_sessionOpen("importe","Import#1",&s) == CS_OK, "'importe' s'ouvre avec son nouveau mot de passe");
    CShieldEntry e;
    CHECK(s != NULL && readEntry(s,"Gestion","moi",&e) == 0 && strcmp(e.pwd,"secret-gestion") == 0, "l'entrée est dans 'importe'");
    if(s != NULL){
        bt_freeCShieldEntry(&e);
    }
    cs_sessionClose(s);
    s = NULL;
    CHECK(cs_vaultImport(json,"importe","Import#2",0,ITERATIONS,&replaced,&problem) == CS_ERR_EXISTS, "import sur un vault existant refusé sans replace");
    CHECK(cs_vaultImport(json,"importe","Import#2",1,ITERATIONS,&replaced,&problem) == CS_OK && replaced == 1, "import avec replace");
    CHECK(cs_sessionOpen("importe","Import#2",&s) == CS_OK, "le vault remplacé s'ouvre avec le nouveau mot de passe");
    cs_sessionClose(s);
    s = NULL;

    CHECK(cs_eraseJsonFile(json) == 0 && !fileExists(json), "le .json en clair est effacé");
    free(json);

    // copy
    CHECK(cs_vaultCopy("inconnu","copie") == CS_ERR_NOT_FOUND, "copie d'un vault inconnu refusée");
    CHECK(cs_vaultCopy("gestion","a/b") == CS_ERR_INVALID_NAME, "copie vers un nom invalide refusée");
    CHECK(cs_vaultCopy("gestion","importe") == CS_ERR_EXISTS, "copie vers un vault existant refusée");
    CHECK(cs_vaultCopy("gestion","gestion_copie") == CS_OK, "copie de 'gestion'");
    CHECK(cs_sessionOpen("gestion_copie",PWD,&s) == CS_OK, "la copie s'ouvre avec le même mot de passe");
    cs_sessionClose(s);
    s = NULL;

    // rename (le vault par défaut suit)
    CHECK(setDefaultVault((char*)"gestion_copie") == 0, "'gestion_copie' devient le vault par défaut");
    CHECK(cs_vaultRename("gestion_copie","gestion") == CS_ERR_EXISTS, "renommage vers un nom pris refusé");
    CHECK(cs_vaultRename("gestion_copie","gestion_bis") == CS_OK, "renommage en 'gestion_bis'");
    CHECK(vaultAlreadyCreated("gestion_copie",NULL) == 0 && vaultAlreadyCreated("gestion_bis",NULL) == 1, "le fichier a changé de nom");
    CHECK(defaultVaultIs("gestion_bis"), "le vault par défaut suit le renommage");

    // remove
    int notOverwritten = -1;
    CHECK(cs_vaultRemove("gestion_bis","mauvais","gestion",&notOverwritten) == CS_ERR_BAD_PASSWORD, "suppression avec un mauvais mot de passe refusée");
    CHECK(vaultAlreadyCreated("gestion_bis",NULL) == 1, "le vault est toujours là");
    CHECK(cs_vaultRemove("gestion_bis",PWD,"inconnu",&notOverwritten) == CS_ERR_NOT_FOUND, "nouveau vault par défaut inconnu refusé");
    CHECK(vaultAlreadyCreated("gestion_bis",NULL) == 1, "le vault est toujours là (rien effacé avant la vérification)");
    CHECK(cs_vaultRemove("gestion_bis",PWD,"gestion",&notOverwritten) == CS_OK && notOverwritten == 0, "suppression de 'gestion_bis'");
    CHECK(vaultAlreadyCreated("gestion_bis",NULL) == 0, "le fichier n'existe plus");
    CHECK(defaultVaultIs("gestion"), "'gestion' est le nouveau vault par défaut");
    CHECK(cs_vaultRemove("importe","Import#2",NULL,&notOverwritten) == CS_OK, "suppression de 'importe' (pas le vault par défaut)");
    CHECK(defaultVaultIs("gestion"), "le vault par défaut ne change pas");

    // Journal
    CShieldLogAction* actions = NULL;
    size_t nbOfActions = 0;
    CHECK(getAllActionLog(&actions,&nbOfActions) == 0 && nbOfActions >= 9, "les opérations sont dans le journal des actions");
    for(size_t i=0;i<nbOfActions;i++){
        bt_multiFree(3,actions[i].date,actions[i].vault,actions[i].action);
    }
    free(actions);

    conf = (CShieldConf){0};
    CHECK(readConfStruct(&conf) == 0, "relecture de conf.json");
    conf.log_action = 0;
    CHECK(setUpNewConf(conf) == 0, "journal des actions désactivé");
    bt_freeCShieldConf(&conf);
}

static void testConfPaths(void){
    printf("Chemins de conf.json (dossier des vaults, journal)\n");
    char* oldVaults = NULL;
    char* oldLog = NULL;
    CHECK(getVaultsPath(&oldVaults) == 0 && getActionLoggerPath(&oldLog) == 0, "lecture des chemins actuels");

    int problem = 0;
    CHECK(cs_confSetVaultsFolder("relatif/vaults",&problem,NULL) == CS_ERR_BAD_PATH && problem == 4, "chemin relatif refusé");
    CHECK(cs_confSetVaultsFolder("",&problem,NULL) == CS_ERR_BAD_PATH && problem == 3, "chemin vide refusé");
    char* absent = pathInCShieldDir("dossier_absent");
    CHECK(cs_confSetVaultsFolder(absent,&problem,NULL) == CS_ERR_BAD_PATH && problem == 6, "dossier inexistant refusé");
    free(absent);

    char* other = pathInCShieldDir("autres_vaults");
    #ifdef _WIN32
        int made = other != NULL && _mkdir(other) == 0;
    #else
        int made = other != NULL && mkdir(other,0700) == 0;
    #endif
    CHECK(made, "création d'un autre dossier");
    int defaultMissing = -1;
    CHECK(cs_confSetVaultsFolder(other,&problem,&defaultMissing) == CS_OK, "nouveau dossier des vaults");
    CHECK(defaultMissing == 1, "le vault par défaut n'y est pas : signalé");
    char* now = NULL;
    CHECK(getVaultsPath(&now) == 0 && now != NULL && strcmp(now,other) == 0, "conf.json a le nouveau dossier");
    free(now);
    CHECK(cs_confSetVaultsFolder(oldVaults,&problem,&defaultMissing) == CS_OK && defaultMissing == 0, "retour à l'ancien dossier");
    free(other);

    char* logFile = pathInCShieldDir("log/autre_journal.log");
    CHECK(cs_confSetActionLogFile("journal.log",&problem) == CS_ERR_BAD_PATH && problem == 4, "fichier de journal relatif refusé");
    CHECK(cs_confSetActionLogFile(logFile,&problem) == CS_OK, "nouveau fichier de journal");
    now = NULL;
    CHECK(getActionLoggerPath(&now) == 0 && now != NULL && strcmp(now,logFile) == 0, "conf.json a le nouveau fichier");
    free(now);
    CHECK(cs_confSetActionLogFile(oldLog,&problem) == CS_OK, "retour à l'ancien fichier");
    free(logFile);
    free(oldVaults);
    free(oldLog);
}

static void prepareInterop(void){
    CHECK(cs_vaultCreate("interop",PWD,ITERATIONS) == CS_OK, "création de 'interop'");
    CsSession* s = NULL;
    CHECK(cs_sessionOpen("interop",PWD,&s) == CS_OK, "ouverture de 'interop'");
    CHECK(addSimpleEntry(s,"Interop","moi","secret-interop","écrit par le GUI","gui") == 0, "entrée pour la CLI");
    CHECK(cs_sessionSave(s,ITERATIONS) == CS_OK, "sauvegarde de 'interop'");
    cs_sessionClose(s);

    // Le même contenu, passé par un export puis un import du GUI : la CLI doit aussi le relire
    char* json = NULL;
    CHECK(cs_vaultExport("interop",PWD,&json) == CS_OK, "export de 'interop'");
    CHECK(cs_vaultImport(json,"interop_import",PWD,0,ITERATIONS,NULL,NULL) == CS_OK, "import dans 'interop_import'");
    CHECK(cs_eraseJsonFile(json) == 0, "effacement du .json");
    free(json);
}

int main(void){
    testSetup();
    testCreate();
    testOpen();
    testSaveAndReopen();
    testRollback();
    testConflict();
    testChangePassword();
    testTampered();
    testVaultManagement();
    testConfPaths();
    prepareInterop();
    printf("%d vérifications, %d échec(s)\n",checks,failures);
    if(failures == 0){
        return 0;
    }
    return 1;
}
