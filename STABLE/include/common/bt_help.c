#include <stdio.h>
#include <stdlib.h>

#include "bt_help.h"
#include "bt_printf.h"
#include "bt_utils.h"
#include "bt_log.h"
#include "bt_memory.h"
#include "bt_conf.h"

#include "../OpenSSL/bt_OpenSSL_usage.h"
#include "../yyJSON/bt_yyJSON_usage.h"
#include "../yyJSON/yyjson.h"  // YYJSON_VERSION_STRING
#include <openssl/crypto.h>  // OpenSSL_version

// Ligne de séparation de --info, --version et des aides
#define HELP_RULE  bt_sym("────────────────────────────────────────────────────────────────────","--------------------------------------------------------------------")

// ✓ vert si yes, ✗ rouge sinon
static void printYesNo(int yes){
    if(yes){
        printf_RGB(74,222,128,"%s",bt_sym("✓","yes"));
    }else{
        printf_RGB(248,113,113,"%s",bt_sym("✗","no"));
    }
}

int bt_printInfo(void){
    char* configPath = NULL;
    if(getConfPath(&configPath)){
        print_ERR("Impossible to fetch config path");
        return 1;
    }
    #ifdef _WIN32
        bt_cp1252ToUtf8(&configPath,configPath);        // pour l'affichage (en cas d'échec, configPath reste tel quel)
    #endif
    char* errorLogPath = NULL;
    if(getErrorLogPath(&errorLogPath)){
        print_ERR("Impossible to fetch error log path");
        free(configPath);
        return 1;
    }
    #ifdef _WIN32
        bt_cp1252ToUtf8(&errorLogPath,errorLogPath);    // pour l'affichage
    #endif
    CShieldConf conf;
    if(readConfStruct(&conf)){
        print_ERR("Config json altered or unreadable, reason is inside 'log/error.log' (CShield folder)");
        free(configPath);
        free(errorLogPath);
        return 1;
    }

    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Backups, password strength & links");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    const char* defaultVaultText = "(none)";
    if(conf.default_vault[0] != '\0'){
        defaultVaultText = conf.default_vault;
    }
    printf_RGB(96,165,250,"  %-14s","Default vault");printf_RGB(148,163,184,"%s",defaultVaultText);printf("\n");
    printf_RGB(96,165,250,"  %-14s","Config");printf_RGB(148,163,184,"%s",configPath);printf("\n");
    printf_RGB(96,165,250,"  %-14s","Vaults");printf_RGB(148,163,184,"%s",conf.vaults_dir_path);printf("\n");
    printf_RGB(96,165,250,"  %-14s","Error logs");printf_RGB(148,163,184,"%s",errorLogPath);printf("\n");
    printf_RGB(96,165,250,"  %-14s","Action logs");printf_RGB(148,163,184,"%s",conf.log_action_path);printf("   ");printYesNo(conf.log_action);printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(96,165,250,"  %-14s","PBKDF2");printf_RGB(148,163,184,"%d iterations",conf.pbkdf2_iterations);printf("\n");
    const char* displayText = "simple";
    if(conf.fancy){
        displayText = "fancy (boxes)";
    }
    printf_RGB(96,165,250,"  %-14s","Display");printf_RGB(148,163,184,"%s",displayText);printf("\n");
    if(conf.backups == 0){
        printf_RGB(96,165,250,"  %-14s","Backups");printf_RGB(148,163,184,"off");printf("\n");
    }else{
        printf_RGB(96,165,250,"  %-14s","Backups");printf_RGB(148,163,184,"%d per vault",conf.backups);printf("\n");
    }
    printf_RGB(96,165,250,"  %-14s","Length");printf_RGB(148,163,184,"%d characters",conf.gen.length);printf("\n");
    printf_RGB(96,165,250,"  %-14s","Characters");
    printf_RGB(148,163,184,"A-Z ");printYesNo(conf.gen.uppercase);printf("   ");
    printf_RGB(148,163,184,"a-z ");printYesNo(conf.gen.lowercase);printf("   ");
    printf_RGB(148,163,184,"0-9 ");printYesNo(conf.gen.digits);printf("   ");
    printf_RGB(148,163,184,"sym ");printYesNo(conf.gen.symbols);printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");

    bt_freeCShieldConf(&conf);
    free(configPath);
    free(errorLogPath);
    return 0;
}

int bt_printVersion(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Backups, password strength & links");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  %-15s%-10s%s","Component","Version","Source");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-10.1f","CShield",VERSION_CSHIELD);printf_RGB(148,163,184,"https://github.com/BetaTetras/CShield");printf("\n");
    printf_RGB(74,222,128,"  %-15s%-10s","yyJSON",YYJSON_VERSION_STRING);printf_RGB(148,163,184,"https://github.com/ibireme/yyjson");printf("\n");
    printf_RGB(248,113,113,"  %-15s%-10s","OpenSSL",OpenSSL_version(OPENSSL_VERSION_STRING));printf_RGB(148,163,184,"https://github.com/openssl/openssl");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    return 0;
}

// ── Aides par commande ──────────────────────────────────────────────
// Même présentation pour toutes : en-tête, usage, options, exemples, remarques.

int bt_printHelpGeneral(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield <command> [--vault <vault>] [options]\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Entries");printf("\n");
    printf_RGB(96,165,250,"  %-9s%-6s","create","crt");printf_RGB(148,163,184,"Add an entry");printf("\n");
    printf_RGB(96,165,250,"  %-9s%-6s","modify","mdf");printf_RGB(148,163,184,"Change an entry, rename an application or an ID");printf("\n");
    printf_RGB(96,165,250,"  %-9s%-6s","delete","dlt");printf_RGB(148,163,184,"Remove an entry or a whole application");printf("\n");
    printf_RGB(96,165,250,"  %-9s%-6s","show","shw");printf_RGB(148,163,184,"List, show or search entries");printf("\n");
    printf_RGB(148,163,184,"  Vaults");printf("\n");
    printf_RGB(96,165,250,"  %-15s","init");printf_RGB(148,163,184,"Create a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","vaults");printf_RGB(148,163,184,"List the vaults");printf("\n");
    printf_RGB(96,165,250,"  %-15s","password");printf_RGB(148,163,184,"Change the master password of a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","decrypt");printf_RGB(148,163,184,"Write a vault in clear (json)");printf("\n");
    printf_RGB(96,165,250,"  %-15s","encrypt");printf_RGB(148,163,184,"Create a vault from a json file");printf("\n");
    printf_RGB(96,165,250,"  %-15s","remove");printf_RGB(148,163,184,"Safe-erase a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","rename");printf_RGB(148,163,184,"Rename a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","copy");printf_RGB(148,163,184,"Copy a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","backups");printf_RGB(148,163,184,"List the backups of a vault");printf("\n");
    printf_RGB(96,165,250,"  %-15s","restore");printf_RGB(148,163,184,"Replace a vault by one of its backups");printf("\n");
    printf_RGB(148,163,184,"  Tools");printf("\n");
    printf_RGB(96,165,250,"  %-9s%-6s","generate","gen");printf_RGB(148,163,184,"Generate a password");printf("\n");
    printf_RGB(96,165,250,"  %-15s","config");printf_RGB(148,163,184,"Change the configuration");printf("\n");
    printf_RGB(96,165,250,"  %-15s","log");printf_RGB(148,163,184,"Read the action log or the error log");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--info / -i");printf_RGB(148,163,184,"Show the configuration");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--version / -v");printf_RGB(148,163,184,"Show the version");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    print_INF("Details of a command : cshield <command> --help");
    return 0;
}

int bt_printHelpCrt(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - create (crt)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield crt --app <app> --id <id> [options]\n");
    printf_RGB(148,163,184,"              Add a new entry to a vault\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Required");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--app","-a");printf_RGB(148,163,184,"Application name");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--id","-i");printf_RGB(148,163,184,"Entry identifier (login, mail...)");printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--password","-p");printf_RGB(148,163,184,"Type the password (asked after, never in the command)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--tags","-t");printf_RGB(148,163,184,"One or more tags");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--note","-n");printf_RGB(148,163,184,"Free note");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--link","-l");printf_RGB(148,163,184,"Website link (e.g. youtube.com)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--vault","-vlt");printf_RGB(148,163,184,"Vault to use (default: default_vault)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield crt --app Google --id main --password");printf("\n");
    printf_RGB(74,222,128,"  cshield crt --app Google --id main --tags mail perso --note \"phone 2FA\"");printf("\n");
    printf_RGB(74,222,128,"  cshield crt --app Youtube --id main --link youtube.com");printf("\n");
    printf_RGB(74,222,128,"  cshield crt --vault pro --app Github --id work");printf("\n");
    return 0;
}

int bt_printHelpMdf(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - modify (mdf)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield mdf --app <app> --id <id> <changes>\n");
    printf("              cshield mdf --app <app> --new-app <name>\n");
    printf("              cshield mdf --app <app> --id <id> --new-id <name>\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Change an entry (with --app and --id)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--password","-p");printf_RGB(148,163,184,"New password (asked after, old one kept in history)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--note","-n");printf_RGB(148,163,184,"Replace the note");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--link","-l");printf_RGB(148,163,184,"Replace the link");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--tags","-t");printf_RGB(148,163,184,"Replace ALL the tags");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--add-tags","-at");printf_RGB(148,163,184,"Add tags");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--remove-tags","-rt");printf_RGB(148,163,184,"Remove tags");printf("\n");
    printf_RGB(148,163,184,"  Rename (alone, nothing else)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--new-app","-na");printf_RGB(148,163,184,"Rename an application (only with --app)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--new-id","-ni");printf_RGB(148,163,184,"Rename an entry (with --app and --id)");printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--vault","-vlt");printf_RGB(148,163,184,"Vault to use (default: default_vault)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield mdf --app Google --id main --password");printf("\n");
    printf_RGB(74,222,128,"  cshield mdf --app Google --id main --add-tags work");printf("\n");
    printf_RGB(74,222,128,"  cshield mdf --app Google --new-app Gmail");printf("\n");
    printf_RGB(74,222,128,"  cshield mdf --app Gmail --id main --new-id perso");printf("\n");
    return 0;
}

int bt_printHelpDlt(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - delete (dlt)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield dlt --app <app> [--id <id>]\n");
    printf_RGB(148,163,184,"              Remove an entry, or every entry of an application\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Required");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--app","-a");printf_RGB(148,163,184,"Application name");printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--id","-i");printf_RGB(148,163,184,"Entry to remove (without it: the whole application)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--vault","-vlt");printf_RGB(148,163,184,"Vault to use (default: default_vault)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield dlt --app Google --id main");printf("\n");
    printf_RGB(74,222,128,"  cshield dlt --app Google");printf("\n");
    return 0;
}

int bt_printHelpShw(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - show (shw)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield shw                         ");printf_RGB(148,163,184,"list the applications\n");
    printf("              cshield shw --app <app>             ");printf_RGB(148,163,184,"entries of an app\n");
    printf("              cshield shw --app <app> --id <id>   ");printf_RGB(148,163,184,"one entry\n");
    printf("              cshield shw --tags <tags...>        ");printf_RGB(148,163,184,"filter by tags\n");
    printf("              cshield shw --search <words...>     ");printf_RGB(148,163,184,"search everywhere\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--app","-a");printf_RGB(148,163,184,"Application name");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--id","-i");printf_RGB(148,163,184,"Entry identifier (with --app)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--tags","-t");printf_RGB(148,163,184,"Entries having these tags");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--search","-se");printf_RGB(148,163,184,"Entries containing these words");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--and","");printf_RGB(148,163,184,"ALL tags / words must match (default)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--or","");printf_RGB(148,163,184,"ANY tag / word is enough");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--show","-sh");printf_RGB(148,163,184,"Display passwords in clear");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--history","-h");printf_RGB(148,163,184,"Password history (with --app and --id)");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--vault","-vlt");printf_RGB(148,163,184,"Vault to use (default: default_vault)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield shw");printf("\n");
    printf_RGB(74,222,128,"  cshield shw --app Google --id main --show");printf("\n");
    printf_RGB(74,222,128,"  cshield shw --app Google --id main --history");printf("\n");
    printf_RGB(74,222,128,"  cshield shw --tags mail perso --or");printf("\n");
    printf_RGB(74,222,128,"  cshield shw --search server");printf("\n");
    return 0;
}

int bt_printHelpGen(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - generate (gen)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield gen [options]\n");
    printf_RGB(148,163,184,"              Generate a password, no vault needed\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--length","-len");printf_RGB(148,163,184,"Password length");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--uppercase","-up");printf_RGB(148,163,184,"Toggle A-Z");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--lowercase","-low");printf_RGB(148,163,184,"Toggle a-z");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--digits","-dig");printf_RGB(148,163,184,"Toggle 0-9");printf("\n");
    printf_RGB(96,165,250,"  %-15s%-6s","--symbols","-sym");printf_RGB(148,163,184,"Toggle symbols");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield gen");printf("\n");
    printf_RGB(74,222,128,"  cshield gen --length 32");printf("\n");
    printf_RGB(74,222,128,"  cshield gen --length 12 --symbols");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    print_INF("Defaults come from conf.json, each flag switches its setting on/off");
    return 0;
}

int bt_printHelpConfig(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - config");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield config <option> <value> [<option> <value> ...]\n");
    printf_RGB(148,163,184,"              Change conf.json, options not given keep their value\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  General");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--default_vault");printf("%-14s","<name>");printf_RGB(148,163,184,"Vault used without --vault (\"\" for none)");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--vaults_dir_path");printf("%-14s","<folder>");printf_RGB(148,163,184,"Folder of the vaults");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--log_action");printf("%-14s","true|false");printf_RGB(148,163,184,"Turn the action log on/off");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--log_action_path");printf("%-14s","<file>");printf_RGB(148,163,184,"File of the action log");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--pbkdf2_iterations");printf("%-14s","<number>");printf_RGB(148,163,184,"Key derivation cost (100000 minimum)");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--fancy");printf("%-14s","true|false");printf_RGB(148,163,184,"Colors, or plain ASCII (old terminals)");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--backups");printf("%-14s","<number>");printf_RGB(148,163,184,"Backups kept per vault (0 to 100, 0 for none)");printf("\n");
    printf_RGB(148,163,184,"  Password generator");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--length");printf("%-14s","<number>");printf_RGB(148,163,184,"Password length");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--uppercase");printf("%-14s","true|false");printf_RGB(148,163,184,"Use A-Z");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--lowercase");printf("%-14s","true|false");printf_RGB(148,163,184,"Use a-z");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--digits");printf("%-14s","true|false");printf_RGB(148,163,184,"Use 0-9");printf("\n");
    printf_RGB(96,165,250,"  %-21s","--symbols");printf("%-14s","true|false");printf_RGB(148,163,184,"Use symbols");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield config --default_vault perso");printf("\n");
    printf_RGB(74,222,128,"  cshield config --length 32 --symbols false");printf("\n");
    printf_RGB(74,222,128,"  cshield config --log_action true");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    print_INF("Show the current configuration : cshield --info");
    return 0;
}

int bt_printHelpVaults(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - vaults");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Commands");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield init <name>");printf_RGB(148,163,184,"Create a vault");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield vaults");printf_RGB(148,163,184,"List the vaults and their size");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield password [--vault <name>]");printf_RGB(148,163,184,"Change the master password");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield decrypt <name>");printf_RGB(148,163,184,"Write the vault in clear (<name>.json)");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield encrypt <file.json> <name> [-e] [-r]");printf_RGB(148,163,184,"Create a vault from a json file");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield remove <name>");printf_RGB(148,163,184,"Safe-erase a vault and its backups");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield rename <old name> <new name>");printf_RGB(148,163,184,"Rename a vault");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield copy <name> <new name>");printf_RGB(148,163,184,"Copy a vault (same password)");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield backups <name>");printf_RGB(148,163,184,"List the backups of a vault");printf("\n");
    printf_RGB(96,165,250,"  %-47s","cshield restore <name> <YYYY-MM-DD>");printf_RGB(148,163,184,"Replace a vault by its backup of this day");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield init perso");printf("\n");
    printf_RGB(74,222,128,"  cshield password --vault perso");printf("\n");
    printf_RGB(74,222,128,"  cshield decrypt perso");printf("\n");
    printf_RGB(74,222,128,"  cshield encrypt vaults/perso.json perso2");printf("\n");
    printf_RGB(74,222,128,"  cshield encrypt perso.json perso3 --erase");printf("\n");
    printf_RGB(74,222,128,"  cshield encrypt perso.json perso -r -e");printf("\n");
    printf_RGB(74,222,128,"  cshield remove perso2");printf("\n");
    printf_RGB(74,222,128,"  cshield rename perso work");printf("\n");
    printf_RGB(74,222,128,"  cshield copy work work_backup");printf("\n");
    printf_RGB(74,222,128,"  cshield backups work");printf("\n");
    printf_RGB(74,222,128,"  cshield restore work 2026-12-28");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    print_INF("Name: not empty, not starting with '.' or '-', no / \\ : * ? \" < > |");
    print_INF("encrypt --erase (-e) overwrites then deletes the json file once the vault is created");
    print_INF("encrypt --replace (-r) overwrites an existing vault with the same name (after confirmation)");
    print_INF("copy keeps the vault encrypted: the copy opens with the same master password");
    print_INF("A backup is made when a vault that changed is opened, once a day at most (config --backups <number> to keep more or less)");
    print_INF("restore asks for the password of the backup, everything changed since that day is lost");
    return 0;
}

int bt_printHelpLog(void){
    printf("\n");
    printf_RGB_BG(15,23,42,96,165,250," CShield v%.1f ",VERSION_CSHIELD);printf_RGB(148,163,184,"  Help - log");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Usage       ");printf("cshield log [options]\n");
    printf_RGB(148,163,184,"              Most recent first, options can be given in any order\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Options");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--type, -t");printf("%-22s","action|error");printf_RGB(148,163,184,"Log to read (default: action)");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--length, -l");printf("%-22s","<number>");printf_RGB(148,163,184,"Lines shown (default: 20)");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--since, -s");printf("%-22s","<YYYY-MM-DD>");printf_RGB(148,163,184,"From this day (included)");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--vault, -v");printf("%-22s","<name> ...");printf_RGB(148,163,184,"Only these vaults (action log)");printf("\n");
    printf_RGB(96,165,250,"  %-15s","--action, -a");printf("%-22s","<action> ...");printf_RGB(148,163,184,"Only these actions (action log)");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Actions");printf("\n");
    printf_RGB(96,165,250,"  %-10s","init");printf_RGB(148,163,184,"Vault created");printf_RGB(96,165,250,"         %-10s","crt");printf_RGB(148,163,184,"Entry added");printf("\n");
    printf_RGB(96,165,250,"  %-10s","mdf");printf_RGB(148,163,184,"Entry modified");printf_RGB(96,165,250,"        %-10s","dlt");printf_RGB(148,163,184,"Entries removed");printf("\n");
    printf_RGB(96,165,250,"  %-10s","password");printf_RGB(148,163,184,"Master password set");printf_RGB(96,165,250,"   %-10s","wrong");printf_RGB(148,163,184,"Wrong password");printf("\n");
    printf_RGB(96,165,250,"  %-10s","decrypt");printf_RGB(148,163,184,"Written in clear");printf_RGB(96,165,250,"      %-10s","encrypt");printf_RGB(148,163,184,"Made from a json");printf("\n");
    printf_RGB(96,165,250,"  %-10s","remove");printf_RGB(148,163,184,"Vault erased");printf_RGB(96,165,250,"          %-10s","rename");printf_RGB(148,163,184,"Vault renamed");printf("\n");
    printf_RGB(96,165,250,"  %-10s","copy");printf_RGB(148,163,184,"Vault copied");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    printf_RGB(148,163,184,"  Examples");printf("\n");
    printf_RGB(74,222,128,"  cshield log");printf("\n");
    printf_RGB(74,222,128,"  cshield log --vault perso --length 50");printf("\n");
    printf_RGB(74,222,128,"  cshield log -a wrong password -s 2026-12-01");printf("\n");
    printf_RGB(74,222,128,"  cshield log --type error");printf("\n");
    printf_RGB(148,163,184,"%s",HELP_RULE);printf("\n");
    print_INF("The action log is written only when log_action is true (cshield config --log_action true)");
    print_INF("The error log is log/error.log, next to the executable");
    return 0;
}
