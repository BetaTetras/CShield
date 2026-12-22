#ifndef BT_HELP_H
#define BT_HELP_H

// --info, --version et les aides : cshield --help et cshield <commande> --help.
int bt_printInfo(void);
int bt_printVersion(void);
int bt_printHelpGeneral(void);     // aide courte : liste des commandes
int bt_printHelpCrt(void);
int bt_printHelpMdf(void);
int bt_printHelpDlt(void);
int bt_printHelpShw(void);
int bt_printHelpGen(void);
int bt_printHelpConfig(void);
int bt_printHelpVaults(void);      // init, vaults, password, decrypt, encrypt, remove, rename et copy
int bt_printHelpLog(void);

#endif
