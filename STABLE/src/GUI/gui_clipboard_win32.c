// Presse-papiers Windows, sans GTK : GDK ne sait pas poser les formats qui excluent un texte de l'historique (Win+V)
// et de la synchronisation cloud. Formats documentés par Microsoft ("Clipboard Formats") :
//   ExcludeClipboardContentFromMonitorProcessing : les outils qui surveillent le presse-papiers ignorent ce contenu
//   CanIncludeInClipboardHistory = 0              : pas dans l'historique Win+V
//   CanUploadToCloudClipboard = 0                 : pas envoyé aux autres appareils

#ifdef _WIN32

#include <windows.h>
#include <string.h>

#include "gui_clipboard.h"

// Fenêtre invisible propriétaire du presse-papiers : avec OpenClipboard(NULL), EmptyClipboard laisse le presse-papiers
// sans propriétaire et SetClipboardData échoue.
static HWND owner = NULL;

static HWND getOwner(void){
    if(owner == NULL){
        owner = CreateWindowExW(0,L"STATIC",L"CShieldClipboard",0,0,0,0,0,HWND_MESSAGE,NULL,GetModuleHandleW(NULL),NULL);
    }
    return owner;
}

// Le presse-papiers peut être ouvert par un autre programme quelques millisecondes : on réessaie un peu
static int openClipboard(void){
    HWND hwnd = getOwner();
    if(hwnd == NULL){
        return 1;
    }
    for(int i=0;i<10;i++){
        if(OpenClipboard(hwnd)){
            return 0;
        }
        Sleep(10);
    }
    return 1;
}

// Efface puis libère un bloc qui n'a pas été pris par le système
static void wipeAndFreeGlobal(HGLOBAL mem,int length){
    wchar_t* p = GlobalLock(mem);
    if(p != NULL){
        SecureZeroMemory(p,(SIZE_T)length * sizeof(wchar_t));
        GlobalUnlock(mem);
    }
    GlobalFree(mem);
}

// Pose un DWORD dans le format nommé name (0 si OK)
static int setDwordFormat(const wchar_t* name,DWORD value){
    UINT format = RegisterClipboardFormatW(name);
    if(format == 0){
        return 1;
    }
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE,sizeof(DWORD));
    if(mem == NULL){
        return 1;
    }
    DWORD* p = GlobalLock(mem);
    if(p == NULL){
        GlobalFree(mem);
        return 1;
    }
    *p = value;
    GlobalUnlock(mem);
    if(SetClipboardData(format,mem) == NULL){
        GlobalFree(mem);        // pas pris par le système : à nous de le libérer
        return 1;
    }
    return 0;
}

int cs_win32ClipboardSet(const char* text,unsigned long* sequence,int isSecret){
    if(text == NULL){
        return 1;
    }
    // Taille en UTF-16 ('\0' compris), puis conversion directement dans la mémoire donnée au système : aucune copie à effacer
    int length = MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text,-1,NULL,0);
    if(length <= 0){
        return 1;
    }
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE,(SIZE_T)length * sizeof(wchar_t));
    if(mem == NULL){
        return 1;
    }
    wchar_t* dest = GlobalLock(mem);
    if(dest == NULL){
        GlobalFree(mem);
        return 1;
    }
    MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text,-1,dest,length);
    GlobalUnlock(mem);

    if(openClipboard()){
        wipeAndFreeGlobal(mem,length);
        return 1;
    }
    EmptyClipboard();
    if(SetClipboardData(CF_UNICODETEXT,mem) == NULL){
        wipeAndFreeGlobal(mem,length);
        CloseClipboard();
        return 1;
    }
    if(isSecret){
        // Échecs ignorés : le texte est copié quand même, seule l'exclusion de l'historique manquerait
        UINT exclude = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
        if(exclude != 0){
            HGLOBAL empty = GlobalAlloc(GMEM_MOVEABLE,1);
            if(empty != NULL && SetClipboardData(exclude,empty) == NULL){
                GlobalFree(empty);
            }
        }
        setDwordFormat(L"CanIncludeInClipboardHistory",0);
        setDwordFormat(L"CanUploadToCloudClipboard",0);
    }
    CloseClipboard();
    if(sequence != NULL){
        *sequence = GetClipboardSequenceNumber();
    }
    return 0;
}

int cs_win32ClipboardClearIf(unsigned long sequence){
    if(GetClipboardSequenceNumber() != sequence){
        return 0;       // quelqu'un a copié autre chose depuis : on n'y touche pas
    }
    if(openClipboard()){
        return 1;
    }
    EmptyClipboard();
    CloseClipboard();
    return 0;
}

#endif
