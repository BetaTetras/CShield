// Outil des tests : lance un programme dans un pseudo-terminal (comme dans un vrai terminal)
// et tape les réponses une par une, chaque fois qu'une invite « ... : » attend une saisie.
// Linux seulement (POSIX), aucune bibliothèque en plus.
//
// Utilisation : pty_run [-t secondes] [-i réponse]... -- programme [arguments...]
//   -t  temps maximum (défaut 30 s), au-delà le programme est tué et pty_run renvoie 124
//   -i  une réponse à taper (suivie d'Entrée), dans l'ordre des invites
// Écrit tout ce que le programme affiche, renvoie son code de sortie.
// Si des réponses n'ont pas servi, l'écrit à la fin : « [pty_run] N unused input(s) ».

#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>

#define MAX_INPUTS 64
#define TAIL_SIZE  256

// Temps écoulé en millisecondes
static long nowMs(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

// 1 si la fin de l'affichage (couleurs ANSI ignorées) est une invite « : »
static int endsWithPrompt(const char* tail,size_t len){
    char clean[TAIL_SIZE];
    size_t n = 0;
    for(size_t i = 0; i < len; i++){
        if(tail[i] == '\033'){              // ESC [ ... lettre : on saute la séquence
            i++;
            if(i < len && tail[i] == '['){
                while(i + 1 < len && !(tail[i+1] >= '@' && tail[i+1] <= '~')){
                    i++;
                }
                i++;
            }
            continue;
        }
        clean[n++] = tail[i];
    }
    return n >= 2 && clean[n-2] == ':' && clean[n-1] == ' ';
}

int main(int argc,char** argv){
    int timeoutSec = 30;
    char* inputs[MAX_INPUTS];
    int nbInputs = 0;
    int i = 1;
    for(; i < argc; i++){
        if(strcmp(argv[i],"--") == 0){
            i++;
            break;
        }else if(strcmp(argv[i],"-t") == 0 && i + 1 < argc){
            timeoutSec = atoi(argv[++i]);
        }else if(strcmp(argv[i],"-i") == 0 && i + 1 < argc && nbInputs < MAX_INPUTS){
            inputs[nbInputs++] = argv[++i];
        }else{
            fprintf(stderr,"pty_run: bad argument '%s'\n",argv[i]);
            return 2;
        }
    }
    if(i >= argc){
        fprintf(stderr,"usage: pty_run [-t sec] [-i input]... -- program [args...]\n");
        return 2;
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if(master < 0 || grantpt(master) != 0 || unlockpt(master) != 0){
        perror("pty_run: posix_openpt");
        return 2;
    }
    char* slaveName = ptsname(master);
    if(slaveName == NULL){
        perror("pty_run: ptsname");
        return 2;
    }

    pid_t pid = fork();
    if(pid < 0){
        perror("pty_run: fork");
        return 2;
    }
    if(pid == 0){
        // Enfant : nouvelle session, le pseudo-terminal devient son terminal (stdin, stdout, stderr)
        setsid();
        int slave = open(slaveName,O_RDWR);
        if(slave < 0){
            _exit(127);
        }
        close(master);
        dup2(slave,0);
        dup2(slave,1);
        dup2(slave,2);
        if(slave > 2){
            close(slave);
        }
        execvp(argv[i],&argv[i]);
        _exit(127);
    }

    char tail[TAIL_SIZE];       // fin de l'affichage, pour repérer les invites
    size_t tailLen = 0;
    int nextInput = 0;
    int waitingPrompt = 1;      // 0 juste après avoir tapé une réponse : attendre une nouvelle invite
    long start = nowMs();
    long lastOutput = nowMs();
    int timedOut = 0;

    while(1){
        struct pollfd pfd = {master,POLLIN,0};
        int r = poll(&pfd,1,20);
        if(r > 0){
            char buf[4096];
            ssize_t n = read(master,buf,sizeof(buf));
            if(n <= 0){
                break;              // le programme est fini (EIO quand le terminal est fermé)
            }
            fwrite(buf,1,(size_t)n,stdout);
            fflush(stdout);
            for(ssize_t k = 0; k < n; k++){
                if(tailLen == TAIL_SIZE){
                    memmove(tail,tail + 1,TAIL_SIZE - 1);
                    tailLen--;
                }
                tail[tailLen++] = buf[k];
            }
            waitingPrompt = 1;
            lastOutput = nowMs();
        }
        // Une invite attend depuis 50 ms sans rien d'autre affiché : on tape la réponse suivante
        if(waitingPrompt && nextInput < nbInputs && nowMs() - lastOutput >= 50 && endsWithPrompt(tail,tailLen)){
            write(master,inputs[nextInput],strlen(inputs[nextInput]));
            write(master,"\r",1);
            nextInput++;
            waitingPrompt = 0;
            tailLen = 0;
        }
        if(nowMs() - start > timeoutSec * 1000L){
            kill(pid,SIGKILL);
            timedOut = 1;
            break;
        }
    }

    int status = 0;
    waitpid(pid,&status,0);
    close(master);
    if(nextInput < nbInputs){
        printf("\n[pty_run] %d unused input(s)\n",nbInputs - nextInput);
    }
    if(timedOut){
        printf("\n[pty_run] timeout\n");
        return 124;
    }
    if(WIFEXITED(status)){
        return WEXITSTATUS(status);
    }
    return 128 + WTERMSIG(status);
}
