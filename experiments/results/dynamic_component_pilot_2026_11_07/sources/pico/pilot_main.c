#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
static char *read_input(const char *path, size_t *length) {
    FILE *f=fopen(path,"rb"); if(!f) return NULL;
    if(fseek(f,0,SEEK_END)) { fclose(f); return NULL; }
    long n=ftell(f); if(n<0 || n>2000000) { fclose(f); return NULL; }
    rewind(f); char *b=malloc((size_t)n+1); if(!b) { fclose(f); return NULL; }
    size_t got=fread(b,1,(size_t)n,f); fclose(f); b[got]=0; *length=got; return b;
}
#include "picohttpparser.h"
int main(int argc,char **argv) {
    if(argc!=3) return 3; size_t n=0; char *b=read_input(argv[2],&n); if(!b) return 3;
    if(!strcmp(argv[1],"chunked")) {
        struct phr_chunked_decoder d; memset(&d,0,sizeof(d)); d.consume_trailer=1;
        size_t decoded=n; ssize_t r=phr_decode_chunked(&d,b,&decoded);
        if(r<0) { printf("REJECT code=%zd\n",r); free(b); return 2; }
        printf("OK remain=%zd decoded=%zu\n",r,decoded); free(b); return 0;
    }
    const char *method,*path; size_t ml,pl; int minor; struct phr_header headers[16];
    size_t nh=!strcmp(argv[1],"small") ? 1 : 16;
    int r=phr_parse_request(b,n,&method,&ml,&path,&pl,&minor,headers,&nh,0);
    if(r<0) { printf("REJECT code=%d\n",r); free(b); return 2; }
    printf("OK consumed=%d headers=%zu minor=%d\n",r,nh,minor); free(b); return 0;
}
