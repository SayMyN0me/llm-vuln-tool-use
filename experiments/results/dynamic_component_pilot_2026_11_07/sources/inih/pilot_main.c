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
#include "ini.h"
struct counter { int calls; size_t sum; };
static int handler(void *user,const char *section,const char *name,const char *value) {
    struct counter *c=user; c->calls++; c->sum+=strlen(section)+strlen(name)+(value ? strlen(value) : 0); return 1;
}
int main(int argc,char **argv) {
    if(argc!=3) return 3; size_t n=0; char *b=read_input(argv[2],&n); if(!b) return 3;
    struct counter c={0,0}; int r=ini_parse_string(b,handler,&c);
    if(r) printf("REJECT line=%d callbacks=%d sum=%zu\n",r,c.calls,c.sum);
    else printf("OK callbacks=%d sum=%zu\n",c.calls,c.sum);
    free(b); return r ? 2 : 0;
}
