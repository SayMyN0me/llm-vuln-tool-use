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
#include "parson.h"
int main(int argc,char **argv) {
    if(argc!=3) return 3; size_t n=0; char *b=read_input(argv[2],&n); if(!b) return 3;
    JSON_Value *v=json_parse_string(b);
    if(!v) { puts("REJECT parse"); free(b); return 2; }
    size_t count=0;
    if(json_value_get_type(v)==JSONObject) count=json_object_get_count(json_value_get_object(v));
    if(json_value_get_type(v)==JSONArray) count=json_array_get_count(json_value_get_array(v));
    printf("OK type=%d count=%zu\n",(int)json_value_get_type(v),count);
    json_value_free(v); free(b); return 0;
}
