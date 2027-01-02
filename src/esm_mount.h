#ifndef HWEB_ESM_MOUNT_H
#define HWEB_ESM_MOUNT_H
/* Called only during configuration, before serving requests. The supplied list
 * must all match before any old snapshot is replaced. Readers never reopen paths. */
static int hw_esm_string(const Value *v,size_t max){
    return v->type==VALUE_STRING && v->string.data && v->string.byte_length>0 &&
           (size_t)v->string.byte_length<=max &&
           !memchr(v->string.data,0,(size_t)v->string.byte_length);
}
static int hw_esm_load(HwEsmSet *set,size_t *remaining,const char *root,const Value *row){
    if(row->type!=VALUE_ARRAY || row->array.length!=2 || !row->array.elements) return 0;
    const Value *name=&row->array.elements[0],*pin=&row->array.elements[1];
    unsigned char expected[32],actual[32];
    if(!hw_esm_string(name,HW_ESM_PATH-1) || !hw_esm_name(name->string.data,name->string.byte_length) ||
       !hw_esm_string(pin,64) || !hw_pin_decode(pin->string.data,pin->string.byte_length,expected)) return 0;
    size_t name_len=(size_t)name->string.byte_length;
    char relative[HW_ESM_PATH+1]="/";
    memcpy(relative+1,name->string.data,name_len);
    relative[name_len+1]=0;
    for(size_t i=0;i<set->count;i++) if(!strcmp(relative+1,set->entries[i].path)) return 0;
    FILE *f=hw_static_file(root,relative);
    if(!f) return 0;
    long length=-1;
    if(fseek(f,0,SEEK_END)==0) length=ftell(f);
    if(length<0 || (unsigned long)length>HW_ESM_FILE_BYTES || (unsigned long)length>*remaining ||
       fseek(f,0,SEEK_SET)!=0){fclose(f);return 0;}
    size_t n=(size_t)length;
    char *bytes=malloc(n+1);
    int ok=bytes && fread(bytes,1,n,f)==n && fgetc(f)==EOF && !ferror(f) &&
           hw_asset_sha256(bytes,n,actual) && memcmp(expected,actual,sizeof(actual))==0;
    fclose(f);
    if(!ok){free(bytes);return 0;}
    bytes[n]=0;
    HwEsm *entry=&set->entries[set->count++];
    memcpy(entry->path,relative+1,name_len+1);
    entry->bytes=bytes;entry->length=(int)n;
    *remaining-=n;
    return 1;
}

static Value fn_pinned_esm(int argc,Value *argv){
    if(argc!=2 || !g_server.configured || !g_server.local_only || g_server.running) return hajimu_bool(false);
    // Even the first failed installation must not expose files via fallback.
    g_server.esm_only=1;
    if(!hw_esm_string(&argv[0],HW_MAX_PATH-1) || argv[1].type!=VALUE_ARRAY ||
       argv[1].array.length<=0 || argv[1].array.length>HW_ESM_COUNT || !argv[1].array.elements)
        return hajimu_bool(false);
    HwEsmSet *next=calloc(1,sizeof(*next));
    if(!next) return hajimu_bool(false);
    char root[HW_MAX_PATH];
    memcpy(root,argv[0].string.data,(size_t)argv[0].string.byte_length);
    root[argv[0].string.byte_length]=0;
    size_t remaining=HW_ESM_TOTAL_BYTES;
    for(int i=0;i<argv[1].array.length;i++){
        if(!hw_esm_load(next,&remaining,root,&argv[1].array.elements[i])){
            hw_esm_free(next);return hajimu_bool(false);
        }
    }
    hw_esm_free(g_server.esm);
    g_server.esm=next;
    return hajimu_bool(true);
}

// Only matching manifest entries are ever returned for the reserved namespace.
// Keep the headers set by the app's middleware (especially Content-Security-Policy).
static void hw_esm_response(const HttpRequest *req,HttpResponse *resp){
    free(resp->body);
    resp->body=NULL;
    resp->body_length=0;
    resp->status_code=404;
    snprintf(resp->content_type,sizeof(resp->content_type),"text/plain; charset=utf-8");
    if(req->method!=METHOD_HEAD && req->method!=METHOD_GET){
        resp->status_code=405;response_set_header(resp,"Allow","GET, HEAD");return;
    }
    if(!g_server.esm) return;
    const char *name=req->path+strlen(HW_ESM_PREFIX);
    for(size_t i=0;i<g_server.esm->count;i++){
        const HwEsm *entry=&g_server.esm->entries[i];
        if(strcmp(name,entry->path)) continue;
        resp->status_code=200;
        snprintf(resp->content_type,sizeof(resp->content_type),"application/javascript; charset=utf-8");
        response_set_body(resp,entry->bytes,entry->length);
        if(!resp->body) resp->status_code=503;
        return;
    }
}
#endif
