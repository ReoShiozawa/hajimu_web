#ifndef HWEB_ESM_MANIFEST_H
#define HWEB_ESM_MANIFEST_H
/* Trusted SHA-256 pins are supplied by the app, not read from the mutable asset
 * directory. Use standard OS/library hashing only. No hash provider = no mount. */
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
static int hw_asset_sha256(const void *data,size_t n,unsigned char out[32]){
    return CC_SHA256(data,(CC_LONG)n,out)!=NULL;
}
#elif defined(_WIN32)
static int hw_asset_sha256(const void *data,size_t n,unsigned char out[32]){
    BCRYPT_ALG_HANDLE alg=NULL;
    BCRYPT_HASH_HANDLE hash=NULL;
    int ok=BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)>=0 &&
           BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)>=0 &&
           BCryptHashData(hash,(PUCHAR)data,(ULONG)n,0)>=0 &&
           BCryptFinishHash(hash,out,32,0)>=0;
    if(hash) BCryptDestroyHash(hash);
    if(alg) BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}
#elif defined(__linux__)
/* Optional system OpenSSL 3. Keep existing web applications usable without
 * libcrypto, including the musl build. Never substitute a weaker checksum. */
#include <dlfcn.h>
typedef struct ossl_lib_ctx_st HwOsslCtx;
typedef int (*HwQDigest)(HwOsslCtx*,const char*,const char*,const void*,size_t,unsigned char*,size_t*);
static int hw_asset_sha256(const void *data,size_t n,unsigned char out[32]){
    void *lib=dlopen("libcrypto.so.3",RTLD_NOW|RTLD_LOCAL);
    if(!lib) return 0;
    HwQDigest digest=(HwQDigest)dlsym(lib,"EVP_Q_digest");
    size_t written=0;
    int ok=digest && digest(NULL,"SHA256",NULL,data,n,out,&written)==1 && written==32;
    dlclose(lib);
    return ok;
}
#else
static int hw_asset_sha256(const void *data,size_t n,unsigned char out[32]){
    (void)data;(void)n;(void)out;return 0;
}
#endif

#define HW_ESM_COUNT 128
#define HW_ESM_PATH 256
#define HW_ESM_FILE_BYTES (1024u*1024u)
#define HW_ESM_TOTAL_BYTES (8u*1024u*1024u)
#define HW_ESM_PREFIX "/__esm/"
typedef struct { char path[HW_ESM_PATH]; char *bytes; int length; } HwEsm;
typedef struct { size_t count; HwEsm entries[HW_ESM_COUNT]; } HwEsmSet;

static void hw_esm_free(HwEsmSet *set){
    if(!set) return;
    for(size_t i=0;i<set->count;i++) free(set->entries[i].bytes);
    free(set);
}

static int hw_esm_name(const char *p,size_t n){
    if(n<5 || n>=HW_ESM_PATH || memcmp(p+n-4,".mjs",4)) return 0;
    int segment_start=1;
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)p[i];
        if(c=='/'){
            if(segment_start) return 0;
            segment_start=1;
        }else{
            if(segment_start && c=='.') return 0;
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
                 c=='.'||c=='_'||c=='-')) return 0;
            segment_start=0;
        }
    }
    return !segment_start;
}
static int hw_pin_decode(const char *s,size_t len,unsigned char out[32]){
    if(len!=64) return 0;
    for(size_t i=0;i<64;i++){
        int c=(unsigned char)s[i],digit;
        if(c>='0'&&c<='9') digit=c-'0';
        else if(c>='a'&&c<='f') digit=c-'a'+10;
        else return 0;
        if((i&1)==0) out[i/2]=(unsigned char)(digit<<4);
        else out[i/2]|=(unsigned char)digit;
    }
    return 1;
}
#endif
