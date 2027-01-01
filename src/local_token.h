#ifndef HWEB_LOCAL_TOKEN_H
#define HWEB_LOCAL_TOKEN_H
#define HW_LOCAL_TOKEN_HEADER "X-Hajimu-Token"
#define HW_LOCAL_TOKEN_LENGTH 64

// Explicit opt-in for native local apps. Secret is supplied by the trusted
// host, not manufactured from a revision or exposed as a page/cookie/URL.
static int hw_local_token_shape(const char *text,size_t length){
    if(!text || length!=HW_LOCAL_TOKEN_LENGTH) return 0;
    for(size_t i=0;i<length;i++){
        unsigned char c=(unsigned char)text[i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
    }
    return 1;
}
static int hw_local_token_match(const char *value,const char *expected){
    // Only fixed-length candidates reach the comparison; no early return
    // based on individual matching secret bytes.
    volatile unsigned diff=0;
    for(size_t i=0;i<HW_LOCAL_TOKEN_LENGTH;i++)
        diff|=(unsigned char)value[i]^(unsigned char)expected[i];
    return diff==0;
}
// The caller first checks full framing, exact Host/Origin and duplicate
// headers. Token in a body, query, cookie, or trailer is never considered.
static int hw_local_write_authorized(const char *raw,size_t header,const char *secret){
    const char *end=raw+header;
    const char *next=hw_crlf(raw,header);
    if(!next) return 0;
    if(((size_t)(next-raw)>=4 && !memcmp(raw,"GET ",4)) ||
       ((size_t)(next-raw)>=5 && !memcmp(raw,"HEAD ",5))) return 1;
    if(!secret[0]) return 0; // Failed initial configuration remains closed.
    for(const char *p=next+2;p<end;p=next+2){
        next=hw_crlf(p,(size_t)(end-p));
        if(!next || next==p) return 0;
        const char *colon=memchr(p,':',(size_t)(next-p));
        if(!colon) return 0;
        if(!hw_equal(p,(size_t)(colon-p),HW_LOCAL_TOKEN_HEADER)) continue;
        const char *value=colon+1,*stop=next;
        while(value<stop && (*value==' '||*value=='\t')) ++value;
        while(stop>value && (stop[-1]==' '||stop[-1]=='\t')) --stop;
        return (size_t)(stop-value)==HW_LOCAL_TOKEN_LENGTH &&
               hw_local_token_match(value,secret);
    }
    return 0;
}
#endif
