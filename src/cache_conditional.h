#ifndef HWEB_CACHE_CONDITIONAL_H
#define HWEB_CACHE_CONDITIONAL_H
// If-None-Match on GET/HEAD uses weak comparison. Parse the entire list so a
// malformed trailing fragment does not become a valid cache hit. Tags may
// contain a comma inside a quoted opaque value.
static const char *hw_skip_ows(const char *p){while(*p==' '||*p=='\t')++p;return p;}
static const char *hw_etag_end(const char *p){
    if(p[0]=='W'&&p[1]=='/')p+=2;
    if(*p++!='"')return NULL;
    while(*p && *p!='"'){
        unsigned char c=(unsigned char)*p++;
        if(c<0x21||c==0x7f)return NULL;
    }
    return *p=='"'?p+1:NULL;
}
static const char *hw_etag_value(const char *p){return p[0]=='W'&&p[1]=='/'?p+2:p;}
static int hw_etag_matches(const char *condition,const char *etag){
    if(!condition||!etag||!*etag)return 0;
    const char *tag=hw_etag_value(etag),*tag_end=hw_etag_end(etag);
    if(!tag_end||*tag_end)return 0;
    const char *p=hw_skip_ows(condition);
    if(*p=='*')return *hw_skip_ows(p+1)==0;
    int match=0;
    while(*p){
        const char *value=hw_etag_value(p),*end=hw_etag_end(p);
        if(!end)return 0;
        if(end-value==tag_end-tag && !memcmp(value,tag,(size_t)(end-value)))match=1;
        p=hw_skip_ows(end);
        if(!*p)return match;
        if(*p++!=',')return 0;
        p=hw_skip_ows(p);
        if(!*p)return 0;
    }
    return 0;
}
#endif
