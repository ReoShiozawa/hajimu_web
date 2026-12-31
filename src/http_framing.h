#ifndef HAJIMU_WEB_FRAMING_H
#define HAJIMU_WEB_FRAMING_H
/* Headers are parsed once; the chunk cursor resumes at the next incomplete
 * chunk, so normal segmentation does not repeatedly walk the whole body. */
typedef struct {
    size_t cursor, decoded;
    int trailers;
    unsigned trailer_count;
} HWChunks;
static const char *hw_crlf(const char *s,size_t n) {
    const char *p=memchr(s,'\r',n);
    return p && (size_t)(p-s)+1<n && p[1]=='\n'?p:NULL;
}
static int hw_equal(const char *p,size_t n,const char *word){
    return n==strlen(word) && strncasecmp(p,word,n)==0;
}
static int hw_framing(const char *raw,size_t header,size_t *declared,int *chunks,int *expect,size_t limit){
    const char *end=raw+header, *next=hw_crlf(raw,header);
    if(!next || memchr(raw,0,header)) return 0;
    const char *p=next+2;
    int seen=0, count=0;
    *declared=0;*chunks=0;*expect=0;
    while(p<end){
        next=hw_crlf(p,(size_t)(end-p));
        if(!next || (size_t)(next-p)>=HW_MAX_HEADER_VALUE) return 0;
        if(next==p) return next+2==end;
        if(++count>HW_MAX_HEADERS) return 0;
        const char *colon=memchr(p,':',(size_t)(next-p));
        if(!colon || colon==p || colon-p>=256) return 0;
        for(const char *q=p;q<colon;q++)
            if(!isalnum((unsigned char)*q) && !strchr("!#$%&'*+-.^_`|~",*q)) return 0;
        const char *value=colon+1,*stop=next;
        while(value<stop && (*value==' '||*value=='\t')) ++value;
        while(stop>value && (stop[-1]==' '||stop[-1]=='\t')) --stop;
        if(hw_equal(p,(size_t)(colon-p),"Content-Length")){
            if(seen || *chunks || value==stop) return 0;
            seen=1;
            for(;value<stop;value++){
                if(*value<'0'||*value>'9') return 0;
                unsigned d=(unsigned)(*value-'0');
                if(d>limit || *declared>(limit-d)/10u) return -1;
                *declared=*declared*10u+d;
            }
        } else if(hw_equal(p,(size_t)(colon-p),"Transfer-Encoding")){
            if(seen || *chunks || !hw_equal(value,(size_t)(stop-value),"chunked")) return 0;
            *chunks=1;
        } else if(hw_equal(p,(size_t)(colon-p),"Expect")){
            if(!hw_equal(value,(size_t)(stop-value),"100-continue")) return 0;
            *expect=1;
        }
        p=next+2;
    }
    return 0;
}
/* 呼び出し元が構文を検査済みのヘッダーだけを渡す。Host/Origin を辞書化する前に
 * 個数・値を検査する。通常の GET/HEAD ではブラウザが Origin を送らないことがある。 */
static int hw_local_headers(const char *raw, size_t header, const char *origin) {
    const char *end = raw + header;
    const char *next = hw_crlf(raw, header);
    if (!next || strncmp(origin, "http://", 7) != 0) return 0;
    const char *authority = origin + 7;
    int read_only = (size_t)(next - raw) >= 4 && memcmp(raw, "GET ", 4) == 0;
    read_only |= (size_t)(next - raw) >= 5 && memcmp(raw, "HEAD ", 5) == 0;
    int hosts = 0, origins = 0, count=0;
    const char *names[HW_MAX_HEADERS];
    size_t sizes[HW_MAX_HEADERS];
    for (const char *p = next + 2; p < end; p = next + 2) {
        next = hw_crlf(p, (size_t)(end-p));
        if (!next) return 0;
        if (next == p) return hosts == 1 && (origins == 1 || read_only);
        const char *colon = memchr(p, ':', (size_t)(next-p));
        if (!colon || count>=HW_MAX_HEADERS) return 0;
        for(int i=0;i<count;i++)
            if(sizes[i]==(size_t)(colon-p)&&strncasecmp(names[i],p,sizes[i])==0) return 0;
        names[count]=p; sizes[count++]=(size_t)(colon-p);
        /* 受信時に折り返しや制御文字を解釈し直さない。 */
        for (const char *q = colon + 1; q < next; ++q)
            if (((unsigned char)*q < 32 && *q != '\t') || (unsigned char)*q == 127) return 0;
        const char *value = colon + 1, *stop = next;
        while (value < stop && (*value == ' ' || *value == '\t')) ++value;
        while (value < stop && (stop[-1] == ' ' || stop[-1] == '\t')) --stop;
        size_t size = (size_t)(stop-value);
        if (hw_equal(p,(size_t)(colon-p),"Host")) {
            if (++hosts != 1) return 0;
            if (size == strlen(authority) && memcmp(value,authority,size) == 0) continue;
            if (strcmp(authority,"127.0.0.1") == 0 && hw_equal(value,size,"127.0.0.1:80")) continue;
            return 0;
        }
        if (hw_equal(p,(size_t)(colon-p),"Origin")) {
            if (++origins != 1 || size != strlen(origin) || memcmp(value,origin,size) != 0) return 0;
        }
    }
    return 0;
}
/* 1 = complete, 0 = await more bytes, -1 = invalid, -2 = over limit. Optional output is a
 * separately sized buffer used on a second pass; input may contain NUL. */
static int hw_chunks(const char *body,size_t length,HWChunks *s,char *output,size_t limit){
    while(s->cursor<=length){
        const char *p=body+s->cursor;
        size_t avail=length-s->cursor;
        const char *line=hw_crlf(p,avail);
        if(!line) return avail>HW_MAX_HEADER_VALUE?-1:0;
        size_t line_size=(size_t)(line-p);
        if(line_size>=HW_MAX_HEADER_VALUE) return -1;
        if(s->trailers){
            s->cursor+=line_size+2;
            if(!line_size) return 1;
            if(++s->trailer_count>HW_MAX_HEADERS || !memchr(p,':',line_size)) return -1;
            continue;
        }
        const char *q=p;
        size_t size=0;
        for(;q<line && *q!=';';++q){
            unsigned char c=(unsigned char)*q;
            int digit=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
            if(digit<0) return -1;
            if((unsigned)digit>limit || size>(limit-(unsigned)digit)/16u) return -2;
            size=size*16u+(unsigned)digit;
        }
        if(q==p) return -1;
        if(size>limit-s->decoded) return -2;
        if(!size){s->cursor+=line_size+2;s->trailers=1;continue;}
        if(avail-line_size-2<size+2) return 0;
        const char *data=line+2;
        if(data[size]!='\r' || data[size+1]!='\n') return -1;
        if(output) memcpy(output+s->decoded,data,size);
        s->decoded+=size;
        s->cursor+=line_size+2+size+2;
    }
    return 0;
}
#endif
