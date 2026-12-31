#ifndef HAJIMU_WEB_JSON_VALIDATE_H
#define HAJIMU_WEB_JSON_VALIDATE_H

/* JSON の構文のみを検証する。型スキーマ、オブジェクトの業務規則は別途確認する。
 * 入力をコピーせず、深さ 48、全体の値数 262144 で探索量を制限する。 */
typedef struct {
    const unsigned char *p, *end;
    size_t values;
} HWJson;

static void hw_json_space(HWJson *j) {
    while(j->p<j->end && strchr(" \t\r\n", *j->p) && *j->p) j->p++;
}

static int hw_json_take(HWJson *j, unsigned char c) {
    if(j->p==j->end || *j->p!=c) return 0;
    j->p++;
    return 1;
}

static int hw_json_hex(HWJson *j, unsigned *value) {
    unsigned n=0;
    for(int i=0;i<4;i++) {
        if(j->p==j->end) return 0;
        unsigned char c=*j->p++;
        int d=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
        if(d<0) return 0;
        n=n*16+(unsigned)d;
    }
    *value=n;
    return 1;
}

/* Unicode スカラ値: 過長形式・サロゲート・範囲外は許さない。 */
static int hw_json_utf8(HWJson *j, unsigned c) {
    unsigned code, minimum;
    int more;
    if(c>=0xc2 && c<=0xdf) { more=1; code=c&31; minimum=0x80; }
    else if(c>=0xe0 && c<=0xef) { more=2; code=c&15; minimum=0x800; }
    else if(c>=0xf0 && c<=0xf4) { more=3; code=c&7; minimum=0x10000; }
    else return 0;
    while(more--) {
        if(j->p==j->end || (*j->p&0xc0)!=0x80) return 0;
        code=(code<<6)|(*j->p++&63);
    }
    return code>=minimum && code<=0x10ffff && !(code>=0xd800&&code<=0xdfff);
}

static int hw_json_string(HWJson *j) {
    if(!hw_json_take(j,'"')) return 0;
    while(j->p<j->end) {
        unsigned c=*j->p++;
        if(c=='"') return 1;
        if(c<32) return 0;
        if(c>=128) { if(!hw_json_utf8(j,c)) return 0; continue; }
        if(c!='\\') continue;
        if(j->p==j->end) return 0;
        c=*j->p++;
        if(c!='u') { if(!c || !strchr("\"\\/bfnrt",(int)c)) return 0; continue; }
        unsigned point;
        if(!hw_json_hex(j,&point)) return 0;
        if(point>=0xd800&&point<=0xdbff) {
            if(!hw_json_take(j,'\\') || !hw_json_take(j,'u') || !hw_json_hex(j,&point) ||
                point<0xdc00 || point>0xdfff) return 0;
        } else if(point>=0xdc00&&point<=0xdfff) return 0;
    }
    return 0;
}

static int hw_json_digits(HWJson *j) {
    const unsigned char *begin=j->p;
    while(j->p<j->end&&*j->p>='0'&&*j->p<='9') j->p++;
    return j->p>begin;
}

static int hw_json_number(HWJson *j) {
    const unsigned char *begin=j->p;
    hw_json_take(j,'-');
    if(!hw_json_take(j,'0') && !hw_json_digits(j)) return 0;
    if(hw_json_take(j,'.') && !hw_json_digits(j)) return 0;
    if(hw_json_take(j,'e')||hw_json_take(j,'E')) {
        if(!hw_json_take(j,'+')) hw_json_take(j,'-');
        if(!hw_json_digits(j)) return 0;
    }
    /* 実数へ変換不能な値を API に通さない。長い数値も予算超過として拒否。 */
    size_t n=(size_t)(j->p-begin);
    if(!n||n>128) return 0;
    char text[129];
    memcpy(text,begin,n); text[n]=0;
    char *end;
    double v=strtod(text,&end);
    return end==text+n && isfinite(v);
}

static int hw_json_value(HWJson *j, unsigned depth) {
    hw_json_space(j);
    if(j->p==j->end || depth>48 || ++j->values>262144) return 0;
    unsigned c=*j->p;
    if(c=='"') return hw_json_string(j);
    if(c=='{' || c=='[') {
        int object=c=='{';
        unsigned end=object?'}':']';
        j->p++; hw_json_space(j);
        if(hw_json_take(j,end)) return 1;
        for(;;) {
            hw_json_space(j);
            if(object) {
                if(!hw_json_string(j)) return 0;
                hw_json_space(j);
                if(!hw_json_take(j,':')) return 0;
            }
            if(!hw_json_value(j,depth+1)) return 0;
            hw_json_space(j);
            if(hw_json_take(j,end)) return 1;
            if(!hw_json_take(j,',')) return 0;
        }
    }
    const char *literal=c=='t'?"true":c=='f'?"false":c=='n'?"null":NULL;
    if(literal) {
        size_t n=strlen(literal);
        if((size_t)(j->end-j->p)<n || memcmp(j->p,literal,n)) return 0;
        j->p+=n; return 1;
    }
    return hw_json_number(j);
}

static int hw_json_validate(const char *text,size_t length) {
    if(!text) return 0;
    const unsigned char *p=(const unsigned char *)text;
    HWJson j={p,p+length,0};
    if(!hw_json_value(&j,0)) return 0;
    hw_json_space(&j);
    return j.p==j.end;
}

#endif
