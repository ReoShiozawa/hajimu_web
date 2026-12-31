#ifndef HAJIMU_WEB_JSON_TO_VALUE_H
#define HAJIMU_WEB_JSON_TO_VALUE_H

/* First pass validates grammar/UTF-8/budgets. Second pass decodes into a
 * fresh Hajimu-owned value tree; no truncated keys, no duplicate names. */
static int hw_json_to_string(HWJson *j,Value *out) {
    const unsigned char *begin=j->p;
    HWJson end=*j;
    if(!hw_json_string(&end)) return 0;
    char *decoded=malloc((size_t)(end.p-begin));
    if(!decoded) return 0;
    j->p++;
    size_t written=0;
    while(j->p<end.p-1){
        unsigned char c=*j->p++;
        if(c!='\\'){decoded[written++]=(char)c;continue;}
        c=*j->p++;
        if(c=='u'){
            unsigned point;
            if(!hw_json_hex(j,&point)){free(decoded);return 0;}
            if(point>=0xd800&&point<=0xdbff){
                unsigned tail;
                if(!hw_json_take(j,'\\')||!hw_json_take(j,'u')||!hw_json_hex(j,&tail)){
                    free(decoded);return 0;
                }
                point=0x10000+((point-0xd800)<<10)+(tail-0xdc00);
            }
            /* Hajimuの辞書キーと文字列の既存C APIにNULを持ち込まない。 */
            if(!point){free(decoded);return 0;}
            if(point<128) decoded[written++]=(char)point;
            else if(point<0x800){
                decoded[written++]=(char)(0xc0|(point>>6));
                decoded[written++]=(char)(0x80|(point&63));
            }else if(point<0x10000){
                decoded[written++]=(char)(0xe0|(point>>12));
                decoded[written++]=(char)(0x80|((point>>6)&63));
                decoded[written++]=(char)(0x80|(point&63));
            }else{
                decoded[written++]=(char)(0xf0|(point>>18));
                decoded[written++]=(char)(0x80|((point>>12)&63));
                decoded[written++]=(char)(0x80|((point>>6)&63));
                decoded[written++]=(char)(0x80|(point&63));
            }
        }else{
            if(c=='n') c='\n'; else if(c=='r') c='\r'; else if(c=='t') c='\t';
            else if(c=='b') c='\b'; else if(c=='f') c='\f';
            decoded[written++]=(char)c;
        }
    }
    decoded[written]=0;
    Value v={0};v.type=VALUE_STRING;
    v.string.data=decoded;v.string.byte_length=(int)written;
    v.string.capacity=(int)(end.p-begin);
    for(size_t i=0;i<written;i++)
        if(((unsigned char)decoded[i]&0xc0)!=0x80) v.string.char_length++;
    j->p=end.p;*out=v;return 1;
}

static int hw_json_compare_key(const void *x,const void *y) {
    return strcmp(*(char * const *)x,*(char * const *)y);
}

static int hw_json_decode_value(HWJson *j, Value *out);
static int hw_json_decode_collection(HWJson *j,Value *out,int object){
    Value collection={0};
    collection.type=object?VALUE_DICT:VALUE_ARRAY;
    j->p++;
    unsigned char end=object?'}':']';
    hw_json_space(j);
    if(hw_json_take(j,end)){
        if(!object){
            collection.array.elements=calloc(4,sizeof(Value));
            if(!collection.array.elements) return 0;
            collection.array.capacity=4;
        }
        *out=collection;return 1;
    }
    int n=0,capacity=0;
    for(;;){
        hw_json_space(j);
        if(n==capacity){
            int grown=capacity?capacity*2:4;
            Value *values=object?collection.dict.values:collection.array.elements;
            Value *new_values=realloc(values,(size_t)grown*sizeof(Value));
            if(!new_values) goto fail;
            if(object){
                collection.dict.values=new_values;
                char **keys=realloc(collection.dict.keys,(size_t)grown*sizeof(char*));
                if(!keys) goto fail;
                collection.dict.keys=keys;collection.dict.capacity=grown;
            }else{collection.array.elements=new_values;collection.array.capacity=grown;}
            capacity=grown;
        }
        Value key=hajimu_null(),value=hajimu_null();
        if(object){
            if(!hw_json_to_string(j,&key)) goto fail;
            hw_json_space(j);
            if(!hw_json_take(j,':')){free_request(key);goto fail;}
        }
        if(!hw_json_decode_value(j,&value)){free_request(key);goto fail;}
        if(object){
            collection.dict.keys[n]=key.string.data;
            collection.dict.values[n]=value;
            collection.dict.length=n+1;
        }else{
            collection.array.elements[n]=value;collection.array.length=n+1;
        }
        n++;hw_json_space(j);
        if(hw_json_take(j,end)) break;
        if(!hw_json_take(j,',')) goto fail;
    }
    /* キーの全文を保持し、元の順序を変更せずに重複を検査する。 */
    if(object&&n>1){
        char **sorted=malloc((size_t)n*sizeof(char*));if(!sorted) goto fail;
        memcpy(sorted,collection.dict.keys,(size_t)n*sizeof(char*));
        qsort(sorted,(size_t)n,sizeof(char*),hw_json_compare_key);
        int distinct=1;
        for(int i=1;i<n;i++) if(!strcmp(sorted[i],sorted[i-1])){distinct=0;break;}
        free(sorted);if(!distinct) goto fail;
    }
    *out=collection;return 1;
fail:
    free_request(collection);return 0;
}

static int hw_json_decode_value(HWJson *j,Value *out){
    hw_json_space(j);
    if(j->p==j->end) return 0;
    unsigned char c=*j->p;
    if(c=='"') return hw_json_to_string(j,out);
    if(c=='{'||c=='[') return hw_json_decode_collection(j,out,c=='{');
    if(c=='t'){j->p+=4;*out=hajimu_bool(true);return 1;}
    if(c=='f'){j->p+=5;*out=hajimu_bool(false);return 1;}
    if(c=='n'){j->p+=4;*out=hajimu_null();return 1;}
    const unsigned char *begin=j->p;
    if(!hw_json_number(j)) return 0;
    size_t count=(size_t)(j->p-begin);
    char number[129];memcpy(number,begin,count);number[count]=0;
    double value=strtod(number,NULL);
    /* 任意精度の整数型ではない。整数の範囲を超える値は文字列等で運ぶ。 */
    if(!strpbrk(number,".eE") && fabs(value)>9007199254740991.0) return 0;
    *out=hajimu_number(value);return 1;
}
static int hw_json_as_value(const char *text,size_t length,Value *out){
    if(length>HW_MAX_CONFIGURED_BODY||!hw_json_validate(text,length)) return 0;
    HWJson j={(const unsigned char*)text,(const unsigned char*)text+length,0};
    return hw_json_decode_value(&j,out);
}
#endif
