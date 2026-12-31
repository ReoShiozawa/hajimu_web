/* Exercise the real converter and the cleanup path under ASan/UBSan. */
#include <assert.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "hajimu_plugin.h"
#define HW_MAX_CONFIGURED_BODY (16 * 1024 * 1024)
static void free_request(Value value){
    if(value.type==VALUE_STRING) free(value.string.data);
    else if(value.type==VALUE_ARRAY){
        for(int i=0;i<value.array.length;i++) free_request(value.array.elements[i]);
        free(value.array.elements);
    }else if(value.type==VALUE_DICT){
        for(int i=0;i<value.dict.length;i++){
            free(value.dict.keys[i]);free_request(value.dict.values[i]);
        }
        free(value.dict.keys);free(value.dict.values);
    }
}
#include "../src/json_validate.h"
#include "../src/json_to_value.h"

int main(void){
    Value value=hajimu_null();
    const char document[]="{\"items\":[\"\\ud83d\\ude00\",null,42,[],{}]}";
    assert(hw_json_as_value(document,strlen(document),&value));
    assert(value.type==VALUE_DICT && value.dict.length==1);
    Value list=value.dict.values[0];
    assert(list.type==VALUE_ARRAY && list.array.length==5);
    assert(strcmp(list.array.elements[0].string.data,"😀")==0);
    assert(list.array.elements[0].string.char_length==1);
    free_request(value);
    const char *invalid[]={"{\"x\":1,\"\\u0078\":2}","[\"valid\",\"\\u0000\"]",
                           "{\"first\":{\"a\":true},\"next\":9007199254740992}",
                           "[1,2,]","\"\\uDC00\""};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
        value=hajimu_null();
        assert(!hw_json_as_value(invalid[i],strlen(invalid[i]),&value));
        free_request(value);
    }
    return 0;
}
