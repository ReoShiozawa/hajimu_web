#include <assert.h>
#include <math.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>
#ifndef _WIN32
#include <strings.h>
#endif
#define HW_MAX_BODY (4u*1024u*1024u)
#define HW_MAX_HEADERS 64
#define HW_MAX_HEADER_VALUE 4096
#include "../src/http_framing.h"
#include "../src/json_validate.h"
/* 公開 API の入力契約を、ネットワーク接続なしで検証する。 */
static int local(const char *request, const char *origin) {
    size_t length = 0; int chunks = 0, expect = 0;
    return hw_framing(request,strlen(request),&length,&chunks,&expect,HW_MAX_BODY) &&
           hw_local_headers(request,strlen(request),origin);
}

int main(void){
    assert(hw_json_validate("{\"日本語\": [1e-2,null,true,\"\\ud83d\\ude00\"]}",strlen("{\"日本語\": [1e-2,null,true,\"\\ud83d\\ude00\"]}")));
    const char *invalid[]={"[1,]","01","true false","{x:1}","\"\\uD800\"","\"x\n\"","1e10000","\\\"","\"\xc0\xaf\""};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++)
        assert(!hw_json_validate(invalid[i],strlen(invalid[i])));
    const char *site = "http://127.0.0.1:54321";
    assert(local("GET / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\r\n",site));
    assert(local("HEAD / HTTP/1.1\r\nhost: 127.0.0.1:54321\r\n\r\n",site));
    assert(local("POST / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nOrigin: http://127.0.0.1:54321\r\n\r\n",site));
    assert(local("POST / HTTP/1.1\r\nHost: 127.0.0.1:80\r\nOrigin: http://127.0.0.1\r\n\r\n","http://127.0.0.1"));
    assert(!local("GET / HTTP/1.1\r\n\r\n",site));
    assert(!local("GET / HTTP/1.1\r\nHost: 127.0.0.1:54322\r\n\r\n",site));
    assert(!local("GET / HTTP/1.1\r\nHost: test.example\r\n\r\n",site));
    assert(!local("GET / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nOrigin: null\r\n\r\n",site));
    assert(!local("GET / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nHost: 127.0.0.1:54321\r\n\r\n",site));
    assert(!local("POST / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nOrigin: http://127.0.0.1:54321\r\nOrigin: http://127.0.0.1:54321\r\n\r\n",site));
    assert(!local("POST / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\r\n",site));
    const char headers[]="POST /submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
    size_t n=0;int chunked=0,expect=0;
    assert(hw_framing(headers,strlen(headers),&n,&chunked,&expect,HW_MAX_BODY) && n==5 && !chunked && expect);
    const char transfer[]="POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(hw_framing(transfer,strlen(transfer),&n,&chunked,&expect,HW_MAX_BODY) && chunked && !expect);
    const char wire[]="3\r\nABC\r\n3;x=1\r\nD\0F\r\n0\r\nExample: test\r\n\r\n";
    HWChunks cursor={0};
    for(size_t i=0;i<sizeof(wire)-1;i++) assert(!hw_chunks(wire,i,&cursor,NULL,HW_MAX_BODY));
    assert(hw_chunks(wire,sizeof(wire)-1,&cursor,NULL,HW_MAX_BODY)==1 && cursor.decoded==6);
    char out[6];HWChunks copy={0};
    assert(hw_chunks(wire,sizeof(wire)-1,&copy,out,HW_MAX_BODY)==1 && !memcmp(out,"ABCD\0F",6));
}
