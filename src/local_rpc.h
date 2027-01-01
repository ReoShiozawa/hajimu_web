#ifndef HWEB_LOCAL_RPC_H
#define HWEB_LOCAL_RPC_H

// 明示的に登録したローカル専用ルートのみ有効。従来の文字列APIとは別。
// 通信上は純粋なバイト列なので、JSONやCPUのバイト順に依存しない。
#define HW_RPC_PREFIX "/__rpc/"
#define HW_RPC_PREFIX_LEN (sizeof(HW_RPC_PREFIX)-1)
#define HW_RPC_BYTES (1024*1024)
#define HW_RPC_GENERATION 64

static int hw_rpc_identifier(const Value *val,int max,int allow_slash){
    if(val->type!=VALUE_STRING || val->string.byte_length<=0 ||
       val->string.byte_length>max || !val->string.data) return 0;
    int last_slash=0;
    for(int i=0;i<val->string.byte_length;i++){
        unsigned char c=(unsigned char)val->string.data[i];
        if(c=='/' && allow_slash){
            if((i && last_slash) || i+1==val->string.byte_length) return 0;
            last_slash=1;
        }else{
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'))
                return 0;
            last_slash=0;
        }
    }
    return 1;
}

static Route *hw_rpc_find(const char *path){
    for(int i=0;i<g_server.route_count;i++){
        Route *route=&g_server.routes[i];
        if(route->rpc_generation[0] && !strcmp(path,route->pattern)) return route;
    }
    return NULL;
}

static Value fn_binary_rpc(int argc,Value *argv){
    if(argc!=4 || !g_server.configured || !g_server.local_only || g_server.running ||
       g_server.route_count>=HW_MAX_ROUTES || !hajimu_runtime_available() || !release_result ||
       !hw_rpc_identifier(&argv[0],HW_MAX_PATH-1,1) ||
       !hw_rpc_identifier(&argv[1],HW_RPC_GENERATION,0) ||
       argv[0].string.byte_length<=(int)HW_RPC_PREFIX_LEN ||
       memcmp(argv[0].string.data,HW_RPC_PREFIX,HW_RPC_PREFIX_LEN) ||
       argv[2].type!=VALUE_NUMBER ||
       (argv[3].type!=VALUE_FUNCTION && argv[3].type!=VALUE_BUILTIN)) return hajimu_bool(false);
    double limit=argv[2].number;
    if(!(limit>=1 && limit<=HW_RPC_BYTES) || limit!=(int)limit) return hajimu_bool(false);
    char path[HW_MAX_PATH];
    memcpy(path,argv[0].string.data,(size_t)argv[0].string.byte_length);
    path[argv[0].string.byte_length]=0;
    if(hw_rpc_find(path)) return hajimu_bool(false);

    Route *route=&g_server.routes[g_server.route_count++];
    memset(route,0,sizeof(*route));
    // RPCの登録名は絶対パス。既存のルートグループ設定は適用しない。
    memcpy(route->pattern,path,(size_t)argv[0].string.byte_length+1);
    memcpy(route->rpc_generation,argv[1].string.data,(size_t)argv[1].string.byte_length);
    route->rpc_limit=(int)limit;
    route->method=METHOD_POST;
    route->has_callback=1;
    route->callback_func=argv[3];
    g_server.rpc_enabled=1;
    return hajimu_bool(true);
}

// Host/OriginとHTTPフレーム検証の後、セッションやユーザー処理より前に呼ぶ。
// 世代違い・未知ルート・過大な本文はアプリに渡さない。
static int hw_rpc_guard(const Route *route,const HttpRequest *req,const char *raw,size_t size){
    if(!route) return 404;
    if(req->method!=METHOD_POST) return 405;
    const size_t path_length=strlen(route->pattern);
    // 生のパスも登録名と完全一致すること。クエリや別表記は不可。
    if(size<5+path_length+1 || memcmp(raw,"POST ",5) ||
       memcmp(raw+5,route->pattern,path_length) || raw[5+path_length]!=' ') return 400;
    const char *generation=get_header(req,"X-Hajimu-Generation");
    if(!generation || strcmp(generation,route->rpc_generation)) return 409;
    const char *media=get_header(req,"Content-Type");
    if(!media || strcasecmp(media,"application/octet-stream") || get_header(req,"Content-Encoding"))
        return 415;
    if(req->body_length>route->rpc_limit) return 413;
    return 0;
}

static Value hw_rpc_bytes(const HttpRequest *req){
    // 互換性のあるI32ベクトルで0〜255を表す。1バイトごとのValue生成を避ける。
    const int count=req->body_length;
    int capacity=count?count:1;
    int32_t *data=malloc((size_t)capacity*sizeof(*data));
    if(!data) return hajimu_null();
    for(int i=0;i<count;i++) data[i]=(unsigned char)req->body[i];
    Value bytes={0};
    bytes.type=VALUE_NUMERIC_ARRAY;
    bytes.numeric_array.dtype=NUMERIC_DTYPE_I32;
    bytes.numeric_array.data=data;
    bytes.numeric_array.length=count;
    bytes.numeric_array.capacity=capacity;
    return bytes;
}

static void hw_rpc_clear_generation(HttpResponse *resp){
    // ミドルウェアが同名ヘッダーを設定しても、RPC自身だけが世代を確定する。
    int j=0;
    for(int i=0;i<resp->header_count;i++){
        if(!strcasecmp(resp->headers[i].key,"X-Hajimu-Generation")) continue;
        if(i!=j) resp->headers[j]=resp->headers[i];
        j++;
    }
    resp->header_count=j;
}

static void hw_rpc_call(Route *route,HttpRequest *req,HttpResponse *resp){
    hw_rpc_clear_generation(resp);
    free(resp->body);
    resp->body=NULL;
    resp->body_length=0;
    resp->status_code=500;
    snprintf(resp->content_type,sizeof(resp->content_type),"application/octet-stream");

    pthread_mutex_lock(&g_server.callback_mutex);
    if(g_shutdown){
        resp->status_code=503;
    }else{
        Value input=hw_rpc_bytes(req);
        if(input.type==VALUE_NUMERIC_ARRAY){
            // コールバックは値だけを返す。通常のHTTP応答・送信操作を隠し、
            // 実行後は入力メモリを保持しない。
            RequestContext *ctx=get_ctx();
            HttpRequest *old_req=ctx->req;
            HttpResponse *old_resp=ctx->resp;
            socket_t old_fd=ctx->fd;
            ctx->req=NULL;ctx->resp=NULL;ctx->fd=INVALID_SOCK;
            Value result=hajimu_call(&route->callback_func,1,&input);
            ctx->req=old_req;ctx->resp=old_resp;ctx->fd=old_fd;
            free(input.numeric_array.data);

            int n=result.type==VALUE_NUMERIC_ARRAY?result.numeric_array.length:-1;
            if(g_shutdown) resp->status_code=503;
            else if(n>=0 && n<=route->rpc_limit &&
                    result.numeric_array.dtype==NUMERIC_DTYPE_I32 &&
                    result.numeric_array.capacity>=n &&
                    (!n || result.numeric_array.data)){
                const int32_t *values=result.numeric_array.data;
                char *body=malloc((size_t)n+1);
                if(body){
                    int valid=1;
                    for(int i=0;i<n;i++){
                        if(values[i]<0 || values[i]>255){valid=0;break;}
                        body[i]=(char)(unsigned char)values[i];
                    }
                    // 全要素が妥当と分かってから本文を設定する。
                    if(valid && resp->header_count<HW_MAX_RESP_HEADERS && !g_shutdown){
                        body[n]=0;
                        resp->body=body;
                        resp->body_length=n;
                        resp->status_code=200;
                        response_set_header(resp,"X-Hajimu-Generation",route->rpc_generation);
                    }else{
                        free(body);
                        if(g_shutdown) resp->status_code=503;
                    }
                }
            }
            release_result(&result);
        }
    }
    pthread_mutex_unlock(&g_server.callback_mutex);
}
#endif
