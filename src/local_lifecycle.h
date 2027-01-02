#ifndef HWEB_LOCAL_LIFECYCLE_H
#define HWEB_LOCAL_LIFECYCLE_H

/* 所有者スレッドの協調巡回。実ジョブの状態・プロセス・世代はアプリの
 * hajimu_jobs等に任せる。Web側で第二の監督やworkerを生成しない。 */
static double hw_owner_clock_ms(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec*1000.0+ts.tv_nsec/1000000.0;
}
static int hw_owner_socket_mode(socket_t fd,int nonblocking){
#ifdef _WIN32
    u_long mode=nonblocking?1:0;
    return ioctlsocket(fd,FIONBIO,&mode)==0;
#else
    int flags=fcntl(fd,F_GETFL,0);
    return flags>=0&&fcntl(fd,F_SETFL,nonblocking?flags|O_NONBLOCK:flags&~O_NONBLOCK)==0;
#endif
}
static Value fn_owner_lifecycle(int argc,Value *argv){
    if(argc!=3 || !g_server.configured || !g_server.local_only || g_server.running ||
       g_server.max_threads!=0 || !hajimu_runtime_available() || !release_result ||
       argv[0].type!=VALUE_NUMBER || argv[1].type!=VALUE_NUMBER ||
       (argv[2].type!=VALUE_FUNCTION && argv[2].type!=VALUE_BUILTIN)) return hajimu_bool(false);
    const double interval=argv[0].number,drain=argv[1].number;
    if(!(interval>=10&&interval<=1000&&drain>=1&&drain<=30000) ||
        interval!=(int)interval||drain!=(int)drain) return hajimu_bool(false);
    for(int i=0;i<g_server.route_count;i++)
        if(g_server.routes[i].is_wildcard==2)return hajimu_bool(false);
    g_server.owner_interval=(int)interval;
    g_server.owner_drain=(int)drain;
    g_server.owner_callback=argv[2];
    return hajimu_bool(true);
}

// 呼出中、HTTPリクエスト文脈は存在しない。直前のソケットに出力できない。
static int hw_owner_invoke(const char *phase){
    RequestContext *previous=get_ctx();
    pthread_setspecific(g_ctx_key,NULL);
    Value argument=hajimu_string(phase);
    Value result=hajimu_call(&g_server.owner_callback,1,&argument);
    int ok=result.type==VALUE_BOOL?(result.boolean?1:0):-1;
    free_request(argument);
    release_result(&result);
    pthread_setspecific(g_ctx_key,previous);
    return ok;
}
static int hw_owner_tick(void){
    if(g_shutdown)return 0;
    const double now=hw_owner_clock_ms();
    if(now<g_server.owner_next_tick)return 1;
    int ok=hw_owner_invoke("running");
    g_server.owner_next_tick=hw_owner_clock_ms()+g_server.owner_interval;
    if(ok<=0){
        if(ok<0)g_server.owner_failed=1;
        g_shutdown=1;
    }
    return !g_shutdown;
}

// 受信待ちでも、メインスレッドで次の巡回時刻までしかブロックしない。
// 応答送信中やユーザーの計算中の強制中断・リアルタイム性は保証しない。
static int hw_owner_wait_readable(socket_t fd,double deadline){
#ifndef _WIN32
    if(fd<0||fd>=FD_SETSIZE)return -1;
#endif
    while(hw_owner_tick()){
        double now=hw_owner_clock_ms();
        if(now>=deadline)return 0;
        double ms=g_server.owner_next_tick-now;
        if(deadline-now<ms)ms=deadline-now;
        if(ms<0)ms=0;
        if(ms>1000)ms=1000;
        struct timeval tv={0,(long)ceil(ms*1000.0)};
        if(tv.tv_usec>=1000000){tv.tv_sec=1;tv.tv_usec=0;}
        fd_set reads;FD_ZERO(&reads);FD_SET(fd,&reads);
#ifdef _WIN32
        int ready=select(0,&reads,NULL,NULL,&tv);
        if(ready<0&&WSAGetLastError()!=WSAEINTR)return -1;
#else
        int ready=select(fd+1,&reads,NULL,NULL,&tv);
        if(ready<0&&errno!=EINTR)return -1;
#endif
        if(ready>0)return 1;
    }
    return -1;
}
static int hw_owner_drain(void){
    const double deadline=hw_owner_clock_ms()+g_server.owner_drain;
    for(;;){
        int ok=hw_owner_invoke("stopping");
        if(ok==1)return 1;
        if(ok<0||hw_owner_clock_ms()>=deadline)return 0;
        double delay=deadline-hw_owner_clock_ms();
        if(delay>g_server.owner_interval)delay=g_server.owner_interval;
        if(delay>0)hjp_sleep_us((unsigned int)ceil(delay*1000));
    }
}
#endif
