/**
 * hajimu_web — はじむ用 HTTP ウェブサーバープラグイン v5.0
 *
 * Python の Flask / Node.js の Express に相当する本格的な HTTP サーバー。
 * 統一拡張子 .hjp（Hajimu Plugin）でクロスプラットフォーム対応。
 *
 * === v5.0 新機能 ===
 *   - Keep-Alive 持続接続ループ（実際のソケット再利用）
 *   - マルチスレッド化（スレッドプール + コールバックミューテックス）
 *   - 動的リダイレクト（コールバック内 res.redirect()）
 *   - JSON解析 VALUE_DICT 統一（オブジェクト → 辞書型）
 *   - headers VALUE_DICT 統一（全フィールド辞書アクセス可）
 *   - パス限定ミドルウェア（app.use('/api', fn) 対応）
 *   - Chunked Transfer Encoding（res.write() / res.end()）
 *   - Range リクエスト（206 Partial Content / 動画シーク）
 *   - コンテンツネゴシエーション（req.accepts()）
 *   - エラーミドルウェアチェーン（複数エラーハンドラ）
 *   - オプショナルパラメータ（:id? 構文）
 *   - Trust Proxy（X-Forwarded-For / X-Forwarded-Proto）
 *   - 複数静的ファイルディレクトリ / ディレクトリ一覧
 *   - コールバック内テンプレート描画
 *   - res.append() / res.location() / res.download()
 *
 * === v4.0 機能 ===
 *   - ユーザー定義ミドルウェア（はじむ関数ミドルウェア）
 *   - レスポンスAPI強化（JSON送信 / ファイル送信 / テキスト送信 / HTML送信）
 *   - セッション管理（インメモリセッションストア + Cookie）
 *   - gzip 圧縮（zlib / Accept-Encoding 自動判定）
 *   - ファイルアップロード（multipart/form-data パース）
 *   - HTTPS/TLS（OpenSSL 条件コンパイル）
 *   - SSE（Server-Sent Events / pthread）
 *   - エラーハンドリングコールバック（動的エラーハンドラ関数）
 *   - リクエストバリデーション
 *   - ルーターマウント
 *
 * === v3.0 機能 ===
 *   - コールバック関数ハンドラ（はじむ関数をルートハンドラとして使用可能）
 *   - Cookie 設定 / 削除（Set-Cookie ヘッダー）
 *   - レスポンスヘッダー / ステータスコード / Content-Type 動的設定
 *   - JSON パーサー / ジェネレーター（解析・生成ユーティリティ）
 *   - レートリミッタミドルウェア（IP単位のレート制限）
 *
 * === v2.0 機能 ===
 *   - ミドルウェア / フィルタ機能（前後フック、チェーン実行、ロガー内蔵）
 *   - リクエストボディ自動解析（JSON / フォーム / テキスト自動判定）
 *   - 高度なルーティング（ワイルドカード, ルートグループ, 全メソッド対応）
 *   - テンプレートエンジン（変数展開 {{変数}}, 条件 {{#もし}}, ループ {{#各}}）
 *   - 静的ファイル配信強化（MIME 50種+, キャッシュヘッダー, ETag, 304対応）
 *   - エラーハンドリング強化（カスタムエラーページ, ステータス別ハンドラ）
 *   - レスポンスヘルパー（リダイレクト, CORS設定, カスタムヘッダー）
 *
 * コンパイル:
 *   macOS:  make
 *   Linux:  make
 *   Win:    make (MinGW)
 */

/* クロスプラットフォーム POSIX 拡張 */
#if defined(__linux__)
#  ifndef _GNU_SOURCE
#    define _GNU_SOURCE
#  endif
#  ifndef _POSIX_C_SOURCE
#    define _POSIX_C_SOURCE 200809L
#  endif
#elif defined(__APPLE__)
#  ifndef _DARWIN_C_SOURCE
#    define _DARWIN_C_SOURCE 1
#  endif
#endif

#include "hajimu_plugin.h"

/* hajimu_plugin_set_runtime デフォルト実装 */
HAJIMU_PLUGIN_EXPORT void hajimu_plugin_set_runtime(HajimuRuntime *rt) {
    __hajimu_runtime = rt;
}

// 本体とプラグインでCRTが異なるWindowsでも、確保した側で解放する。
static void (*release_result)(Value *);
HAJIMU_PLUGIN_EXPORT void hajimu_plugin_set_value_free(void (*release)(Value *)) {
    release_result=release;
}

// request_to_value が作成した木と、コールバック引数専用。借用値は渡さない。
static void free_request(Value value) {
    if (value.type==VALUE_STRING) free(value.string.data);
    else if (value.type==VALUE_ARRAY) {
        for (int i=0;i<value.array.length;i++) free_request(value.array.elements[i]);
        free(value.array.elements);
    } else if (value.type==VALUE_DICT) {
        for (int i=0;i<value.dict.length;i++) {
            free(value.dict.keys[i]);
            free_request(value.dict.values[i]);
        }
        free(value.dict.keys);
        free(value.dict.values);
    }
}

#include <errno.h>
#include <signal.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdarg.h>
#include <math.h>
#include <limits.h>
#include <pthread.h>
#include <zlib.h>

/* Number of bytes actually stored (excluding NUL). Safe to append repeatedly
 * in fixed buffers; unlike snprintf this never advances past the written end. */
static int stored_printf(char *dst,size_t capacity,const char *fmt,...){
    if(!capacity) return 0;
    va_list ap;va_start(ap,fmt);
    int wanted=vsnprintf(dst,capacity,fmt,ap);
    va_end(ap);
    if(wanted<0){dst[0]=0;return 0;}
    return (size_t)wanted<capacity?wanted:(int)(capacity-1);
}

/* ================================================================= */
/* プラットフォーム抽象化                                              */
/* ================================================================= */

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <bcrypt.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef SOCKET socket_t;
  #define INVALID_SOCK INVALID_SOCKET
  #define close_socket closesocket
  #define sock_errno WSAGetLastError()
  /* Windows ポリフィル */
  #include <sys/stat.h>
  #include <io.h>
  #ifndef S_ISDIR
  #  define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
  #endif
  static inline void hjp_sleep_us(unsigned int us) { Sleep(us / 1000 > 0 ? us / 1000 : 1); }
  /* strptime / timegm — Windows 簡易実装 */
  #include <time.h>
  static inline time_t timegm(struct tm *t) {
      time_t local = mktime(t);
      struct tm *gm = gmtime(&local);
      time_t diff = mktime(gm) - local;
      return local - diff;
  }
  static char *strptime(const char *s, const char *f, struct tm *t);  /* 前方宣言 */
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <unistd.h>
  #include <sys/stat.h>
  #include <sys/select.h>
  #include <strings.h>
  #include <fcntl.h>
  #include <dirent.h>
  typedef int socket_t;
  #define INVALID_SOCK (-1)
  #define close_socket close
  #define sock_errno errno
  static inline void hjp_sleep_us(unsigned int us) { usleep(us); }
#endif

/* ================================================================= */
/* 定数                                                               */
/* ================================================================= */

#define HW_MAX_ROUTES           256
#define HW_MAX_HEADERS          64
#define HW_MAX_PATH             2048
#define HW_MAX_HEADER_VALUE     4096
#define HW_MAX_BODY             (4 * 1024 * 1024)
#define HW_MAX_CONFIGURED_BODY  (16 * 1024 * 1024)
#define HW_MAX_LOCAL_FILE       (128L * 1024 * 1024)
#define HW_READ_BUF             8192
#define HW_MAX_PARAMS           32
#define HW_MAX_QUERY_PARAMS     32
#define HW_STATIC_BUF           (64 * 1024)
#define HW_MAX_MIDDLEWARES      32
#define HW_MAX_ERROR_HANDLERS   16
#define HW_MAX_GROUPS           32
#define HW_MAX_RESP_HEADERS     32
#define HW_MAX_TEMPLATE_VARS    64
#define HW_TEMPLATE_BUF         (256 * 1024)
#define HW_MAX_SESSIONS         256
#define HW_SESSION_ID_LEN       64
#define HW_SESSION_MAX_VARS     32
#define HW_MAX_UPLOADS          16
#define HW_UPLOAD_MAX_SIZE      (16 * 1024 * 1024)
#define HW_MAX_SSE_CLIENTS      64
#define HW_MAX_THREADS          64
#define HW_MAX_STATIC_DIRS      8
#define HW_MAX_ERROR_CALLBACKS  8

/* HTTP メソッド */
typedef enum {
    METHOD_GET = 0,
    METHOD_POST,
    METHOD_PUT,
    METHOD_DELETE,
    METHOD_PATCH,
    METHOD_OPTIONS,
    METHOD_HEAD,
    METHOD_ALL,
    METHOD_UNKNOWN,
} HttpMethod;

/* ================================================================= */
/* データ構造                                                         */
/* ================================================================= */

typedef struct {
    char key[256];
    char value[HW_MAX_HEADER_VALUE];
} KVPair;

typedef enum {
    BODY_NONE = 0,
    BODY_TEXT,
    BODY_JSON,
    BODY_FORM,
} BodyType;

typedef struct {
    BodyType type;
    char    *raw;
    int      raw_length;
    KVPair   fields[HW_MAX_QUERY_PARAMS];
    int      field_count;
} ParsedBody;

typedef struct {
    char field_name[256];
    char filename[256];
    char content_type[128];
    char *data;
    int  data_len;
} UploadedFile;

typedef struct {
    HttpMethod method;
    char       path[HW_MAX_PATH];
    char       raw_query[HW_MAX_PATH];
    char       http_version[16];
    KVPair     headers[HW_MAX_HEADERS];
    int        header_count;
    char      *body;
    int        body_length;
    ParsedBody parsed_body;
    KVPair     params[HW_MAX_PARAMS];
    int        param_count;
    KVPair     query[HW_MAX_QUERY_PARAMS];
    int        query_count;
    char       client_ip[64];
    KVPair     cookies[HW_MAX_QUERY_PARAMS];
    int        cookie_count;
    UploadedFile  uploads[HW_MAX_UPLOADS];
    int           upload_count;
    char          session_id[HW_SESSION_ID_LEN];
} HttpRequest;

typedef struct {
    int    status_code;
    char   content_type[256];
    KVPair headers[HW_MAX_RESP_HEADERS];
    int    header_count;
    char  *body;
    int    body_length;
    int    sent;
    int    chunked_started;   /* v5.4: チャンク転送状態 (per-response) */
    /* v5.2: res.locals — ミドルウェア→ハンドラ間のデータ共有 */
    KVPair locals[HW_MAX_QUERY_PARAMS];
    int    local_count;
} HttpResponse;

typedef enum {
    MW_LOGGER = 0,
    MW_CORS,
    MW_SECURITY,
    MW_JSON_PARSE,
    MW_FORM_PARSE,
    MW_STATIC_CACHE,
    MW_RATE_LIMIT,
    MW_USER_CALLBACK,
    MW_COMPRESSION,
    MW_SESSION,
    MW_CUSTOM,
} MiddlewareType;

typedef struct {
    MiddlewareType type;
    char   name[64];
    int    enabled;
    int  (*before)(HttpRequest *req, HttpResponse *resp);
    void (*after)(HttpRequest *req, HttpResponse *resp);
    Value  callback_func;      /* MW_USER_CALLBACK 用 */
    char   path[HW_MAX_PATH];  /* パス限定ミドルウェア (v5.0) */
    int    has_path;           /* パス指定あり */
} Middleware;

typedef struct {
    HttpMethod method;
    char       pattern[HW_MAX_PATH];
    int        has_static_response;
    int        static_status;
    char       static_content_type[128];
    char      *static_body;
    int        static_body_len;
    Value    (*c_handler)(const HttpRequest *req);
    int        is_wildcard;
    int        has_callback;       /* はじむ関数コールバック */
    Value      callback_func;      /* VALUE_FUNCTION */
    char       rpc_generation[65]; // fixed application-supplied release/document generation
    int        rpc_limit;
    char       redirect_location[HW_MAX_PATH]; /* v5.1: 静的リダイレクトのLocation */
} Route;

typedef struct {
    int   status_code;
    char  content_type[128];
    char *body;
    int   body_len;
} ErrorHandler;

typedef struct {
    char prefix[HW_MAX_PATH];
    int  active;
} RouteGroup;

typedef struct {
    char key[256];
    char value[HW_MAX_HEADER_VALUE];
} TemplateVar;

typedef struct {
    char   id[HW_SESSION_ID_LEN];
    KVPair vars[HW_SESSION_MAX_VARS];
    int    var_count;
    time_t created;
    time_t last_access;
    int    active;
} Session;

typedef struct {
    socket_t fd;
    int      active;
    char     path[HW_MAX_PATH];
} SSEClient;

#include "esm_manifest.h"

typedef struct {
    HwEsmSet     *esm;
    int           esm_only;
    socket_t      listen_fd;
    int           port;     /* 起動前: 指定値。listen 後: OS が割り当てた実ポート。 */
    int           configured;
    int           local_only;
    int           owner_interval,owner_drain,owner_failed;
    double        owner_next_tick;
    Value         owner_callback;
    int           rpc_enabled;
    int           local_token_required;
    char          local_write_token[65]; // 32-byte secret as lowercase hex
    size_t        body_limit;
    char          local_origin[48];
    char          bind_address[16];
    int           tls_requested;
    int           running;
    Route         routes[HW_MAX_ROUTES];
    int           route_count;
    Middleware    middlewares[HW_MAX_MIDDLEWARES];
    int           middleware_count;
    ErrorHandler  error_handlers[HW_MAX_ERROR_HANDLERS];
    int           error_handler_count;
    RouteGroup    groups[HW_MAX_GROUPS];
    int           group_count;
    int           active_group;
    char          template_dir[HW_MAX_PATH];
    TemplateVar   template_globals[HW_MAX_TEMPLATE_VARS];
    int           template_global_count;
    char          static_dir[HW_MAX_PATH];
    int           static_cache_seconds;
    int           static_etag;
    int           cors_enabled;
    char          cors_origin[512];
    char          cors_methods[256];
    char          cors_headers[256];
    long long     total_requests;
    long long     error_count;
    /* レートリミッタ設定 */
    int           rate_limit_max;     /* ウィンドウあたり最大リクエスト数 */
    int           rate_limit_window;  /* 秒 */
    struct {
        char ip[64];
        int  count;
        time_t window_start;
    } rate_table[256];
    int           rate_table_count;
    /* セッション管理 */
    Session       sessions[HW_MAX_SESSIONS];
    int           session_count;
    int           session_timeout;       /* 秒 (default 1800) */
    int           session_enabled;
    /* エラーハンドラコールバック (v5.0: 配列) */
    Value         error_callbacks[HW_MAX_ERROR_CALLBACKS];
    int           error_callback_count;
    /* SSE */
    SSEClient     sse_clients[HW_MAX_SSE_CLIENTS];
    int           sse_client_count;
    pthread_mutex_t sse_mutex;
    /* Keep-Alive */
    int           keep_alive_enabled;
    int           keep_alive_timeout;    /* 秒 */
    int           keep_alive_max_requests;
    /* 圧縮 */
    int           compression_enabled;
    int           compression_min_size;  /* バイト (default 1024) */
    /* HTTPS */
    int           tls_enabled;
    char          tls_cert_path[HW_MAX_PATH];
    char          tls_key_path[HW_MAX_PATH];
    /* アップロード */
    char          upload_dir[HW_MAX_PATH];
    int           upload_max_size;
    /* v5.0: スレッドプール */
    int           max_threads;
    int           active_threads;
    int           active_streams;
    pthread_mutex_t thread_mutex;
    /* v5.0: コールバック保護 */
    pthread_mutex_t callback_mutex;
    /* v5.0: Trust Proxy */
    int           trust_proxy;
    /* v5.0: 複数静的ファイルディレクトリ */
    char          static_dirs_extra[HW_MAX_STATIC_DIRS][HW_MAX_PATH];
    int           static_dir_extra_count;
    /* v5.0: ディレクトリ一覧 */
    int           directory_listing;
    /* v5.1: セッション・レートリミッタ mutex */
    pthread_mutex_t session_mutex;
    pthread_mutex_t rate_mutex;
} WebServer;

static WebServer g_server = {.listen_fd = INVALID_SOCK};
static volatile sig_atomic_t g_shutdown = 0;

/* v5.4: スレッドローカルリクエストコンテキスト */
typedef struct {
    HttpResponse   *resp;
    HttpRequest    *req;
    socket_t        fd;
    char            session_id[HW_SESSION_ID_LEN];
    struct timespec request_start;
} RequestContext;

static pthread_key_t g_ctx_key;
static int g_ctx_key_initialized = 0;

static RequestContext *get_ctx(void) {
    return (RequestContext *)pthread_getspecific(g_ctx_key);
}
static HttpResponse *ctx_resp(void) {
    RequestContext *c = get_ctx(); return c ? c->resp : NULL;
}
static HttpRequest *ctx_req(void) {
    RequestContext *c = get_ctx(); return c ? c->req : NULL;
}
static socket_t ctx_fd(void) {
    RequestContext *c = get_ctx(); return c ? c->fd : INVALID_SOCK;
}
static char *ctx_session_id(void) {
    RequestContext *c = get_ctx(); return c ? c->session_id : NULL;
}

/* v5.0: スレッドプール用構造体 */
typedef struct {
    socket_t fd;
    struct sockaddr_in addr;
} ClientThreadArg;

static void handle_client(socket_t client_fd, struct sockaddr_in *addr);

static void *client_thread_func(void *arg) {
    ClientThreadArg *ca = (ClientThreadArg *)arg;
    handle_client(ca->fd, &ca->addr);
    free(ca);
    pthread_mutex_lock(&g_server.thread_mutex);
    g_server.active_threads--;
    pthread_mutex_unlock(&g_server.thread_mutex);
    return NULL;
}


/* ================================================================= */
/* ユーティリティ                                                     */
/* ================================================================= */

/* v5.2: グローバル変数 (前方宣言) */
static char g_log_format[64] = "default";

static const char *method_to_string(HttpMethod m) {
    switch (m) {
        case METHOD_GET:     return "GET";
        case METHOD_POST:    return "POST";
        case METHOD_PUT:     return "PUT";
        case METHOD_DELETE:  return "DELETE";
        case METHOD_PATCH:   return "PATCH";
        case METHOD_OPTIONS: return "OPTIONS";
        case METHOD_HEAD:    return "HEAD";
        case METHOD_ALL:     return "ALL";
        default:             return "UNKNOWN";
    }
}

static HttpMethod string_to_method(const char *s) {
    if (strcmp(s, "GET")     == 0) return METHOD_GET;
    if (strcmp(s, "POST")    == 0) return METHOD_POST;
    if (strcmp(s, "PUT")     == 0) return METHOD_PUT;
    if (strcmp(s, "DELETE")  == 0) return METHOD_DELETE;
    if (strcmp(s, "PATCH")   == 0) return METHOD_PATCH;
    if (strcmp(s, "OPTIONS") == 0) return METHOD_OPTIONS;
    if (strcmp(s, "HEAD")    == 0) return METHOD_HEAD;
    if (strcmp(s, "ALL") == 0 || strcmp(s, "*") == 0) return METHOD_ALL;
    return METHOD_UNKNOWN;
}

static void url_decode(const char *src, char *dst, int dst_size) {
    int di = 0;
    for (int i = 0; src[i] && di < dst_size - 1; i++) {
        if (src[i] == '%' && src[i+1] && src[i+2]) {
            /* v5.3: hex バリデーション + NUL バイト拒否 */
            if (!isxdigit((unsigned char)src[i+1]) ||
                !isxdigit((unsigned char)src[i+2])) {
                dst[di++] = src[i]; /* 不正 hex → % をそのまま出力 */
                continue;
            }
            char hex[3] = {src[i+1], src[i+2], '\0'};
            char decoded = (char)strtol(hex, NULL, 16);
            if (decoded == '\0') continue; /* NUL バイト除去 */
            dst[di++] = decoded;
            i += 2;
        } else if (src[i] == '+') {
            dst[di++] = ' ';
        } else {
            dst[di++] = src[i];
        }
    }
    dst[di] = '\0';
}

static int parse_query_string(const char *qs, KVPair *out, int max) {
    if (!qs || !*qs) return 0;
    int count = 0;
    char buf[HW_MAX_PATH];
    snprintf(buf, sizeof(buf), "%s", qs);
    char *saveptr = NULL;
    char *pair = strtok_r(buf, "&", &saveptr);
    while (pair && count < max) {
        char *eq = strchr(pair, '=');
        if (eq) {
            *eq = '\0';
            url_decode(pair, out[count].key, sizeof(out[count].key));
            url_decode(eq + 1, out[count].value, sizeof(out[count].value));
        } else {
            url_decode(pair, out[count].key, sizeof(out[count].key));
            out[count].value[0] = '\0';
        }
        count++;
        pair = strtok_r(NULL, "&", &saveptr);
    }
    return count;
}

static int parse_cookies(const char *cookie_str, KVPair *out, int max) {
    if (!cookie_str || !*cookie_str) return 0;
    int count = 0;
    char buf[HW_MAX_HEADER_VALUE];
    snprintf(buf, sizeof(buf), "%s", cookie_str);
    char *saveptr = NULL;
    char *pair = strtok_r(buf, ";", &saveptr);
    while (pair && count < max) {
        while (*pair == ' ') pair++;
        char *eq = strchr(pair, '=');
        if (eq) {
            *eq = '\0';
            snprintf(out[count].key, sizeof(out[count].key), "%s", pair);
            snprintf(out[count].value, sizeof(out[count].value), "%s", eq + 1);
            count++;
        }
        pair = strtok_r(NULL, ";", &saveptr);
    }
    return count;
}

static const char *get_header(const HttpRequest *req, const char *name) {
    for (int i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->headers[i].key, name) == 0)
            return req->headers[i].value;
    }
    return NULL;
}

/* ================================================================= */
/* MIME タイプ（50種+対応）                                            */
/* ================================================================= */

typedef struct { const char *ext; const char *mime; } MimeEntry;

static const MimeEntry MIME_TABLE[] = {
    {"html",  "text/html; charset=utf-8"},
    {"htm",   "text/html; charset=utf-8"},
    {"css",   "text/css; charset=utf-8"},
    {"js",    "application/javascript; charset=utf-8"},
    {"mjs",   "application/javascript; charset=utf-8"},
    {"json",  "application/json; charset=utf-8"},
    {"xml",   "application/xml; charset=utf-8"},
    {"txt",   "text/plain; charset=utf-8"},
    {"csv",   "text/csv; charset=utf-8"},
    {"md",    "text/markdown; charset=utf-8"},
    {"yaml",  "text/yaml; charset=utf-8"},
    {"yml",   "text/yaml; charset=utf-8"},
    {"ics",   "text/calendar"},
    {"png",   "image/png"},
    {"jpg",   "image/jpeg"},
    {"jpeg",  "image/jpeg"},
    {"gif",   "image/gif"},
    {"svg",   "image/svg+xml"},
    {"ico",   "image/x-icon"},
    {"webp",  "image/webp"},
    {"avif",  "image/avif"},
    {"bmp",   "image/bmp"},
    {"tiff",  "image/tiff"},
    {"tif",   "image/tiff"},
    {"woff",  "font/woff"},
    {"woff2", "font/woff2"},
    {"ttf",   "font/ttf"},
    {"otf",   "font/otf"},
    {"eot",   "application/vnd.ms-fontobject"},
    {"pdf",   "application/pdf"},
    {"doc",   "application/msword"},
    {"docx",  "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    {"xls",   "application/vnd.ms-excel"},
    {"xlsx",  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    {"ppt",   "application/vnd.ms-powerpoint"},
    {"pptx",  "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    {"zip",   "application/zip"},
    {"gz",    "application/gzip"},
    {"tar",   "application/x-tar"},
    {"7z",    "application/x-7z-compressed"},
    {"rar",   "application/x-rar-compressed"},
    {"mp3",   "audio/mpeg"},
    {"mp4",   "video/mp4"},
    {"webm",  "video/webm"},
    {"ogg",   "audio/ogg"},
    {"wav",   "audio/wav"},
    {"avi",   "video/x-msvideo"},
    {"mkv",   "video/x-matroska"},
    {"flac",  "audio/flac"},
    {"wasm",  "application/wasm"},
    {"map",   "application/json"},
    {"swf",   "application/x-shockwave-flash"},
    {"bin",   "application/octet-stream"},
    {NULL, NULL}
};

static const char *get_mime_type(const char *path) {
    const char *ext = strrchr(path, '.');
    if (!ext) return "application/octet-stream";
    ext++;
    for (int i = 0; MIME_TABLE[i].ext; i++) {
        if (strcasecmp(ext, MIME_TABLE[i].ext) == 0)
            return MIME_TABLE[i].mime;
    }
    return "application/octet-stream";
}

static void get_http_date(char *buf, int buf_size) {
    time_t now = time(NULL);
    struct tm gmt_buf;
    gmtime_r(&now, &gmt_buf);
    strftime(buf, buf_size, "%a, %d %b %Y %H:%M:%S GMT", &gmt_buf);
}

/* v5.3: HTMLエスケープヘルパー (XSS防止) */
static void html_escape(const char *src, char *dst, int dst_size) {
    int di = 0;
    for (int i = 0; src[i] && di < dst_size - 2; i++) {
        switch (src[i]) {
            case '<':  if (di + 4 < dst_size) { memcpy(dst+di, "&lt;", 4); di += 4; } break;
            case '>':  if (di + 4 < dst_size) { memcpy(dst+di, "&gt;", 4); di += 4; } break;
            case '&':  if (di + 5 < dst_size) { memcpy(dst+di, "&amp;", 5); di += 5; } break;
            case '"': if (di + 6 < dst_size) { memcpy(dst+di, "&quot;", 6); di += 6; } break;
            case '\'': if (di + 5 < dst_size) { memcpy(dst+di, "&#39;", 5); di += 5; } break;
            default:   dst[di++] = src[i]; break;
        }
    }
    dst[di] = '\0';
}

/* v5.3: JSONエスケープヘルパー (インジェクション防止) */
static void json_escape(const char *src, char *dst, int dst_size) {
    int di = 0;
    for (int i = 0; src[i] && di < dst_size - 2; i++) {
        switch (src[i]) {
            case '"':  if (di+2 < dst_size) { dst[di++] = '\\'; dst[di++] = '"'; } break;
            case '\\': if (di+2 < dst_size) { dst[di++] = '\\'; dst[di++] = '\\'; } break;
            case '\n': if (di+2 < dst_size) { dst[di++] = '\\'; dst[di++] = 'n'; } break;
            case '\r': if (di+2 < dst_size) { dst[di++] = '\\'; dst[di++] = 'r'; } break;
            case '\t': if (di+2 < dst_size) { dst[di++] = '\\'; dst[di++] = 't'; } break;
            default:   dst[di++] = src[i]; break;
        }
    }
    dst[di] = '\0';
}

/* v5.3: ヘッダーサニタイズ — CRLF インジェクション防止 */
static void sanitize_header_value(const char *src, char *dst, int dst_size) {
    int di = 0;
    for (int i = 0; src[i] && di < dst_size - 1; i++) {
        if (src[i] == '\r' || src[i] == '\n') continue;
        dst[di++] = src[i];
    }
    dst[di] = '\0';
}

/* v5.3: send() 全送信ラッパー (partial write 対応) */
static ssize_t send_all(socket_t fd, const void *data, size_t len, int flags) {
    const char *ptr = (const char *)data;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = send(fd, ptr, remaining, flags);
        if (n <= 0) return -1;
        ptr += n;
        remaining -= (size_t)n;
    }
    return (ssize_t)len;
}

static void generate_etag(FILE *file, long file_size, char *etag, int etag_size) {
    struct stat st;
    if (fstat(fileno(file), &st) != 0) return;
#if defined(__APPLE__)
    long ns=st.st_mtimespec.tv_nsec;
#elif defined(__linux__)
    long ns=st.st_mtim.tv_nsec;
#else
    long ns=0;
#endif
    snprintf(etag, etag_size, "W/\"%llx-%llx-%lx-%lx\"",
        (unsigned long long)st.st_ino,(unsigned long long)st.st_mtime,
        (unsigned long)ns,(unsigned long)file_size);
}

/* ================================================================= */
/* HTTP パーサー                                                      */
/* ================================================================= */

#include "http_framing.h"
#include "local_token.h"
#include "cache_conditional.h"
#include "json_validate.h"
#include "json_to_value.h"

static int parse_http_request(const char *raw, int raw_len, HttpRequest *req) {
    memset(req, 0, sizeof(*req));

    const char *line_end = strstr(raw, "\r\n");
    if (!line_end) return -1;

    char request_line[HW_MAX_PATH];
    int line_len = (int)(line_end - raw);
    if (line_len >= (int)sizeof(request_line)) return -1;
    memcpy(request_line, raw, line_len);
    request_line[line_len] = '\0';

    char method_str[16] = {0};
    char full_path[HW_MAX_PATH] = {0};
    if (sscanf(request_line, "%15s %2047s %15s",
               method_str, full_path, req->http_version) != 3)
        return -1;

    req->method = string_to_method(method_str);

    char *qmark = strchr(full_path, '?');
    if (qmark) {
        *qmark = '\0';
        snprintf(req->raw_query, sizeof(req->raw_query), "%s", qmark + 1);
        req->query_count = parse_query_string(
            req->raw_query, req->query, HW_MAX_QUERY_PARAMS);
    }
    url_decode(full_path, req->path, sizeof(req->path));

    /* ヘッダー解析 */
    const char *hp = line_end + 2;
    while (hp < raw + raw_len) {
        const char *he = strstr(hp, "\r\n");
        if (!he) break;
        if (he == hp) { hp = he + 2; break; }
        if (req->header_count < HW_MAX_HEADERS) {
            int hlen = (int)(he - hp);
            char hbuf[HW_MAX_HEADER_VALUE];
            if (hlen < (int)sizeof(hbuf)) {
                memcpy(hbuf, hp, hlen);
                hbuf[hlen] = '\0';
                char *colon = strchr(hbuf, ':');
                if (colon) {
                    *colon = '\0';
                    char *val = colon + 1;
                    while (*val == ' ') val++;
                    snprintf(req->headers[req->header_count].key,
                             256, "%s", hbuf);
                    snprintf(req->headers[req->header_count].value,
                             HW_MAX_HEADER_VALUE, "%s", val);
                    req->header_count++;
                }
            }
        }
        hp = he + 2;
    }

    /* The validated framing layer attaches the body once it is complete. */
    /* Cookie 解析 */
    const char *cookie_hdr = get_header(req, "Cookie");
    if (cookie_hdr) {
        req->cookie_count = parse_cookies(
            cookie_hdr, req->cookies, HW_MAX_QUERY_PARAMS);
    }
    return 0;
}

// Auth is the ingress boundary's decision. In opt-in mode do not pass its
// secret header into the generic request dictionary or header lookup APIs.
static void hw_hide_local_token(HttpRequest *req){
    int next=0;
    for(int i=0;i<req->header_count;i++){
        if(!strcasecmp(req->headers[i].key,HW_LOCAL_TOKEN_HEADER))continue;
        if(next!=i)req->headers[next]=req->headers[i];
        ++next;
    }
    for(int i=next;i<req->header_count;i++)memset(&req->headers[i],0,sizeof(req->headers[i]));
    req->header_count=next;
}

/* ================================================================= */
/* リクエストボディ自動解析                                            */
/* ================================================================= */

static void auto_parse_body(HttpRequest *req) {
    req->parsed_body.type = BODY_NONE;
    req->parsed_body.raw = req->body;
    req->parsed_body.raw_length = req->body_length;
    req->parsed_body.field_count = 0;

    if (!req->body || req->body_length == 0) return;

    const char *ct = get_header(req, "Content-Type");
    if (!ct) {
        /* Content-Type 未指定の場合、先頭文字で推測 */
        if (req->body[0] == '{' || req->body[0] == '[')
            req->parsed_body.type = BODY_JSON;
        else
            req->parsed_body.type = BODY_TEXT;
        return;
    }

    if (strstr(ct, "application/json") || strstr(ct, "text/json")) {
        req->parsed_body.type = BODY_JSON;
    } else if (strstr(ct, "application/x-www-form-urlencoded")) {
        req->parsed_body.type = BODY_FORM;
        req->parsed_body.field_count = parse_query_string(
            req->body, req->parsed_body.fields, HW_MAX_QUERY_PARAMS);
    } else {
        req->parsed_body.type = BODY_TEXT;
    }
}



/* ================================================================= */
/* セッション管理                                                      */
/* ================================================================= */

/* Use the platform CSPRNG or refuse to create the session. The fixed-length
 * identifier stays URL/cookie safe on all supported platforms. */
static int generate_session_id(char id[HW_SESSION_ID_LEN]) {
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned char random[HW_SESSION_ID_LEN-1];
#ifdef _WIN32
    if(BCryptGenRandom(NULL,random,(ULONG)sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0) return 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    arc4random_buf(random,sizeof(random));
#else
    FILE *src=fopen("/dev/urandom","rb");
    if(!src) return 0;
    size_t n=fread(random,1,sizeof(random),src);
    fclose(src);
    if(n!=sizeof(random)) return 0;
#endif
    for(size_t i=0;i<sizeof(random);i++) id[i]=alphabet[random[i]&63];
    id[sizeof(random)]=0;
    return 1;
}

/* These helpers run while holding session_mutex. Never retain a pointer to
 * a reusable slot after unlocking it. */
static Session *lookup_session_locked(const char *id,time_t now,int timeout){
    if(!id || !*id) return NULL;
    for(int i=0;i<g_server.session_count;i++){
        Session *s=&g_server.sessions[i];
        if(s->active && strcmp(s->id,id)==0){
            if(now-s->last_access>timeout){s->active=0;return NULL;}
            s->last_access=now;return s;
        }
    }
    return NULL;
}
static Session *allocate_session_locked(time_t now,int timeout,const char *id) {
    /* 期限切れセッションを回収 */
    for (int i = 0; i < g_server.session_count; i++) {
        if (g_server.sessions[i].active &&
            (now - g_server.sessions[i].last_access) > timeout)
            g_server.sessions[i].active = 0;
    }
    /* 空きスロット検索 */
    Session *s = NULL;
    for (int i = 0; i < g_server.session_count; i++) {
        if (!g_server.sessions[i].active) { s = &g_server.sessions[i]; break; }
    }
    if (!s && g_server.session_count < HW_MAX_SESSIONS)
        s = &g_server.sessions[g_server.session_count++];
    /* v5.4: 容量満杯時は最古セッションを強制期限切れ */
    if (!s) {
        int oldest = -1;
        time_t oldest_time = now;
        for (int i = 0; i < g_server.session_count; i++) {
            if (g_server.sessions[i].active &&
                g_server.sessions[i].last_access <= oldest_time) {
                oldest_time = g_server.sessions[i].last_access;
                oldest = i;
            }
        }
        if (oldest >= 0) {
            g_server.sessions[oldest].active = 0;
            s = &g_server.sessions[oldest];
        }
    }
    if (!s) return NULL;
    memset(s,0,sizeof(*s));
    memcpy(s->id,id,HW_SESSION_ID_LEN);
    s->created=s->last_access=now;s->active=1;
    return s;
}
static int acquire_session_id(const char *existing,int rotate,char out[HW_SESSION_ID_LEN]){
    int success=0;
    pthread_mutex_lock(&g_server.session_mutex);
    time_t now=time(NULL);
    int timeout=g_server.session_timeout>0?g_server.session_timeout:1800;
    Session *s=lookup_session_locked(existing,now,timeout);
    if(rotate || !s){
        char fresh[HW_SESSION_ID_LEN];
        if(!generate_session_id(fresh)) goto done;
        if(s){memcpy(s->id,fresh,sizeof(fresh));s->created=now;}
        else s=allocate_session_locked(now,timeout,fresh);
    }
    if(s){memcpy(out,s->id,HW_SESSION_ID_LEN);success=1;}
done:
    pthread_mutex_unlock(&g_server.session_mutex);
    return success;
}
static const char *session_get_var(Session *s, const char *key) {
    if (!s) return NULL;
    for (int i = 0; i < s->var_count; i++)
        if (strcmp(s->vars[i].key, key) == 0) return s->vars[i].value;
    return NULL;
}

static int session_set_var(Session *s, const char *key, const char *val) {
    if (!s) return 0;
    for (int i = 0; i < s->var_count; i++) {
        if (strcmp(s->vars[i].key, key) == 0) {
            snprintf(s->vars[i].value, HW_MAX_HEADER_VALUE, "%s", val);
            return 1;
        }
    }
    if (s->var_count >= HW_SESSION_MAX_VARS) return 0;
    snprintf(s->vars[s->var_count].key, 256, "%s", key);
    snprintf(s->vars[s->var_count].value, HW_MAX_HEADER_VALUE, "%s", val);
    s->var_count++;
    return 1;
}

static int session_delete_var(Session *s, const char *key) {
    if (!s) return 0;
    for (int i = 0; i < s->var_count; i++) {
        if (strcmp(s->vars[i].key, key) == 0) {
            for (int j = i; j < s->var_count - 1; j++)
                s->vars[j] = s->vars[j + 1];
            s->var_count--;
            return 1;
        }
    }
    return 0;
}

/* v5.4: スレッドセーフセッション操作 (TOCTOU防止) */
static int session_get_var_safe(const char *sid, const char *key,
                                char *out, int out_size) {
    if (!sid || !sid[0] || !key) return 0;
    pthread_mutex_lock(&g_server.session_mutex);
    for (int i = 0; i < g_server.session_count; i++) {
        if (g_server.sessions[i].active &&
            strcmp(g_server.sessions[i].id, sid) == 0) {
            g_server.sessions[i].last_access = time(NULL);
            const char *v = session_get_var(&g_server.sessions[i], key);
            if (v) {
                snprintf(out, out_size, "%s", v);
                pthread_mutex_unlock(&g_server.session_mutex);
                return 1;
            }
            pthread_mutex_unlock(&g_server.session_mutex);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_server.session_mutex);
    return 0;
}

static int session_set_var_safe(const char *sid, const char *key,
                                const char *val) {
    if (!sid || !sid[0] || !key || !val) return 0;
    pthread_mutex_lock(&g_server.session_mutex);
    for (int i = 0; i < g_server.session_count; i++) {
        if (g_server.sessions[i].active &&
            strcmp(g_server.sessions[i].id, sid) == 0) {
            g_server.sessions[i].last_access = time(NULL);
            int r = session_set_var(&g_server.sessions[i], key, val);
            pthread_mutex_unlock(&g_server.session_mutex);
            return r;
        }
    }
    pthread_mutex_unlock(&g_server.session_mutex);
    return 0;
}

static int session_delete_var_safe(const char *sid, const char *key) {
    if (!sid || !sid[0] || !key) return 0;
    pthread_mutex_lock(&g_server.session_mutex);
    for (int i = 0; i < g_server.session_count; i++) {
        if (g_server.sessions[i].active &&
            strcmp(g_server.sessions[i].id, sid) == 0) {
            g_server.sessions[i].last_access = time(NULL);
            int r = session_delete_var(&g_server.sessions[i], key);
            pthread_mutex_unlock(&g_server.session_mutex);
            return r;
        }
    }
    pthread_mutex_unlock(&g_server.session_mutex);
    return 0;
}

static int session_destroy_safe(const char *sid) {
    if (!sid || !sid[0]) return 0;
    pthread_mutex_lock(&g_server.session_mutex);
    for (int i = 0; i < g_server.session_count; i++) {
        if (g_server.sessions[i].active &&
            strcmp(g_server.sessions[i].id, sid) == 0) {
            g_server.sessions[i].active = 0;
            pthread_mutex_unlock(&g_server.session_mutex);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_server.session_mutex);
    return 0;
}

/* ================================================================= */
/* マルチパート解析（ファイルアップロード）                              */
/* ================================================================= */

static void parse_multipart_body(HttpRequest *req) {
    const char *ct = get_header(req, "Content-Type");
    if (!ct || !strstr(ct, "multipart/form-data")) return;

    const char *bstr = strstr(ct, "boundary=");
    if (!bstr) return;
    bstr += 9;

    char boundary[256];
    snprintf(boundary, sizeof(boundary), "--%s", bstr);
    char *bp = boundary + strlen(boundary) - 1;
    while (bp > boundary && (*bp == ' ' || *bp == ';' || *bp == '\r' || *bp == '\n'))
        *bp-- = '\0';
    int blen = (int)strlen(boundary);

    const char *p   = req->body;
    const char *end = req->body + req->body_length;

    while (p < end && req->upload_count < HW_MAX_UPLOADS) {
        const char *bs = strstr(p, boundary);
        if (!bs) break;
        bs += blen;
        if (*bs == '-' && *(bs+1) == '-') break;       /* 終端 */
        if (*bs == '\r') bs++;
        if (*bs == '\n') bs++;

        const char *hend = strstr(bs, "\r\n\r\n");
        if (!hend) break;

        char ph[4096];
        int hsize = (int)(hend - bs);
        if (hsize >= (int)sizeof(ph)) { p = hend + 4; continue; }
        memcpy(ph, bs, hsize);
        ph[hsize] = '\0';

        UploadedFile *uf = &req->uploads[req->upload_count];
        memset(uf, 0, sizeof(*uf));

        char *disp = strstr(ph, "Content-Disposition:");
        if (disp) {
            char *ns = strstr(disp, "name=\"");
            if (ns) {
                ns += 6;
                char *ne = strchr(ns, '"');
                if (ne) { int n = (int)(ne-ns); if(n>255)n=255;
                    memcpy(uf->field_name, ns, n); uf->field_name[n]='\0'; }
            }
            char *fs = strstr(disp, "filename=\"");
            if (fs) {
                fs += 10;
                char *fe = strchr(fs, '"');
                if (fe) { int n = (int)(fe-fs); if(n>255)n=255;
                    memcpy(uf->filename, fs, n); uf->filename[n]='\0'; }
            }
        }
        char *cts = strstr(ph, "Content-Type:");
        if (cts) {
            cts += 13; while (*cts == ' ') cts++;
            char *cte = strstr(cts, "\r\n");
            if (!cte) cte = ph + hsize;
            int n = (int)(cte-cts); if(n>127)n=127;
            memcpy(uf->content_type, cts, n); uf->content_type[n]='\0';
        }

        const char *ds = hend + 4;
        const char *de = strstr(ds, boundary);
        if (!de) break;
        if (de >= ds + 2 && *(de-1)=='\n' && *(de-2)=='\r') de -= 2;
        int dlen = (int)(de - ds);
        uf->data = (char *)malloc(dlen + 1);
        if (uf->data) {
            memcpy(uf->data, ds, dlen);
            uf->data[dlen] = '\0';
            uf->data_len = dlen;
        }
        req->upload_count++;
        p = de;
    }
}

/* ================================================================= */
/* Windows strptime 実装                                              */
/* ================================================================= */
#ifdef _WIN32
static char *strptime(const char *s, const char *fmt, struct tm *t) {
    /* 最小限実装: HTTP日付に必要なフォーマットのみ対応 */
    /* "%a, %d %b %Y %H:%M:%S GMT" など */
    (void)fmt;
    static const char *months[] = {
        "Jan","Feb","Mar","Apr","May","Jun",
        "Jul","Aug","Sep","Oct","Nov","Dec"
    };
    memset(t, 0, sizeof(*t));
    const char *p = s;
    /* 曜日をスキップ */
    while (*p && *p != ',') p++;
    if (*p == ',') p++;
    while (*p == ' ') p++;
    /* 日 */
    t->tm_mday = (int)strtol(p, (char **)&p, 10);
    while (*p == ' ') p++;
    /* 月名 */
    for (int i = 0; i < 12; i++) {
        if (strncasecmp(p, months[i], 3) == 0) { t->tm_mon = i; break; }
    }
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    /* 年 */
    t->tm_year = (int)strtol(p, (char **)&p, 10);
    if (t->tm_year >= 1900) t->tm_year -= 1900;
    while (*p == ' ') p++;
    /* 時刻 */
    t->tm_hour = (int)strtol(p, (char **)&p, 10); if (*p == ':') p++;
    t->tm_min  = (int)strtol(p, (char **)&p, 10); if (*p == ':') p++;
    t->tm_sec  = (int)strtol(p, (char **)&p, 10);
    return (char *)p;
}
#endif

/* ================================================================= */
/* gzip 圧縮                                                          */
/* ================================================================= */

static int gzip_compress(const char *input, int input_len,
                         char **output, int *output_len) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                     15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return 0;
    int max_out = deflateBound(&strm, input_len);
    *output = (char *)malloc(max_out);
    if (!*output) { deflateEnd(&strm); return 0; }
    strm.next_in  = (Bytef *)input;
    strm.avail_in = input_len;
    strm.next_out = (Bytef *)*output;
    strm.avail_out = max_out;
    if (deflate(&strm, Z_FINISH) != Z_STREAM_END) {
        free(*output); *output = NULL; deflateEnd(&strm); return 0;
    }
    *output_len = (int)strm.total_out;
    deflateEnd(&strm);
    return 1;
}

/* gzip を明示的に許した場合だけ圧縮。quality=0 は許可ではない。 */
static int accepts_gzip(const char *header) {
    if(!header) return 0;
    while(*header) {
        while(*header==' '||*header=='\t'||*header==',') header++;
        const char *end=strchr(header,','); if(!end) end=header+strlen(header);
        const char *semi=memchr(header,';',(size_t)(end-header));
        const char *stop=semi?semi:end;
        while(stop>header && (stop[-1]==' '||stop[-1]=='\t')) stop--;
        if(stop-header==4 && strncasecmp(header,"gzip",4)==0) {
            if(!semi) return 1;
            const char *q=semi+1; while(q<end && (*q==' '||*q=='\t')) q++;
            if(end-q<3 || q[0]!='q' || q[1]!='=') return 0;
            char *last;
            double quality=strtod(q+2,&last);
            while(last<end && (*last==' '||*last=='\t')) last++;
            return last==end && quality>0 && quality<=1;
        }
        header=end;
    }
    return 0;
}

static int should_compress(const HttpRequest *req, const HttpResponse *resp) {
    if (!g_server.compression_enabled) return 0;
    int min_sz = g_server.compression_min_size > 0
                 ? g_server.compression_min_size : 1024;
    if (!resp->body || resp->body_length < min_sz) return 0;
    const char *ae = get_header(req, "Accept-Encoding");
    if (!accepts_gzip(ae)) return 0;
    if (strstr(resp->content_type, "text/") ||
        strstr(resp->content_type, "application/json") ||
        strstr(resp->content_type, "application/javascript") ||
        strstr(resp->content_type, "application/xml"))
        return 1;
    return 0;
}

/* ================================================================= */
/* SSE（Server-Sent Events）                                          */
/* ================================================================= */

typedef struct {
    socket_t fd;
    Value callback_func;
    char path[HW_MAX_PATH];
} SSEThreadArg;

static void count_stream(int delta){
    pthread_mutex_lock(&g_server.thread_mutex);
    g_server.active_streams+=delta;
    pthread_mutex_unlock(&g_server.thread_mutex);
}
static void *sse_client_thread(void *arg) {
    SSEThreadArg *sa = (SSEThreadArg *)arg;
    int slot = -1;

    pthread_mutex_lock(&g_server.sse_mutex);
    for (int i = 0; i < HW_MAX_SSE_CLIENTS; i++) {
        if (!g_server.sse_clients[i].active) {
            g_server.sse_clients[i].fd = sa->fd;
            g_server.sse_clients[i].active = 1;
            snprintf(g_server.sse_clients[i].path, HW_MAX_PATH, "%s", sa->path);
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_server.sse_mutex);

    if (slot < 0) { close_socket(sa->fd); free(sa); count_stream(-1); return NULL; }

    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: keep-alive\r\n";
    send_all(sa->fd, hdr, strlen(hdr), 0);
    const char *end = g_server.local_only ? "\r\n" : "Access-Control-Allow-Origin: *\r\n\r\n";
    send_all(sa->fd, end, strlen(end), 0);

    if (hajimu_runtime_available() &&
        (sa->callback_func.type == VALUE_FUNCTION ||
         sa->callback_func.type == VALUE_BUILTIN)) {
        Value ev = hajimu_string("connected");
        pthread_mutex_lock(&g_server.callback_mutex);
        Value result=hajimu_call(&sa->callback_func, 1, &ev);
        if (release_result) release_result(&result);
        free_request(ev);
        pthread_mutex_unlock(&g_server.callback_mutex);
    }

    char buf[1];
    while (!g_shutdown) {
        struct timeval tv = {2, 0};
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sa->fd, &fds);
        int sel = select(sa->fd + 1, &fds, NULL, NULL, &tv);
        if (sel > 0) {
            int n = (int)recv(sa->fd, buf, 1, 0);
            if (n <= 0) break;
        }
    }

    pthread_mutex_lock(&g_server.sse_mutex);
    g_server.sse_clients[slot].active = 0;
    pthread_mutex_unlock(&g_server.sse_mutex);
    close_socket(sa->fd);
    free(sa);
    count_stream(-1);
    return NULL;
}

static void sse_send_to_path(const char *path, const char *event,
                              const char *data) {
    char msg[HW_MAX_HEADER_VALUE];
    int mlen;
    if (event && event[0])
        mlen = stored_printf(msg, sizeof(msg), "event: %s\ndata: %s\n\n", event, data);
    else
        mlen = stored_printf(msg, sizeof(msg), "data: %s\n\n", data);

    pthread_mutex_lock(&g_server.sse_mutex);
    for (int i = 0; i < HW_MAX_SSE_CLIENTS; i++) {
        if (g_server.sse_clients[i].active) {
            if (!path || !path[0] ||
                strcmp(g_server.sse_clients[i].path, path) == 0) {
                int n = (int)send_all(g_server.sse_clients[i].fd, msg, mlen, 0);
                if (n <= 0) shutdown(g_server.sse_clients[i].fd,2);
            }
        }
    }
    pthread_mutex_unlock(&g_server.sse_mutex);
}

/* ================================================================= */
/* ルーティング                                                       */
/* ================================================================= */

static int match_route(const Route *route, const char *path,
                       KVPair *params, int *param_count) {
    *param_count = 0;
    const char *pattern = route->pattern;

    /* ワイルドカードルート */
    if (route->is_wildcard) {
        int plen = (int)strlen(pattern);
        if (plen >= 2 && pattern[plen-1] == '*' && pattern[plen-2] == '/') {
            if (strncmp(pattern, path, plen - 1) == 0) return 1;
            if (strncmp(pattern, path, plen - 2) == 0 &&
                (int)strlen(path) == plen - 2) return 1;
        }
        return 0;
    }

    /* 完全一致 */
    if (strcmp(pattern, path) == 0) return 1;

    /* パラメータ付きルート :param / :param? (v5.0 オプショナル対応) */
    const char *pp = pattern;
    const char *rp = path;
    while (*pp && *rp) {
        if (*pp == ':') {
            pp++;
            char param_name[256] = {0};
            int ni = 0;
            while (*pp && *pp != '/' && *pp != '?' && ni < 255)
                param_name[ni++] = *pp++;
            param_name[ni] = '\0';
            int optional = (*pp == '?');
            if (optional) pp++;

            char param_val[HW_MAX_HEADER_VALUE] = {0};
            int vi = 0;
            while (*rp && *rp != '/' && vi < HW_MAX_HEADER_VALUE - 1)
                param_val[vi++] = *rp++;
            param_val[vi] = '\0';

            if (*param_count < HW_MAX_PARAMS) {
                snprintf(params[*param_count].key, 256, "%s", param_name);
                snprintf(params[*param_count].value,
                         HW_MAX_HEADER_VALUE, "%s", param_val);
                (*param_count)++;
            }
        } else {
            if (*pp != *rp) return 0;
            pp++;
            rp++;
        }
    }
    /* 残りパターンがオプショナルパラメータのみなら一致 */
    while (*pp == '/' || *pp == ':') {
        if (*pp == '/') pp++;
        if (*pp == ':') {
            pp++;
            while (*pp && *pp != '/' && *pp != '?') pp++;
            if (*pp == '?') { pp++; continue; }
            else return 0; /* 非オプショナル未充足 */
        }
    }
    return (*pp == '\0' && *rp == '\0');
}

static Route *find_route(HttpMethod method, const char *path,
                         HttpRequest *req) {
    /* パス 0: 通常ルート、パス 1: ワイルドカード */
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < g_server.route_count; i++) {
            Route *r = &g_server.routes[i];
            /* v5.2: HEAD は GET ルートにもマッチ */
            int method_match = (r->method == method) ||
                               (r->method == METHOD_ALL) ||
                               (method == METHOD_HEAD && r->method == METHOD_GET);
            if (!method_match) continue;
            if (pass == 0 && r->is_wildcard) continue;
            if (pass == 1 && !r->is_wildcard) continue;

            KVPair params[HW_MAX_PARAMS];
            int param_count = 0;
            if (match_route(r, path, params, &param_count)) {
                for (int j = 0;
                     j < param_count && req->param_count < HW_MAX_PARAMS;
                     j++) {
                    req->params[req->param_count] = params[j];
                    req->param_count++;
                }
                return r;
            }
        }
    }
    return NULL;
}

/* ================================================================= */
/* レスポンスビルダー                                                  */
/* ================================================================= */

static void response_init(HttpResponse *resp) {
    memset(resp, 0, sizeof(*resp));
    resp->status_code = 200;
    snprintf(resp->content_type, sizeof(resp->content_type),
             "text/html; charset=utf-8");
}

static void response_set_header(HttpResponse *resp,
                                const char *key, const char *value) {
    if (g_server.local_only && (strcasecmp(key,"Cache-Control")==0 ||
         strcasecmp(key,"Expires")==0 || strcasecmp(key,"Access-Control-Allow-Origin")==0)) return;
    if (resp->header_count >= HW_MAX_RESP_HEADERS) return;
    /* v5.3: CRLF インジェクション防止 */
    sanitize_header_value(key, resp->headers[resp->header_count].key, 256);
    sanitize_header_value(value, resp->headers[resp->header_count].value,
                          HW_MAX_HEADER_VALUE);
    resp->header_count++;
}

static void response_set_body(HttpResponse *resp,
                              const char *body, int length) {
    if(length<0 || (!body && length)) return;
    resp->body_length=0;
    if (resp->body) free(resp->body);
    resp->body = (char *)malloc((size_t)length + 1);
    if (resp->body) {
        if(length) memcpy(resp->body, body, (size_t)length);
        resp->body[length] = '\0';
        resp->body_length = length;
    }
}

static const char *status_text(int code) {
    switch (code) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 406: return "Not Acceptable";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 410: return "Gone";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 415: return "Unsupported Media Type";
        case 422: return "Unprocessable Entity";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "OK";
    }
}

static void send_response_obj(socket_t fd, HttpResponse *resp) {
    if (resp->sent) return;
    resp->sent = 1;

    char date[64];
    get_http_date(date, sizeof(date));

    /* v5.3: ヘッダーサイズを動的計算 (4096 固定 → 十分なバッファ) */
    int hdr_need = 512; /* 基本ヘッダー分 */
    for (int i = 0; i < resp->header_count; i++)
        hdr_need += (int)strlen(resp->headers[i].key) +
                    (int)strlen(resp->headers[i].value) + 8;
    if (hdr_need < 4096) hdr_need = 4096;
    char stack_header[4096];
    char *header = (hdr_need <= 4096) ? stack_header :
                   (char *)malloc(hdr_need);
    if (!header) return;

    /* v5.4: HTTP バージョンをリクエストに合わせる */
    HttpRequest *__req = ctx_req();
    const char *http_ver = (__req && strcmp(__req->http_version, "HTTP/1.0") == 0)
                            ? "HTTP/1.0" : "HTTP/1.1";
    /* v5.4: Connection ヘッダーを HTTP バージョンに対応 */
    const char *conn_val = "close";
    if (g_server.keep_alive_enabled) {
        if (__req && strcmp(__req->http_version, "HTTP/1.0") == 0) {
            const char *ch = __req ? get_header(__req, "Connection") : NULL;
            conn_val = (ch && strcasecmp(ch, "keep-alive") == 0)
                       ? "keep-alive" : "close";
        } else {
            conn_val = "keep-alive";
        }
    }

    int hlen = stored_printf(header, hdr_need,
        "%s %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %d\r\n"
        "Date: %s\r\n"
        "Server: hajimu_web/5.4\r\n"
        "Connection: %s\r\n",
        http_ver, resp->status_code, status_text(resp->status_code),
        resp->content_type, resp->body_length, date,
        conn_val);

    if(g_server.local_only)
        hlen += stored_printf(header + hlen, hdr_need - hlen,"Cache-Control: no-store\r\n");
    for (int i = 0; i < resp->header_count; i++) {
        hlen += stored_printf(header + hlen, hdr_need - hlen,
            "%s: %s\r\n", resp->headers[i].key, resp->headers[i].value);
    }
    hlen += stored_printf(header + hlen, hdr_need - hlen, "\r\n");

    send_all(fd, header, hlen, 0);
    /* v5.2: HEAD リクエストではボディを送信しない */
    int is_head = (__req && __req->method == METHOD_HEAD);
    if (resp->body && resp->body_length > 0 && !is_head)
        send_all(fd, resp->body, resp->body_length, 0);
    if (header != stack_header) free(header);
}

static void send_response(socket_t fd, int status_code,
                          const char *content_type,
                          const char *body, int body_len) {
    HttpResponse resp;
    response_init(&resp);
    resp.status_code = status_code;
    snprintf(resp.content_type, sizeof(resp.content_type),
             "%s", content_type);
    response_set_body(&resp, body, body_len);

    if (g_server.cors_enabled) {
        response_set_header(&resp, "Access-Control-Allow-Origin",
            g_server.cors_origin[0] ? g_server.cors_origin : "*");
        response_set_header(&resp, "Access-Control-Allow-Methods",
            g_server.cors_methods[0] ? g_server.cors_methods
            : "GET, POST, PUT, DELETE, PATCH, OPTIONS");
        response_set_header(&resp, "Access-Control-Allow-Headers",
            g_server.cors_headers[0] ? g_server.cors_headers
            : "Content-Type, Authorization, X-Requested-With");
    }

    send_response_obj(fd, &resp);
    if (resp.body) free(resp.body);
}

/* ================================================================= */
/* エラーハンドリング                                                  */
/* ================================================================= */

static void default_error_page(int status_code, char *buf, int buf_size) {
    const char *emoji = "?";
    switch (status_code) {
        case 400: emoji = "X"; break;
        case 401: emoji = "L"; break;
        case 403: emoji = "!"; break;
        case 404: emoji = "?"; break;
        case 405: emoji = "#"; break;
        case 408: emoji = "T"; break;
        case 413: emoji = "B"; break;
        case 429: emoji = "S"; break;
        case 500: emoji = "E"; break;
        case 502: emoji = "G"; break;
        case 503: emoji = "M"; break;
        default:  emoji = "X"; break;
    }
    snprintf(buf, buf_size,
        "<!DOCTYPE html>\n"
        "<html lang=\"ja\">\n"
        "<head><meta charset=\"utf-8\"><title>%d %s</title>\n"
        "<style>body{font-family:sans-serif;text-align:center;"
        "padding:50px;background:#f8f9fa;}"
        "h1{font-size:72px;margin:0;}h2{color:#333;margin:10px 0;}"
        "p{color:#666;font-size:18px;}"
        ".container{max-width:600px;margin:0 auto;}"
        "a{color:#007bff;text-decoration:none;}"
        "a:hover{text-decoration:underline;}"
        ".code{font-size:120px;color:#dee2e6;font-weight:bold;"
        "margin:20px 0;}</style></head>\n"
        "<body><div class=\"container\">\n"
        "<div class=\"code\">%d</div>\n"
        "<h1>%s</h1>\n"
        "<h2>%s</h2>\n"
        "<p>hajimu_web server</p>\n"
        "<p><a href=\"/\">top page</a></p>\n"
        "</div></body></html>\n",
        status_code, status_text(status_code),
        status_code, emoji, status_text(status_code));
}

/* 前方宣言 */
static Value request_to_value(const HttpRequest *req);

static void send_error(socket_t fd, int status_code, const char *message) {
    /* コールバックエラーハンドラ (v5.0: 配列チェーン) */
    if (g_server.error_callback_count > 0 && hajimu_runtime_available()) {
        Value args[3];
        args[0] = hajimu_number(status_code);
        args[1] = hajimu_string(message ? message : status_text(status_code));
        HttpRequest *__err_req = ctx_req();
        args[2] = __err_req
                  ? request_to_value(__err_req)
                  : hajimu_null();
        for (int ei = 0; ei < g_server.error_callback_count; ei++) {
            pthread_mutex_lock(&g_server.callback_mutex);
            Value result = hajimu_call(&g_server.error_callbacks[ei], 3, args);
            if (result.type == VALUE_STRING) {
                // ネットワーク送信で他のコールバックを待たせない。
                char *body=strdup(result.string.data);
                if (release_result) release_result(&result);
                pthread_mutex_unlock(&g_server.callback_mutex);
                if (!body) break;
                send_response(fd, status_code,
                    "text/html; charset=utf-8",
                    body, (int)strlen(body));
                free(body);
                free_request(args[1]);
                free_request(args[2]);
                __sync_fetch_and_add(&g_server.error_count, 1);
                return;
            }
            if (release_result) release_result(&result);
            pthread_mutex_unlock(&g_server.callback_mutex);
            /* 文字列以外 → 次のハンドラへ (next() 相当) */
        }
        free_request(args[1]);
        free_request(args[2]);
    }

    /* カスタムエラーハンドラを検索 */
    for (int i = 0; i < g_server.error_handler_count; i++) {
        ErrorHandler *eh = &g_server.error_handlers[i];
        if (eh->status_code == status_code || eh->status_code == 0) {
            send_response(fd, status_code,
                          eh->content_type, eh->body, eh->body_len);
            __sync_fetch_and_add(&g_server.error_count, 1);
            return;
        }
    }

    if (message) {
        /* JSON 形式のエラーレスポンス (v5.3: JSONエスケープ済み) */
        char esc_msg[512];
        json_escape(message, esc_msg, sizeof(esc_msg));
        char json_buf[1024];
        int json_len = stored_printf(json_buf, sizeof(json_buf),
            "{\"error\":{\"code\":%d,\"message\":\"%s\",\"status\":\"%s\"}}",
            status_code, esc_msg, status_text(status_code));
        send_response(fd, status_code,
                      "application/json; charset=utf-8",
                      json_buf, json_len);
    } else {
        /* HTML 形式のデフォルトエラーページ */
        char html_buf[4096];
        default_error_page(status_code, html_buf, sizeof(html_buf));
        send_response(fd, status_code,
                      "text/html; charset=utf-8",
                      html_buf, (int)strlen(html_buf));
    }
    __sync_fetch_and_add(&g_server.error_count, 1);
}

/* ================================================================= */
/* テンプレートエンジン                                                */
/* ================================================================= */

static const char *template_get_var(const TemplateVar *vars, int count,
                                    const char *key) {
    for (int i = 0; i < count; i++) {
        if (strcmp(vars[i].key, key) == 0) return vars[i].value;
    }
    for (int i = 0; i < g_server.template_global_count; i++) {
        if (strcmp(g_server.template_globals[i].key, key) == 0)
            return g_server.template_globals[i].value;
    }
    return NULL;
}

/*
 * テンプレート文字列を展開する
 *   {{var}}                     -> HTML エスケープ付き変数展開
 *   {{!var}}                    -> エスケープなし変数展開
 *   {{#moshi var}}...{{/moshi}} -> 条件分岐
 *   {{#moshi !var}}...{{/moshi}}-> 否定条件
 *   {{#kaku var}}...{{genzai}}...{{/kaku}} -> ループ (カンマ区切り)
 *   {{-- comment --}}           -> コメント (出力なし)
 */
/* v5.4: テンプレート再帰深度制限 */
#define HW_TEMPLATE_MAX_DEPTH 16

static int template_render_inner(const char *tmpl, const TemplateVar *vars,
                           int var_count, char *output, int output_size,
                           int depth) {
    if (depth > HW_TEMPLATE_MAX_DEPTH) return 0;
    int oi = 0, ti = 0;
    int tmpl_len = (int)strlen(tmpl);

    while (ti < tmpl_len && oi < output_size - 1) {
        if (ti < tmpl_len - 1 &&
            tmpl[ti] == '{' && tmpl[ti + 1] == '{') {

            const char *end = strstr(tmpl + ti + 2, "}}");
            if (!end) { output[oi++] = tmpl[ti++]; continue; }

            int tag_len = (int)(end - (tmpl + ti + 2));
            char tag[1024];
            if (tag_len >= (int)sizeof(tag)) tag_len = (int)sizeof(tag) - 1;
            memcpy(tag, tmpl + ti + 2, tag_len);
            tag[tag_len] = '\0';

            /* trim */
            char *tp = tag;
            while (*tp == ' ') tp++;
            char *te = tp + strlen(tp) - 1;
            while (te > tp && *te == ' ') *te-- = '\0';

            if (tp[0] == '-' && tp[1] == '-') {
                /* comment: skip */
            } else if (tp[0] == '#') {
                char *directive = tp + 1;
                while (*directive == ' ') directive++;

                /* Check for "moshi" (condition) or "kaku" (loop)
                 * Also supports Japanese: もし / 各 */
                int is_moshi = (strncmp(directive, "moshi", 5) == 0) ||
                    (strncmp(directive, "\xe3\x82\x82\xe3\x81\x97", 6) == 0);
                int is_kaku = (strncmp(directive, "kaku", 4) == 0) ||
                    (strncmp(directive, "\xe5\x90\x84", 3) == 0);

                if (is_moshi) {
                    /* advance past keyword */
                    char *cond = directive;
                    if (strncmp(cond, "moshi", 5) == 0) cond += 5;
                    else cond += 6; /* もし = 6 bytes */
                    while (*cond == ' ') cond++;

                    int negate = 0;
                    if (*cond == '!') {
                        negate = 1; cond++;
                        while (*cond == ' ') cond++;
                    }

                    const char *val = template_get_var(vars, var_count, cond);
                    int truthy = (val && val[0] &&
                                  strcmp(val, "0") != 0);
                    if (negate) truthy = !truthy;

                    /* find closing tag */
                    const char *close1 = strstr(end + 2, "{{/moshi}}");
                    const char *close2 = strstr(end + 2,
                        "{{/\xe3\x82\x82\xe3\x81\x97}}");
                    const char *close_pos = NULL;
                    int close_tag_len = 0;
                    if (close1 && (!close2 || close1 <= close2)) {
                        close_pos = close1; close_tag_len = 10;
                    } else if (close2) {
                        close_pos = close2; close_tag_len = 12;
                    }

                    if (!close_pos) {
                        ti = (int)(end - tmpl) + 2;
                        continue;
                    }

                    if (truthy) {
                        int block_len = (int)(close_pos - (end + 2));
                        char *block = (char *)malloc(block_len + 1);
                        memcpy(block, end + 2, block_len);
                        block[block_len] = '\0';
                        oi += template_render_inner(block, vars, var_count,
                                              output + oi, output_size - oi,
                                              depth + 1);
                        free(block);
                    }
                    ti = (int)(close_pos - tmpl) + close_tag_len;
                    continue;

                } else if (is_kaku) {
                    char *arr_name = directive;
                    if (strncmp(arr_name, "kaku", 4) == 0) arr_name += 4;
                    else arr_name += 3; /* 各 = 3 bytes */
                    while (*arr_name == ' ') arr_name++;

                    const char *close1 = strstr(end + 2, "{{/kaku}}");
                    const char *close2 = strstr(end + 2,
                        "{{/\xe5\x90\x84}}");
                    const char *close_pos = NULL;
                    int close_tag_len = 0;
                    if (close1 && (!close2 || close1 <= close2)) {
                        close_pos = close1; close_tag_len = 9;
                    } else if (close2) {
                        close_pos = close2; close_tag_len = 9;
                    }

                    if (!close_pos) {
                        ti = (int)(end - tmpl) + 2;
                        continue;
                    }

                    int block_len = (int)(close_pos - (end + 2));
                    char *block = (char *)malloc(block_len + 1);
                    memcpy(block, end + 2, block_len);
                    block[block_len] = '\0';

                    const char *arr_val = template_get_var(
                        vars, var_count, arr_name);
                    if (arr_val) {
                        char arr_buf[HW_MAX_HEADER_VALUE];
                        snprintf(arr_buf, sizeof(arr_buf), "%s", arr_val);
                        char *saveptr = NULL;
                        char *item = strtok_r(arr_buf, ",", &saveptr);
                        while (item) {
                            while (*item == ' ') item++;
                            TemplateVar loop_vars[HW_MAX_TEMPLATE_VARS];
                            int lc = var_count < HW_MAX_TEMPLATE_VARS - 1
                                     ? var_count : HW_MAX_TEMPLATE_VARS - 1;
                            for (int vi = 0; vi < lc; vi++)
                                loop_vars[vi] = vars[vi];
                            snprintf(loop_vars[lc].key, 256, "genzai");
                            snprintf(loop_vars[lc].value,
                                     HW_MAX_HEADER_VALUE, "%s", item);
                            lc++;
                            /* also add Japanese alias */
                            if (lc < HW_MAX_TEMPLATE_VARS) {
                                snprintf(loop_vars[lc].key, 256,
                                    "\xe7\x8f\xbe\xe5\x9c\xa8\xe5\x80\xa4");
                                snprintf(loop_vars[lc].value,
                                         HW_MAX_HEADER_VALUE, "%s", item);
                                lc++;
                            }
                            oi += template_render_inner(block, loop_vars, lc,
                                output + oi, output_size - oi,
                                depth + 1);
                            item = strtok_r(NULL, ",", &saveptr);
                        }
                    }
                    free(block);
                    ti = (int)(close_pos - tmpl) + close_tag_len;
                    continue;
                }

            } else if (tp[0] == '/') {
                /* closing tag, skip */
            } else {
                /* variable expansion */
                int raw_output = 0;
                char *var_name = tp;
                if (*var_name == '!') {
                    raw_output = 1; var_name++;
                    while (*var_name == ' ') var_name++;
                }
                const char *val = template_get_var(vars, var_count, var_name);
                if (val) {
                    if (raw_output) {
                        int vlen = (int)strlen(val);
                        if (oi + vlen < output_size - 1) {
                            memcpy(output + oi, val, vlen);
                            oi += vlen;
                        }
                    } else {
                        for (int vi = 0; val[vi] && oi < output_size - 6; vi++) {
                            switch (val[vi]) {
                                case '<':
                                    memcpy(output+oi, "&lt;", 4); oi += 4;
                                    break;
                                case '>':
                                    memcpy(output+oi, "&gt;", 4); oi += 4;
                                    break;
                                case '&':
                                    memcpy(output+oi, "&amp;", 5); oi += 5;
                                    break;
                                case '"':
                                    memcpy(output+oi, "&quot;", 6); oi += 6;
                                    break;
                                default:
                                    output[oi++] = val[vi];
                                    break;
                            }
                        }
                    }
                }
            }
            ti = (int)(end - tmpl) + 2;
        } else {
            output[oi++] = tmpl[ti++];
        }
    }
    output[oi] = '\0';
    return oi;
}

/* ラッパー: 外部呼び出し用 (depth=0 から開始) */
static int template_render(const char *tmpl, const TemplateVar *vars,
                           int var_count, char *output, int output_size) {
    return template_render_inner(tmpl, vars, var_count, output, output_size, 0);
}

static char *render_template_file(const char *filename,
                                  const TemplateVar *vars, int var_count) {
    char filepath[HW_MAX_PATH];
    if (g_server.template_dir[0])
        snprintf(filepath, sizeof(filepath), "%s/%s",
                 g_server.template_dir, filename);
    else
        snprintf(filepath, sizeof(filepath), "%s", filename);

    FILE *f = fopen(filepath, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsize <= 0 || fsize > HW_TEMPLATE_BUF) { fclose(f); return NULL; }

    char *tmpl = (char *)malloc(fsize + 1);
    if (!tmpl) { fclose(f); return NULL; }
    /* v5.4: fread 戻り値チェック */
    size_t nread = fread(tmpl, 1, fsize, f);
    if ((long)nread != fsize) { free(tmpl); fclose(f); return NULL; }
    tmpl[fsize] = '\0';
    fclose(f);

    char *output = (char *)malloc(HW_TEMPLATE_BUF);
    if (!output) { free(tmpl); return NULL; }
    template_render(tmpl, vars, var_count, output, HW_TEMPLATE_BUF);
    free(tmpl);
    return output;
}

/* ================================================================= */
/* 静的ファイル配信（強化版）                                          */
/* ================================================================= */

#include "static_open.h"
#include "esm_mount.h"

static int try_static_directory(socket_t fd, const HttpRequest *req,
                                const char *static_dir) {
    char filepath[HW_MAX_PATH];
    const char *req_path = req->path;
    if (strcmp(req_path, "/") == 0) req_path = "/index.html";
    int path_len=snprintf(filepath,sizeof(filepath),"%s%s",static_dir,req_path);
    if(path_len<0 || (size_t)path_len>=sizeof(filepath) || !req_path[0]) return 0;
    char index_request[HW_MAX_PATH];

    struct stat st;
    if (stat(filepath, &st) == 0 && S_ISDIR(st.st_mode)) {
        char idx_path[HW_MAX_PATH];
        snprintf(idx_path, sizeof(idx_path), "%s/index.html", filepath);
        if (stat(idx_path, &st) == 0) {
            int n=snprintf(index_request,sizeof(index_request),"%s/index.html",req_path);
            if(n<0 || (size_t)n>=sizeof(index_request)) return 0;
            req_path=index_request;
            snprintf(filepath, sizeof(filepath), "%s", idx_path);
        } else if (g_server.directory_listing) {
            /* v5.0: ディレクトリ一覧 */
#ifndef _WIN32
            int dir_fd=hw_static_open(static_dir,req_path,1);
            if(dir_fd<0) return 0;
            DIR *d=fdopendir(dir_fd);
            if(!d){close(dir_fd);return 0;}
            char escaped_path[HW_MAX_PATH*6];
            html_escape(req->path,escaped_path,sizeof(escaped_path));
            char html[HW_TEMPLATE_BUF];
            int hi = stored_printf(html, sizeof(html),
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                "<title>%s</title><style>body{font-family:sans-serif;"
                "padding:20px}a{color:#007bff;text-decoration:none}"
                "a:hover{text-decoration:underline}li{margin:4px 0}"
                "</style></head><body><h2>%s</h2><ul>",
                escaped_path, escaped_path);
            if (strcmp(req->path, "/") != 0)
                hi += stored_printf(html + hi, sizeof(html) - hi,
                    "<li><a href=\"..\">../</a></li>");
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                char full[HW_MAX_PATH];
                snprintf(full, sizeof(full), "%s/%s", filepath, ent->d_name);
                struct stat est;
                int is_dir = (stat(full, &est) == 0 && S_ISDIR(est.st_mode));
                /* v5.3: XSS防止 — ファイル名HTMLエスケープ */
                char esc_name[2048];
                html_escape(ent->d_name, esc_name, sizeof(esc_name));
                hi += stored_printf(html + hi, sizeof(html) - hi,
                    "<li><a href=\"%s%s%s\">%s%s</a></li>",
                    escaped_path,
                    (req->path[strlen(req->path)-1] == '/') ? "" : "/",
                    esc_name, esc_name, is_dir ? "/" : "");
            }
            closedir(d);
            hi += stored_printf(html + hi, sizeof(html) - hi,
                "</ul><hr><p>hajimu_web/5.4</p></body></html>");
            send_response(fd, 200, "text/html; charset=utf-8", html, hi);
            return 1;
#endif
        } else {
            return 0;
        }
    }

    FILE *f = hw_static_file(static_dir,req_path);
    if (!f) return 0;

    if(fseek(f,0,SEEK_END)!=0){fclose(f);return 0;}
    long file_size = ftell(f);
    if(file_size<0 || fseek(f,0,SEEK_SET)!=0){fclose(f);return 0;}

    const char *mime = get_mime_type(filepath);

    if (g_server.local_only && file_size > HW_MAX_LOCAL_FILE) {
        fclose(f); send_error(fd,413,"Static file too large"); return 1;
    }

    /* ETag / 304 判定 */
    char etag[128] = {0};
    if (g_server.static_etag && (!g_server.local_only || g_server.static_cache_seconds>0)) {
        generate_etag(f, file_size, etag, sizeof(etag));
        const char *if_none_match = get_header(req, "If-None-Match");
        if (hw_etag_matches(if_none_match,etag)) {
            fclose(f);
            char response[512];
            int bytes=stored_printf(response,sizeof(response),
                "HTTP/1.1 304 Not Modified\r\nETag: %s\r\nCache-Control: %s, max-age=%d\r\n"
                "Vary: Accept-Encoding\r\nConnection: %s\r\n\r\n", etag,
                g_server.local_only?"private":"public",g_server.static_cache_seconds,
                g_server.keep_alive_enabled?"keep-alive":"close");
            if(g_server.cors_enabled) send_response(fd,304,mime,"",0);
            else send_all(fd,response,(size_t)bytes,0);
            return 1;
        }
    }

    /* v5.0: Range リクエスト対応 */
    const char *range_hdr = get_header(req, "Range");
    long range_start = 0, range_end = file_size - 1;
    int is_range = 0;
    if (range_hdr && strncmp(range_hdr, "bytes=", 6) == 0) {
        const char *rp = range_hdr + 6;
        if (*rp == '-') {
            long suffix = strtol(rp + 1, NULL, 10);
            if (suffix > 0 && suffix <= file_size) {
                range_start = file_size - suffix;
                is_range = 1;
            }
        } else {
            char *dash = NULL;
            range_start = strtol(rp, &dash, 10);
            if (dash && *dash == '-') {
                if (*(dash+1) && *(dash+1) != ',')
                    range_end = strtol(dash+1, NULL, 10);
                if (range_start >= 0 && range_start < file_size &&
                    range_end >= range_start && range_end < file_size)
                    is_range = 1;
            }
        }
    }

    char *compressed=NULL;
    int compressed_len=0;
    int variant=g_server.compression_enabled && file_size>0 && file_size<=1024*1024 &&
       (strncmp(mime,"text/",5)==0 || strstr(mime,"javascript") || strstr(mime,"json") || strstr(mime,"svg"));
    if(variant && !range_hdr && accepts_gzip(get_header(req,"Accept-Encoding"))) {
        char *data=malloc((size_t)file_size);
        if(data && fread(data,1,(size_t)file_size,f)==(size_t)file_size) {
            gzip_compress(data,(int)file_size,&compressed,&compressed_len);
        }
        free(data);
        if(fseek(f,0,SEEK_SET)!=0) {free(compressed);fclose(f);return 0;}
    }

    char date[64];
    get_http_date(date, sizeof(date));

    char header[2048];
    int hlen;
    if (is_range) {
        long content_len = range_end - range_start + 1;
        hlen = stored_printf(header, sizeof(header),
            "HTTP/1.1 206 Partial Content\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %ld\r\n"
            "Content-Range: bytes %ld-%ld/%ld\r\n"
            "Accept-Ranges: bytes\r\n"
            "Date: %s\r\n"
            "Server: hajimu_web/5.4\r\n"
            "Connection: %s\r\n",
            mime, content_len, range_start, range_end, file_size,
            date, g_server.keep_alive_enabled ? "keep-alive" : "close");
    } else {
        hlen = stored_printf(header, sizeof(header),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %ld\r\n"
            "Accept-Ranges: bytes\r\n"
            "Date: %s\r\n"
            "Server: hajimu_web/5.4\r\n"
            "Connection: %s\r\n",
            mime, compressed?(long)compressed_len:file_size, date,
            g_server.keep_alive_enabled ? "keep-alive" : "close");
    }

    if(variant) hlen += stored_printf(header+hlen,sizeof(header)-hlen,"Vary: Accept-Encoding\r\n");
    if(compressed) hlen += stored_printf(header+hlen,sizeof(header)-hlen,"Content-Encoding: gzip\r\n");
    if (g_server.static_cache_seconds > 0) {
        hlen += stored_printf(header + hlen, sizeof(header) - hlen,
            "Cache-Control: %s, max-age=%d\r\n",
            g_server.local_only?"private":"public",g_server.static_cache_seconds);
    }
    else if(g_server.local_only) {
        hlen += stored_printf(header+hlen,sizeof(header)-hlen,"Cache-Control: no-store\r\n");
    }
    if (etag[0]) {
        hlen += stored_printf(header + hlen, sizeof(header) - hlen,
            "ETag: %s\r\n", etag);
    }
    if (g_server.cors_enabled) {
        hlen += stored_printf(header + hlen, sizeof(header) - hlen,
            "Access-Control-Allow-Origin: %s\r\n",
            g_server.cors_origin[0] ? g_server.cors_origin : "*");
    }
    for (int i = 0; i < g_server.middleware_count; i++) {
        if (g_server.middlewares[i].type == MW_SECURITY &&
            g_server.middlewares[i].enabled) {
            hlen += stored_printf(header + hlen, sizeof(header) - hlen,
                "X-Content-Type-Options: nosniff\r\n"
                "X-Frame-Options: DENY\r\n"
                "X-XSS-Protection: 1; mode=block\r\n");
            break;
        }
    }
    hlen += stored_printf(header + hlen, sizeof(header) - hlen, "\r\n");
    send_all(fd, header, hlen, 0);

    /* v5.2: HEAD リクエストではボディ送信をスキップ */
    if (req->method == METHOD_HEAD) {
        free(compressed);
        fclose(f);
        return 1;
    }

    if(compressed) {
        send_all(fd,compressed,(size_t)compressed_len,0);
        free(compressed);
    } else if (is_range) {
        fseek(f, range_start, SEEK_SET);
        long remaining = range_end - range_start + 1;
        char buf[HW_STATIC_BUF];
        while (remaining > 0) {
            size_t to_read = remaining < (long)sizeof(buf)
                           ? (size_t)remaining : sizeof(buf);
            size_t nread = fread(buf, 1, to_read, f);
            if (nread == 0) break;
            if(send_all(fd, buf, nread, 0)<0) break;
            remaining -= (long)nread;
        }
    } else {
        char buf[HW_STATIC_BUF];
        long remaining = file_size;
        while (remaining > 0) {
            size_t wanted = remaining < (long)sizeof(buf) ? (size_t)remaining : sizeof(buf);
            size_t got = fread(buf, 1, wanted, f);
            if (!got || send_all(fd,buf,got,0)<0) break;
            remaining -= (long)got;
        }
    }
    fclose(f);
    return 1;
}

static int serve_static_file(socket_t fd, const HttpRequest *req) {
    if (g_server.esm_only) return 0; /* no directory fallback in manifest mode */
    if (g_server.static_dir[0] == '\0' &&
        g_server.static_dir_extra_count == 0) return 0;
    /* ディレクトリトラバーサル防止 */
    if (strstr(req->path, "..") != NULL) {
        send_error(fd, 403, NULL);
        return 1;
    }
    /* プライマリディレクトリ */
    if (g_server.static_dir[0] && try_static_directory(fd, req, g_server.static_dir))
        return 1;
    /* v5.0: 追加ディレクトリ */
    for (int i = 0; i < g_server.static_dir_extra_count; i++) {
        if (try_static_directory(fd, req, g_server.static_dirs_extra[i]))
            return 1;
    }
    return 0;
}

/* ================================================================= */
/* ミドルウェアチェーン実行                                            */
/* ================================================================= */

static int middleware_logger_before(HttpRequest *req, HttpResponse *resp) {
    (void)resp;
    time_t now = time(NULL);
    struct tm lt_buf;
    localtime_r(&now, &lt_buf);
    char time_str[64];
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", &lt_buf);
    /* v5.2: ログフォーマット対応 (default/combined/dev/short/tiny) */
    if (strcmp(g_log_format, "combined") == 0) {
        const char *ua = get_header(req, "User-Agent");
        const char *ref = get_header(req, "Referer");
        printf("%s - - [%s] \"%s %s HTTP/1.1\" - - \"%s\" \"%s\"\n",
               req->client_ip, time_str,
               method_to_string(req->method), req->path,
               ref ? ref : "-", ua ? ua : "-");
    } else if (strcmp(g_log_format, "dev") == 0) {
        printf("%s %s\n", method_to_string(req->method), req->path);
    } else if (strcmp(g_log_format, "short") == 0) {
        printf("%s %s %s\n", req->client_ip,
               method_to_string(req->method), req->path);
    } else if (strcmp(g_log_format, "tiny") == 0) {
        printf("%s %s\n", method_to_string(req->method), req->path);
    } else {
        printf("[%s] %s %s %s\n", time_str,
               method_to_string(req->method), req->path, req->client_ip);
    }
    return 0;
}

static int middleware_cors_before(HttpRequest *req, HttpResponse *resp) {
    (void)req;
    response_set_header(resp, "Access-Control-Allow-Origin",
        g_server.cors_origin[0] ? g_server.cors_origin : "*");
    response_set_header(resp, "Access-Control-Allow-Methods",
        g_server.cors_methods[0] ? g_server.cors_methods
        : "GET, POST, PUT, DELETE, PATCH, OPTIONS");
    response_set_header(resp, "Access-Control-Allow-Headers",
        g_server.cors_headers[0] ? g_server.cors_headers
        : "Content-Type, Authorization, X-Requested-With");
    response_set_header(resp, "Access-Control-Max-Age", "86400");
    return 0;
}

static int middleware_security_before(HttpRequest *req, HttpResponse *resp) {
    (void)req;
    response_set_header(resp, "X-Content-Type-Options", "nosniff");
    response_set_header(resp, "X-Frame-Options", "DENY");
    response_set_header(resp, "X-XSS-Protection", "1; mode=block");
    response_set_header(resp, "Referrer-Policy",
                        "strict-origin-when-cross-origin");
    response_set_header(resp, "Content-Security-Policy",
                        "default-src 'self'");
    response_set_header(resp, "Strict-Transport-Security",
                        "max-age=31536000; includeSubDomains");
    response_set_header(resp, "Permissions-Policy",
                        "camera=(), microphone=(), geolocation=()");
    return 0;
}

static int middleware_rate_limit_before(HttpRequest *req, HttpResponse *resp) {
    if (g_server.rate_limit_max <= 0) return 0;
    pthread_mutex_lock(&g_server.rate_mutex);
    time_t now = time(NULL);
    int found = -1;
    for (int i = 0; i < g_server.rate_table_count; i++) {
        if (strcmp(g_server.rate_table[i].ip, req->client_ip) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        if (g_server.rate_table_count < 256) {
            found = g_server.rate_table_count++;
            snprintf(g_server.rate_table[found].ip,
                     sizeof(g_server.rate_table[found].ip),
                     "%s", req->client_ip);
            g_server.rate_table[found].count = 0;
            g_server.rate_table[found].window_start = now;
        } else {
            /* v5.4: LRU — 最古ウィンドウのエントリを追い出す */
            int oldest = 0;
            for (int i = 1; i < g_server.rate_table_count; i++) {
                if (g_server.rate_table[i].window_start <
                    g_server.rate_table[oldest].window_start)
                    oldest = i;
            }
            found = oldest;
            snprintf(g_server.rate_table[found].ip,
                     sizeof(g_server.rate_table[found].ip),
                     "%s", req->client_ip);
            g_server.rate_table[found].count = 0;
            g_server.rate_table[found].window_start = now;
        }
    }
    /* ウィンドウリセット */
    int window = g_server.rate_limit_window > 0
                 ? g_server.rate_limit_window : 60;
    if (now - g_server.rate_table[found].window_start >= window) {
        g_server.rate_table[found].count = 0;
        g_server.rate_table[found].window_start = now;
    }
    g_server.rate_table[found].count++;
    if (g_server.rate_table[found].count > g_server.rate_limit_max) {
        resp->status_code = 429;
        snprintf(resp->content_type, sizeof(resp->content_type),
                 "application/json; charset=utf-8");
        char body[256];
        int blen = stored_printf(body, sizeof(body),
            "{\"error\":{\"code\":429,\"message\":\"リクエスト数が制限を超えました\"}}");
        response_set_body(resp, body, blen);
        char retry[32];
        snprintf(retry, sizeof(retry), "%d",
                 (int)(window - (now - g_server.rate_table[found].window_start)));
        response_set_header(resp, "Retry-After", retry);
        pthread_mutex_unlock(&g_server.rate_mutex);
        return 1; /* 中断 → レスポンス送信 */
    }
    /* X-RateLimit ヘッダー */
    char rl_buf[32];
    snprintf(rl_buf, sizeof(rl_buf), "%d", g_server.rate_limit_max);
    response_set_header(resp, "X-RateLimit-Limit", rl_buf);
    snprintf(rl_buf, sizeof(rl_buf), "%d",
             g_server.rate_limit_max - g_server.rate_table[found].count);
    response_set_header(resp, "X-RateLimit-Remaining", rl_buf);
    pthread_mutex_unlock(&g_server.rate_mutex);
    return 0;
}

static int run_middlewares_before(HttpRequest *req, HttpResponse *resp) {
    for (int i = 0; i < g_server.middleware_count; i++) {
        Middleware *mw = &g_server.middlewares[i];
        if (!mw->enabled) continue;
        int result = 0;
        switch (mw->type) {
            case MW_LOGGER:     result = middleware_logger_before(req, resp); break;
            case MW_CORS:       result = middleware_cors_before(req, resp); break;
            case MW_SECURITY:   result = middleware_security_before(req, resp); break;
            case MW_RATE_LIMIT: result = middleware_rate_limit_before(req, resp); break;
            case MW_USER_CALLBACK:
                if (hajimu_runtime_available() &&
                    (mw->callback_func.type == VALUE_FUNCTION ||
                     mw->callback_func.type == VALUE_BUILTIN)) {
                    /* v5.0: パス限定チェック */
                    if (mw->has_path &&
                        strncmp(req->path, mw->path, strlen(mw->path)) != 0)
                        break; /* パス不一致 → スキップ */
                    Value req_val = request_to_value(req);
                    pthread_mutex_lock(&g_server.callback_mutex);
                    /* v5.4: コンテキストはスレッドローカルで設定済み */
                    Value rv = hajimu_call(&mw->callback_func, 1, &req_val);
                    if (rv.type == VALUE_BOOL && !rv.boolean) result = 1;
                    if (release_result) release_result(&rv);
                    pthread_mutex_unlock(&g_server.callback_mutex);
                    free_request(req_val);
                }
                break;
            case MW_COMPRESSION: break; /* after フック側で処理 */
            case MW_SESSION:     break; /* handle_client 側で処理 */
            case MW_CUSTOM:     if (mw->before) result = mw->before(req, resp); break;
            default: break;
        }
        if (result != 0) return 1; /* 中断 */
    }
    return 0;
}

static void run_middlewares_after(HttpRequest *req, HttpResponse *resp) {
    /* after フックは逆順（オニオンモデル） */
    for (int i = g_server.middleware_count - 1; i >= 0; i--) {
        Middleware *mw = &g_server.middlewares[i];
        if (!mw->enabled) continue;
        if (mw->type == MW_CUSTOM && mw->after)
            mw->after(req, resp);
    }
}

/* ================================================================= */
/* リクエスト -> Value 変換                                            */
/* ================================================================= */

static Value request_to_value(const HttpRequest *req) {
    Value arr = hajimu_array();

    /* [0] method */
    hajimu_array_push(&arr, hajimu_string(method_to_string(req->method)));
    /* [1] path */
    hajimu_array_push(&arr, hajimu_string(req->path));
    /* [2] raw_query */
    hajimu_array_push(&arr, hajimu_string(req->raw_query));
    /* [3] body */
    /* バイナリは文字列へ変換しない。本文バイト列() で明示的に取得する。 */
    const char *type=get_header(req,"Content-Type");
    int binary=g_server.local_only && type && strncmp(type,"application/octet-stream",24)==0;
    hajimu_array_push(&arr, hajimu_string(req->body && !binary ? req->body : ""));
    /* [4] client_ip */
    hajimu_array_push(&arr, hajimu_string(req->client_ip));

    /* [5] headers {key: value, ...} — 辞書型 (v5.0) */
    Value headers;
    memset(&headers, 0, sizeof(headers));
    headers.type = VALUE_DICT;
    if (req->header_count > 0) {
        headers.dict.keys = (char **)calloc(req->header_count, sizeof(char *));
        headers.dict.values = (Value *)calloc(req->header_count, sizeof(Value));
        headers.dict.length = req->header_count;
        headers.dict.capacity = req->header_count;
        for (int i = 0; i < req->header_count; i++) {
            headers.dict.keys[i] = strdup(req->headers[i].key);
            headers.dict.values[i] = hajimu_string(req->headers[i].value);
        }
    }
    hajimu_array_push(&arr, headers);

    /* [6] params {key: value, ...} — 辞書型 */
    Value params;
    memset(&params, 0, sizeof(params));
    params.type = VALUE_DICT;
    if (req->param_count > 0) {
        params.dict.keys = (char **)calloc(req->param_count, sizeof(char *));
        params.dict.values = (Value *)calloc(req->param_count, sizeof(Value));
        params.dict.length = req->param_count;
        params.dict.capacity = req->param_count;
        for (int i = 0; i < req->param_count; i++) {
            params.dict.keys[i] = strdup(req->params[i].key);
            params.dict.values[i] = hajimu_string(req->params[i].value);
        }
    }
    hajimu_array_push(&arr, params);

    /* [7] query {key: value, ...} — 辞書型 */
    Value query_params;
    memset(&query_params, 0, sizeof(query_params));
    query_params.type = VALUE_DICT;
    if (req->query_count > 0) {
        query_params.dict.keys = (char **)calloc(req->query_count, sizeof(char *));
        query_params.dict.values = (Value *)calloc(req->query_count, sizeof(Value));
        query_params.dict.length = req->query_count;
        query_params.dict.capacity = req->query_count;
        for (int i = 0; i < req->query_count; i++) {
            query_params.dict.keys[i] = strdup(req->query[i].key);
            query_params.dict.values[i] = hajimu_string(req->query[i].value);
        }
    }
    hajimu_array_push(&arr, query_params);

    /* [8] body_type */
    const char *body_type_str = "none";
    switch (req->parsed_body.type) {
        case BODY_JSON: body_type_str = "json"; break;
        case BODY_FORM: body_type_str = "form"; break;
        case BODY_TEXT: body_type_str = "text"; break;
        default: break;
    }
    hajimu_array_push(&arr, hajimu_string(body_type_str));

    /* [9] form_fields {key: value, ...} — 辞書型 */
    Value form_fields;
    memset(&form_fields, 0, sizeof(form_fields));
    form_fields.type = VALUE_DICT;
    if (req->parsed_body.field_count > 0) {
        int fc = req->parsed_body.field_count;
        form_fields.dict.keys = (char **)calloc(fc, sizeof(char *));
        form_fields.dict.values = (Value *)calloc(fc, sizeof(Value));
        form_fields.dict.length = fc;
        form_fields.dict.capacity = fc;
        for (int i = 0; i < fc; i++) {
            form_fields.dict.keys[i] = strdup(req->parsed_body.fields[i].key);
            form_fields.dict.values[i] = hajimu_string(req->parsed_body.fields[i].value);
        }
    }
    hajimu_array_push(&arr, form_fields);

    /* [10] cookies {key: value, ...} — 辞書型 */
    Value cookies;
    memset(&cookies, 0, sizeof(cookies));
    cookies.type = VALUE_DICT;
    if (req->cookie_count > 0) {
        cookies.dict.keys = (char **)calloc(req->cookie_count, sizeof(char *));
        cookies.dict.values = (Value *)calloc(req->cookie_count, sizeof(Value));
        cookies.dict.length = req->cookie_count;
        cookies.dict.capacity = req->cookie_count;
        for (int i = 0; i < req->cookie_count; i++) {
            cookies.dict.keys[i] = strdup(req->cookies[i].key);
            cookies.dict.values[i] = hajimu_string(req->cookies[i].value);
        }
    }
    hajimu_array_push(&arr, cookies);

    /* [11] uploads [[field, filename, content_type, data_len], ...] */
    Value uploads = hajimu_array();
    for (int i = 0; i < req->upload_count; i++) {
        Value uf = hajimu_array();
        hajimu_array_push(&uf, hajimu_string(req->uploads[i].field_name));
        hajimu_array_push(&uf, hajimu_string(req->uploads[i].filename));
        hajimu_array_push(&uf, hajimu_string(req->uploads[i].content_type));
        hajimu_array_push(&uf, hajimu_number(req->uploads[i].data_len));
        if (req->uploads[i].data)
            hajimu_array_push(&uf, hajimu_string(req->uploads[i].data));
        else
            hajimu_array_push(&uf, hajimu_string(""));
        hajimu_array_push(&uploads, uf);
    }
    hajimu_array_push(&arr, uploads);

    /* [12] session_id */
    hajimu_array_push(&arr, hajimu_string(req->session_id));

    /* [13] hostname (v5.0) */
    const char *host_hdr = get_header(req, "Host");
    char hostname[256] = {0};
    if (host_hdr) {
        snprintf(hostname, sizeof(hostname), "%s", host_hdr);
        char *colon = strchr(hostname, ':');
        if (colon) *colon = '\0';
    }
    hajimu_array_push(&arr, hajimu_string(hostname));

    /* [14] protocol (v5.0) */
    const char *proto = "http";
    if (g_server.trust_proxy) {
        const char *fp = get_header(req, "X-Forwarded-Proto");
        if (fp) proto = fp;
    }
    if (g_server.tls_enabled) proto = "https";
    hajimu_array_push(&arr, hajimu_string(proto));

    /* [15] secure (v5.0) */
    hajimu_array_push(&arr, hajimu_bool(strcmp(proto, "https") == 0));

    return arr;
}

/* ================================================================= */
/* リクエスト処理（メインハンドラ）                                     */
/* ================================================================= */

#include "local_rpc.h"
#include "local_lifecycle.h"

/* 厳格モードでは受信処理が完了するまで、ユーザー定義エラーハンドラを実行しない。 */
static void ingress_error(socket_t fd, int status, const char *message) {
    if (!g_server.local_only) {
        send_error(fd, status, message);
        return;
    }
    char header[192];
    int n = stored_printf(header,sizeof(header),
        "HTTP/1.1 %d %s\r\nConnection: close\r\nCache-Control: no-store\r\n%sContent-Length: 0\r\n\r\n",
        status, status_text(status),status==405?"Allow: POST\r\n":"");
    send_all(fd, header, (size_t)n, 0);
}

static void handle_client_request(socket_t client_fd, struct sockaddr_in *addr) {
    int ka_request_count = 0;
    int ka_max = g_server.keep_alive_max_requests > 0
              ? g_server.keep_alive_max_requests : 100;

    /* v5.4: スレッドローカルリクエストコンテキスト */
    RequestContext ctx = {0};
    ctx.fd = client_fd;
    pthread_setspecific(g_ctx_key, &ctx);

  ka_loop: ;
    ctx.fd=client_fd;ctx.req=NULL;ctx.resp=NULL;ctx.session_id[0]=0;
    /* v5.4: リクエスト開始時刻を記録 (スレッドローカル) */
    clock_gettime(CLOCK_MONOTONIC, &ctx.request_start);
    char client_ip[64] = {0};
    inet_ntop(AF_INET, &addr->sin_addr, client_ip, sizeof(client_ip));

    char buf[HW_READ_BUF];
    int total=0, incoming_complete=0, framed_chunked=0;
    size_t capacity=HW_READ_BUF, header_size=0, declared=0;
    size_t request_limit=g_server.body_limit,max_wire=request_limit+64u*1024u;
    HttpRequest req;
    Route *typed_rpc=NULL;
    HWChunks chunks={0};
    char *raw=(char *)malloc(capacity+1);
    if(!raw){close_socket(client_fd);return;}
    raw[0]=0;
    /* 受信タイムアウト (Keep-Alive設定を反映) */
    struct timeval tv;
    tv.tv_sec = g_server.keep_alive_timeout > 0
              ? g_server.keep_alive_timeout : 5;
    tv.tv_usec = 0;
#ifdef _WIN32
    DWORD timeout_ms=(DWORD)tv.tv_sec*1000;
    setsockopt(client_fd,SOL_SOCKET,SO_RCVTIMEO,(const char *)&timeout_ms,sizeof(timeout_ms));
    setsockopt(client_fd,SOL_SOCKET,SO_SNDTIMEO,(const char *)&timeout_ms,sizeof(timeout_ms));
#else
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO,(const char *)&tv,sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO,(const char *)&tv,sizeof(tv));
#endif

    /* v5.4: Slowloris 防御 — リクエスト受信のハードタイムアウト (30秒) */
    struct timespec recv_deadline;
    clock_gettime(CLOCK_MONOTONIC, &recv_deadline);
    recv_deadline.tv_sec += 30;

    while (1) {
        /* v5.4: ハードタイムアウト判定 */
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        if (now_ts.tv_sec > recv_deadline.tv_sec ||
            (now_ts.tv_sec == recv_deadline.tv_sec &&
             now_ts.tv_nsec >= recv_deadline.tv_nsec)) {
            ingress_error(client_fd, 408, "Request Timeout");
            free(raw);
            close_socket(client_fd);
            return;
        }

        if(g_server.owner_interval){
            double deadline=recv_deadline.tv_sec*1000.0+recv_deadline.tv_nsec/1000000.0;
            double idle=hw_owner_clock_ms()+tv.tv_sec*1000.0;
            int ready=hw_owner_wait_readable(client_fd,idle<deadline?idle:deadline);
            if(ready<0||g_shutdown)goto ingress_close;
            if(!ready){ingress_error(client_fd,408,"Request Timeout");goto ingress_close;}
        }
        int n = (int)recv(client_fd, buf, sizeof(buf), 0);
        if (n <= 0) break;

        size_t need=(size_t)total+(size_t)n;
        if(need>max_wire){ingress_error(client_fd,413,"Request too large");goto ingress_close;}
        if(need>capacity){
            while(capacity<need) capacity=capacity>max_wire/2?max_wire:capacity*2;
            char *grown=(char *)realloc(raw,capacity+1);
            if(!grown) goto ingress_close;
            raw=grown;
        }
        int previous=total;
        memcpy(raw+total,buf,(size_t)n);total+=(int)n;raw[total]=0;
        if(!header_size){
            char *last=strstr(raw+(previous>3?previous-3:0),"\r\n\r\n");
            if(!last){
                if(total>64*1024){ingress_error(client_fd,413,"Headers too large");goto ingress_close;}
                continue;
            }
            header_size=(size_t)(last-raw)+4;
            int expect=0;
            int framed=header_size<=64u*1024u ? hw_framing(raw,header_size,&declared,&framed_chunked,&expect,g_server.body_limit):0;
            if(framed<=0){
                ingress_error(client_fd,framed<0?413:400,"Invalid request headers");goto ingress_close;
            }
            if (g_server.local_only && !hw_local_headers(raw, header_size, g_server.local_origin)) {
                ingress_error(client_fd, 403, "Forbidden");
                goto ingress_close;
            }
            if(g_server.local_only && g_server.local_token_required &&
               !hw_local_write_authorized(raw,header_size,g_server.local_write_token)){
                ingress_error(client_fd,403,"Forbidden");goto ingress_close;
            }
            // Parse the validated headers before reading the remaining body.
            // A typed endpoint's generation/media/route/body limit therefore
            // cannot trigger 100-continue or consume its full invalid body.
            if(parse_http_request(raw,(int)header_size,&req)!=0){
                ingress_error(client_fd,400,"Bad request");goto ingress_close;
            }
            if(g_server.local_only && g_server.local_token_required)hw_hide_local_token(&req);
            if(g_server.rpc_enabled && !strncmp(req.path,HW_RPC_PREFIX,HW_RPC_PREFIX_LEN)){
                typed_rpc=hw_rpc_find(req.path);
                req.body_length=(int)declared;
                int refused=hw_rpc_guard(typed_rpc,&req,raw,header_size);
                if(refused){ingress_error(client_fd,refused,"RPC request rejected");goto ingress_close;}
                if((size_t)typed_rpc->rpc_limit<request_limit)request_limit=(size_t)typed_rpc->rpc_limit;
                max_wire=request_limit+64u*1024u;
                if((size_t)total>max_wire){ingress_error(client_fd,413,"Request too large");goto ingress_close;}
            }
            if(expect && (declared || framed_chunked) && (size_t)total==header_size){
                static const char message[]="HTTP/1.1 100 Continue\r\n\r\n";
                if(send_all(client_fd,message,sizeof(message)-1,0)<0) goto ingress_close;
            }
        }
        size_t avail=(size_t)total-header_size;
        if(framed_chunked){
            int complete=hw_chunks(raw+header_size,avail,&chunks,NULL,request_limit);
            if(complete<0){ingress_error(client_fd,complete==-2?413:400,"Invalid request body");goto ingress_close;}
            if(!complete) continue;
            if(chunks.cursor<avail) ka_request_count=ka_max; /* no pipeline buffering */
        } else{
            if(avail<declared) continue;
            if(avail>declared) ka_request_count=ka_max;
        }
        incoming_complete=1;break;
    }
    if(!incoming_complete){
        if(total) ingress_error(client_fd,400,"Incomplete request");
ingress_close:
        free(raw);close_socket(client_fd);return;
    }

    if(g_server.owner_interval&&g_shutdown)goto ingress_close;
    size_t body_size=framed_chunked?chunks.decoded:declared;
    req.body_length=(int)body_size;
    if(typed_rpc){
        int refused=hw_rpc_guard(typed_rpc,&req,raw,header_size);
        if(refused){ingress_error(client_fd,refused,"RPC request rejected");goto ingress_close;}
    }
    if(body_size){
        req.body=(char *)malloc(body_size+1);
        if(!req.body) goto ingress_close;
        if(framed_chunked){
            HWChunks copy={0};
            if(hw_chunks(raw+header_size,(size_t)total-header_size,&copy,req.body,request_limit)!=1){
                free(req.body);goto ingress_close;
            }
        }else memcpy(req.body,raw+header_size,body_size);
        req.body[body_size]=0;req.body_length=(int)body_size;
    }
    /* v5.0: Trust Proxy — X-Forwarded-For */
    if (g_server.trust_proxy) {
        const char *xff = get_header(&req, "X-Forwarded-For");
        if (xff) {
            char xff_buf[256];
            snprintf(xff_buf, sizeof(xff_buf), "%s", xff);
            char *comma = strchr(xff_buf, ',');
            if (comma) *comma = '\0';
            char *xp = xff_buf; while (*xp == ' ') xp++;
            snprintf(client_ip, sizeof(client_ip), "%s", xp);
        }
    }
    snprintf(req.client_ip, sizeof(req.client_ip), "%s", client_ip);

    /* ボディ自動解析 */
    auto_parse_body(&req);
    if(g_server.local_only && req.parsed_body.type==BODY_JSON) {
        Value parsed=hajimu_null();
        if(!hw_json_as_value(req.body,(size_t)req.body_length,&parsed)) {
            ingress_error(client_fd,400,"Invalid JSON");
            free(req.body);
            goto ingress_close;
        }
        free_request(parsed);
    }
    if(g_server.owner_interval&&g_shutdown){free(req.body);goto ingress_close;}
    parse_multipart_body(&req);
    __sync_fetch_and_add(&g_server.total_requests, 1);

    /* セッション処理 */
    if (g_server.session_enabled) {
        const char *sid_cookie = NULL;
        for (int ci = 0; ci < req.cookie_count; ci++) {
            if (strcmp(req.cookies[ci].key, "hajimu_sid") == 0) {
                sid_cookie = req.cookies[ci].value;
                break;
            }
        }
        if(acquire_session_id(sid_cookie,0,req.session_id))
            memcpy(ctx.session_id,req.session_id,sizeof(ctx.session_id));
    }

    /* ミドルウェア before */
    HttpResponse resp;
    response_init(&resp);

    /* v5.4: スレッドローカルコンテキストに req/resp を設定 */
    ctx.resp = &resp;
    ctx.req  = &req;
    if(typed_rpc) ctx.fd=INVALID_SOCK;

    if (run_middlewares_before(&req, &resp) != 0) {
        if (!resp.sent) send_response_obj(client_fd, &resp);
        if (resp.body) free(resp.body);
        if (req.body)  free(req.body);
        free(raw);
        close_socket(client_fd);
        return;
    }

    /* OPTIONS (CORS preflight) */
    if (req.method == METHOD_OPTIONS && g_server.cors_enabled) {
        resp.status_code = 204;
        snprintf(resp.content_type, sizeof(resp.content_type), "text/plain");
        send_response_obj(client_fd, &resp);
        if (resp.body) free(resp.body);
        if (req.body)  free(req.body);
        free(raw);
        close_socket(client_fd);
        return;
    }

    /* ルート検索 */
    Route *route = typed_rpc?typed_rpc:find_route(req.method, req.path, &req);

    if (g_server.esm_only && strncmp(req.path,HW_ESM_PREFIX,strlen(HW_ESM_PREFIX))==0) {
        hw_esm_response(&req,&resp);
        run_middlewares_after(&req,&resp);
        send_response_obj(client_fd,&resp);
    } else if (route) {
        /* Typed responses have one validated fixed-length binary body. */
        if(typed_rpc){
            hw_rpc_call(typed_rpc,&req,&resp);
            run_middlewares_after(&req,&resp);
            send_response_obj(client_fd,&resp);
        }
        /* SSE ルートチェック */
        else if (route->has_callback && route->is_wildcard == 2) {
            /* SSE 接続 — 別スレッドで処理 */
            SSEThreadArg *sa = (SSEThreadArg *)malloc(sizeof(SSEThreadArg));
            if (sa) {
                sa->fd = client_fd;
                sa->callback_func = route->callback_func;
                snprintf(sa->path, HW_MAX_PATH, "%s", req.path);
                pthread_t tid;
                /* v5.3: pthread_create 失敗時のリソースリーク防止 */
                pthread_mutex_lock(&g_server.thread_mutex);
                int allowed=g_server.active_streams<HW_MAX_SSE_CLIENTS;
                if(allowed) g_server.active_streams++;
                pthread_mutex_unlock(&g_server.thread_mutex);
                if(!allowed) {
                    free(sa);
                    ingress_error(client_fd,503,"Too many event streams");
                    if(req.body) free(req.body);
                    free(raw);close_socket(client_fd);return;
                }
                if (pthread_create(&tid, NULL, sse_client_thread, sa) != 0) {
                    count_stream(-1);
                    free(sa);
                    send_error(client_fd, 500, "Thread creation failed");
                    if (req.body) free(req.body);
                    free(raw);
                    close_socket(client_fd);
                    return;
                }
                pthread_detach(tid);
                /* SSE の場合 client_fd は閉じない */
                if (req.body) free(req.body);
                free(raw);
                return;
            }
        } else if (route->has_callback && hajimu_runtime_available()) {
            /* === コールバック関数ハンドラ (v5.0: mutex保護) === */
            Value req_val = request_to_value(&req);
            pthread_mutex_lock(&g_server.callback_mutex);
            Value result  = hajimu_call(&route->callback_func, 1, &req_val);
            free_request(req_val);

            /* レスポンスがまだ送信されていない場合 */
            if (resp.sent) {
                /* チャンク転送等で既に送信済み → mutexだけ解放 */
                if (release_result) release_result(&result);
                pthread_mutex_unlock(&g_server.callback_mutex);
            } else {
                if (result.type == VALUE_STRING) {
                    /* 文字列を返した場合: Content-Type 未設定なら自動判定 */
                    if (resp.status_code == 200 && resp.body == NULL) {
                        const char *s = result.string.data;
                        if (s[0] == '{' || s[0] == '[') {
                            snprintf(resp.content_type, sizeof(resp.content_type),
                                     "application/json; charset=utf-8");
                        }
                    }
                    if (resp.body == NULL) {
                        response_set_body(&resp, result.string.data,
                                          result.string.byte_length);
                    }
                } else if (result.type == VALUE_NUMBER) {
                    /* 数値を返した場合: ステータスコードとして使用 */
                    resp.status_code = (int)result.number;
                    if (resp.body == NULL) {
                        const char *st = status_text(resp.status_code);
                        response_set_body(&resp, st, (int)strlen(st));
                    }
                } else if (result.type == VALUE_ARRAY) {
                    /* 配列を返した場合: [ステータス, Content-Type, ボディ] */
                    if (result.array.length >= 1 &&
                        result.array.elements[0].type == VALUE_NUMBER)
                        resp.status_code = (int)result.array.elements[0].number;
                    if (result.array.length >= 2 &&
                        result.array.elements[1].type == VALUE_STRING)
                        snprintf(resp.content_type, sizeof(resp.content_type),
                                 "%s", result.array.elements[1].string.data);
                    if (result.array.length >= 3 &&
                        result.array.elements[2].type == VALUE_STRING)
                        response_set_body(&resp,
                            result.array.elements[2].string.data,
                            result.array.elements[2].string.byte_length);
                }
                if (resp.body == NULL) {
                    response_set_body(&resp, "OK", 2);
                }
                if (release_result) release_result(&result);
                pthread_mutex_unlock(&g_server.callback_mutex);
                /* gzip 圧縮 */
                if (should_compress(&req, &resp)) {
                    char *gz = NULL; int gz_len = 0;
                    if (gzip_compress(resp.body, resp.body_length,
                                     &gz, &gz_len)) {
                        response_set_body(&resp, gz, gz_len);
                        response_set_header(&resp, "Content-Encoding", "gzip");
                        free(gz);
                    }
                }
                /* セッションCookieセット */
                if (g_server.session_enabled && req.session_id[0]) {
                    char sc[512];
                    int stimeout = g_server.session_timeout > 0
                                   ? g_server.session_timeout : 1800;
                    snprintf(sc, sizeof(sc),
                        "hajimu_sid=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d%s",
                        req.session_id, stimeout,
                        g_server.tls_enabled ? "; Secure" : "");
                    response_set_header(&resp, "Set-Cookie", sc);
                }
                run_middlewares_after(&req, &resp);
                send_response_obj(client_fd, &resp);
            }
        } else if (route->has_static_response) {
            resp.status_code = route->static_status;
            snprintf(resp.content_type, sizeof(resp.content_type),
                     "%s", route->static_content_type);
            response_set_body(&resp, route->static_body,
                              route->static_body_len);
            /* v5.1: 静的リダイレクトの Location ヘッダー */
            if (route->redirect_location[0])
                response_set_header(&resp, "Location",
                                    route->redirect_location);
            run_middlewares_after(&req, &resp);
            send_response_obj(client_fd, &resp);
        } else if (route->c_handler) {
            Value result = route->c_handler(&req);
            if (result.type == VALUE_STRING) {
                resp.status_code = 200;
                snprintf(resp.content_type, sizeof(resp.content_type),
                         "text/html; charset=utf-8");
                response_set_body(&resp, result.string.data,
                                  result.string.byte_length);
            } else {
                resp.status_code = 200;
                snprintf(resp.content_type, sizeof(resp.content_type),
                         "text/plain; charset=utf-8");
                response_set_body(&resp, "OK", 2);
            }
            run_middlewares_after(&req, &resp);
            send_response_obj(client_fd, &resp);
        } else {
            resp.status_code = 200;
            snprintf(resp.content_type, sizeof(resp.content_type),
                     "text/plain; charset=utf-8");
            response_set_body(&resp, "OK", 2);
            run_middlewares_after(&req, &resp);
            send_response_obj(client_fd, &resp);
        }
    } else if ((req.method == METHOD_GET || req.method == METHOD_HEAD) &&
               serve_static_file(client_fd, &req)) {
        /* served by static file handler */
    } else {
        /* 405 vs 404 判定 (v5.2: Allow ヘッダー付き) */
        int path_exists = 0;
        char allow_methods[256] = {0};
        int allow_len = 0;
        for (int i = 0; i < g_server.route_count; i++) {
            KVPair dp[HW_MAX_PARAMS];
            int dc = 0;
            if (match_route(&g_server.routes[i], req.path, dp, &dc)) {
                path_exists = 1;
                const char *m = method_to_string(g_server.routes[i].method);
                if (allow_len > 0)
                    allow_len += stored_printf(allow_methods + allow_len,
                        sizeof(allow_methods) - allow_len, ", ");
                allow_len += stored_printf(allow_methods + allow_len,
                    sizeof(allow_methods) - allow_len, "%s", m);
            }
        }
        if (path_exists) {
            /* v5.4: 405 もカスタムエラーハンドラ経由 + Allow ヘッダー付与 */
            HttpResponse err_resp;
            response_init(&err_resp);
            err_resp.status_code = 405;
            response_set_header(&err_resp, "Allow", allow_methods);
            snprintf(err_resp.content_type, sizeof(err_resp.content_type),
                     "text/html; charset=utf-8");
            /* エラーコールバックチェーン試行 */
            int handled = 0;
            if (g_server.error_callback_count > 0 && hajimu_runtime_available()) {
                Value args[3];
                args[0] = hajimu_number(405);
                args[1] = hajimu_string("Method Not Allowed");
                args[2] = request_to_value(&req);
                for (int ei = 0; ei < g_server.error_callback_count; ei++) {
                    pthread_mutex_lock(&g_server.callback_mutex);
                    Value result = hajimu_call(&g_server.error_callbacks[ei], 3, args);
                    if (result.type == VALUE_STRING) {
                        response_set_body(&err_resp, result.string.data,
                                          result.string.byte_length);
                        handled = 1;
                    }
                    if (release_result) release_result(&result);
                    pthread_mutex_unlock(&g_server.callback_mutex);
                    if (handled) break;
                }
                free_request(args[1]);
                free_request(args[2]);
            }
            if (!handled) {
                char err_body[512];
                int elen = stored_printf(err_body, sizeof(err_body),
                    "405 Method Not Allowed (Allowed: %s)", allow_methods);
                response_set_body(&err_resp, err_body, elen);
            }
            send_response_obj(client_fd, &err_resp);
            if (err_resp.body) free(err_resp.body);
        } else {
            send_error(client_fd, 404, NULL);
        }
    }

    /* アップロードデータ解放 */
    for (int ui = 0; ui < req.upload_count; ui++)
        if (req.uploads[ui].data) free(req.uploads[ui].data);
    if (resp.body) free(resp.body);
    if (req.body)  free(req.body);
    free(raw);

    /* v5.4: Keep-Alive ループ判定 (HTTP/1.0 対応) */
    if (g_server.keep_alive_enabled && !g_shutdown) {
        const char *conn_hdr = get_header(&req, "Connection");
        ka_request_count++;
        int keep_going = 0;
        if (strcmp(req.http_version, "HTTP/1.0") == 0) {
            /* HTTP/1.0: Connection: keep-alive が明示された場合のみ継続 */
            keep_going = (conn_hdr && strcasecmp(conn_hdr, "keep-alive") == 0);
        } else {
            /* HTTP/1.1: Connection: close でなければ継続 */
            keep_going = (!conn_hdr || strcasecmp(conn_hdr, "close") != 0);
        }
        if (ka_request_count < ka_max && keep_going) {
            goto ka_loop;
        }
    }
    close_socket(client_fd);
}

static void handle_client(socket_t client_fd, struct sockaddr_in *addr) {
    handle_client_request(client_fd, addr);
    /* 次回の起動通知はリクエスト外。前回のスタック上のコンテキストを残さない。 */
    pthread_setspecific(g_ctx_key, NULL);
}

/* ================================================================= */
/* シグナルハンドラ                                                    */
/* ================================================================= */

static void signal_handler(int sig) {
    (void)sig;
    g_shutdown = 1;
    /* v5.3: async-signal-safe のみ使用 (printf/usleep 削除) */
    if (g_server.listen_fd != INVALID_SOCK) {
        close_socket(g_server.listen_fd);
        g_server.listen_fd = INVALID_SOCK;
    }
}

/* ================================================================= */
/* プラグイン関数                                                      */
/* ================================================================= */

/* --- サーバー管理 --- */

/* 同じプロセスで設定し直すときも、登録した静的応答と mutex は一度だけ解放する。 */
static void clear_server_config(void) {
    hw_esm_free(g_server.esm);g_server.esm=NULL;
    memset(g_server.local_write_token,0,sizeof(g_server.local_write_token));
    g_server.local_token_required=0;
    pthread_mutex_destroy(&g_server.sse_mutex);
    pthread_mutex_destroy(&g_server.thread_mutex);
    pthread_mutex_destroy(&g_server.callback_mutex);
    pthread_mutex_destroy(&g_server.session_mutex);
    pthread_mutex_destroy(&g_server.rate_mutex);

    for (int i = 0; i < g_server.route_count; i++) {
        if (g_server.routes[i].static_body) {
            free(g_server.routes[i].static_body);
            g_server.routes[i].static_body = NULL;
        }
    }
    for (int i = 0; i < g_server.error_handler_count; i++) {
        if (g_server.error_handlers[i].body) {
            free(g_server.error_handlers[i].body);
            g_server.error_handlers[i].body = NULL;
        }
    }
    g_server.configured = 0;
}

static Value fn_server_create(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_NUMBER) {
        fprintf(stderr,
            "[hajimu_web] error: port must be a number\n");
        return hajimu_bool(false);
    }
    /* v5.4: 二重初期化防止 */
    if (g_server.running) {
        fprintf(stderr,
            "[hajimu_web] error: server already running\n");
        return hajimu_bool(false);
    }
    double port_value=argv[0].number;
    if (!(port_value>=0 && port_value<=65535) || port_value!=(int)port_value) {
        fprintf(stderr,
            "[hajimu_web] error: port must be 0-65535\n");
        return hajimu_bool(false);
    }
    const char *address="127.0.0.1";
    if(argc==2){
        if(argv[1].type!=VALUE_STRING || !argv[1].string.data ||
           strlen(argv[1].string.data)!=(size_t)argv[1].string.byte_length) return hajimu_bool(false);
        address=argv[1].string.data;
    }
    struct in_addr valid;
    if(inet_pton(AF_INET,address,&valid)!=1) return hajimu_bool(false);
    if (g_server.configured) clear_server_config();
    memset(&g_server, 0, sizeof(g_server));
    g_server.configured = 1;
    g_server.body_limit = HW_MAX_BODY;
    g_server.listen_fd = INVALID_SOCK;
    g_server.port = (int)port_value;
    snprintf(g_server.bind_address,sizeof(g_server.bind_address),"%s",address);
    g_server.active_group = -1;
    g_server.upload_max_size = HW_UPLOAD_MAX_SIZE;
    g_server.max_threads = 0;  /* デフォルト同期モード（ランタイム非スレッドセーフ） */
    pthread_mutex_init(&g_server.sse_mutex, NULL);
    pthread_mutex_init(&g_server.thread_mutex, NULL);
    /* v5.0: recursive mutex for callback protection */
    {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&g_server.callback_mutex, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    /* v5.1: セッション・レートリミッタ mutex */
    pthread_mutex_init(&g_server.session_mutex, NULL);
    pthread_mutex_init(&g_server.rate_mutex, NULL);
    /* v5.4: スレッドローカルコンテキスト初期化 */
    if (!g_ctx_key_initialized) {
        pthread_key_create(&g_ctx_key, NULL);
        g_ctx_key_initialized = 1;
    }
    g_shutdown = 0;
    return hajimu_bool(true);
}

/* ローカル画面を配る場合の明示的なモード。任意のアドレスは受け取らない。 */
static Value fn_local_server_create(int argc, Value *argv) {
    Value port = argc ? argv[0] : hajimu_number(0);
    Value created = fn_server_create(1, &port);
    if (created.boolean) g_server.local_only = 1;
    return created;
}

static Value fn_local_write_token(int argc,Value *argv){
    if(argc!=1||!g_server.configured||!g_server.local_only||g_server.running)
        return hajimu_bool(false);
    // Invalid first setup remains fail-closed for non-read requests. An
    // invalid replacement cannot turn off or erase a previously valid token.
    g_server.local_token_required=1;
    if(argv[0].type!=VALUE_STRING || argv[0].string.byte_length!=HW_LOCAL_TOKEN_LENGTH ||
       !hw_local_token_shape(argv[0].string.data,(size_t)argv[0].string.byte_length))
        return hajimu_bool(false);
    memcpy(g_server.local_write_token,argv[0].string.data,HW_LOCAL_TOKEN_LENGTH);
    g_server.local_write_token[HW_LOCAL_TOKEN_LENGTH]=0;
    return hajimu_bool(true);
}

static Value fn_body_limit(int argc, Value *argv) {
    (void)argc;
    if (!g_server.configured || g_server.running || argv[0].type != VALUE_NUMBER)
        return hajimu_bool(false);
    double n=argv[0].number;
    if (!(n>=1 && n<=HW_MAX_CONFIGURED_BODY) || n!=(int)n) return hajimu_bool(false);
    g_server.body_limit=(size_t)n;
    return hajimu_bool(true);
}

/* リクエスト本文を UTF-8 文字列に変換せず、必要な区間だけバイト配列にする。 */
static Value fn_body_bytes(int argc, Value *argv) {
    (void)argc;
    const HttpRequest *req=ctx_req();
    if (!req || argv[0].type!=VALUE_NUMBER || argv[1].type!=VALUE_NUMBER) return hajimu_null();
    double start=argv[0].number,count=argv[1].number;
    if (!(start>=0 && start<=req->body_length && count>=0 && count<=65536) ||
        start!=(int)start || count!=(int)count || count>req->body_length-start) return hajimu_null();
    Value out=hajimu_array();
    for(int i=0;i<(int)count;i++)
        hajimu_array_push(&out,hajimu_number((unsigned char)req->body[(int)start+i]));
    return out;
}

static Value fn_body_length(int argc, Value *argv) {
    (void)argc; (void)argv;
    const HttpRequest *req=ctx_req();
    return req ? hajimu_number(req->body_length):hajimu_null();
}

/* --- ミドルウェア --- */

static Value fn_middleware(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_STRING) {
        fprintf(stderr, "[hajimu_web] エラー: ミドルウェア名が必要です\n");
        return hajimu_bool(false);
    }
    if (g_server.middleware_count >= HW_MAX_MIDDLEWARES)
        return hajimu_bool(false);

    const char *name = argv[0].string.data;
    Middleware *mw = &g_server.middlewares[g_server.middleware_count];
    memset(mw, 0, sizeof(*mw));
    mw->enabled = 1;
    snprintf(mw->name, sizeof(mw->name), "%s", name);

    if (strcmp(name, "logger") == 0) {
        mw->type = MW_LOGGER;
    } else if (strcmp(name, "CORS") == 0 || strcmp(name, "cors") == 0) {
        if (g_server.local_only) return hajimu_bool(false);
        mw->type = MW_CORS;
        g_server.cors_enabled = 1;
    } else if (strcmp(name, "security") == 0) {
        mw->type = MW_SECURITY;
    } else if (strcmp(name, "json") == 0) {
        mw->type = MW_JSON_PARSE;
    } else if (strcmp(name, "form") == 0) {
        mw->type = MW_FORM_PARSE;
    } else if (strcmp(name, "cache") == 0) {
        mw->type = MW_STATIC_CACHE;
        if (g_server.static_cache_seconds == 0)
            g_server.static_cache_seconds = 3600;
        g_server.static_etag = 1;
    } else if (strcmp(name, "rate_limit") == 0 ||
               strcmp(name, "rate-limit") == 0 ||
               strcmp(name, "ratelimit") == 0) {
        mw->type = MW_RATE_LIMIT;
        if (g_server.rate_limit_max == 0) {
            g_server.rate_limit_max = 100;   /* デフォルト: 100リクエスト/分 */
            g_server.rate_limit_window = 60;
        }
    } else if (strcmp(name, "compression") == 0 ||
               strcmp(name, "gzip") == 0) {
        mw->type = MW_COMPRESSION;
        g_server.compression_enabled = 1;
        if (g_server.compression_min_size == 0)
            g_server.compression_min_size = 1024;
    } else if (strcmp(name, "session") == 0) {
        mw->type = MW_SESSION;
        g_server.session_enabled = 1;
        if (g_server.session_timeout == 0)
            g_server.session_timeout = 1800;
    } else {
        fprintf(stderr,
            "[hajimu_web] warning: unknown middleware '%s'\n", name);
        return hajimu_bool(false);
    }

    g_server.middleware_count++;
    printf("[hajimu_web] ミドルウェア追加: %s\n", name);
    return hajimu_bool(true);
}

static Value fn_middleware_list(int argc, Value *argv) {
    (void)argc; (void)argv;
    Value arr = hajimu_array();
    for (int i = 0; i < g_server.middleware_count; i++)
        hajimu_array_push(&arr, hajimu_string(g_server.middlewares[i].name));
    return arr;
}

/* --- ルーティング --- */

static Value add_route(HttpMethod method, const char *raw_pattern,
                       int status, const char *content_type,
                       const char *body) {
    if (g_server.route_count >= HW_MAX_ROUTES)
        return hajimu_bool(false);

    Route *r = &g_server.routes[g_server.route_count++];
    memset(r, 0, sizeof(*r));
    r->method = method;

    if (g_server.active_group >= 0) {
        snprintf(r->pattern, sizeof(r->pattern), "%s%s",
                 g_server.groups[g_server.active_group].prefix,
                 raw_pattern);
    } else {
        snprintf(r->pattern, sizeof(r->pattern), "%s", raw_pattern);
    }

    int plen = (int)strlen(r->pattern);
    if (plen >= 2 && r->pattern[plen-1] == '*' && r->pattern[plen-2] == '/')
        r->is_wildcard = 1;

    r->has_static_response = 1;
    r->static_status = status;
    snprintf(r->static_content_type, sizeof(r->static_content_type),
             "%s", content_type);
    int body_len = (int)strlen(body);
    r->static_body = (char *)malloc(body_len + 1);
    if (r->static_body) {
        memcpy(r->static_body, body, body_len + 1);
        r->static_body_len = body_len;
    }
    r->c_handler = NULL;
    return hajimu_bool(true);
}

/* コールバック付きルートを追加 */
static Value add_callback_route(HttpMethod method, const char *raw_pattern,
                                Value *callback) {
    if (g_server.route_count >= HW_MAX_ROUTES)
        return hajimu_bool(false);

    Route *r = &g_server.routes[g_server.route_count++];
    memset(r, 0, sizeof(*r));
    r->method = method;

    if (g_server.active_group >= 0) {
        snprintf(r->pattern, sizeof(r->pattern), "%s%s",
                 g_server.groups[g_server.active_group].prefix,
                 raw_pattern);
    } else {
        snprintf(r->pattern, sizeof(r->pattern), "%s", raw_pattern);
    }

    int plen = (int)strlen(r->pattern);
    if (plen >= 2 && r->pattern[plen-1] == '*' && r->pattern[plen-2] == '/')
        r->is_wildcard = 1;

    r->has_static_response = 0;
    r->has_callback = 1;
    r->callback_func = *callback;
    r->c_handler = NULL;
    return hajimu_bool(true);
}

static Value fn_route_add(int argc, Value *argv) {
    if (argc < 5) return hajimu_bool(false);
    if (argv[0].type != VALUE_STRING || argv[1].type != VALUE_STRING ||
        argv[2].type != VALUE_NUMBER || argv[3].type != VALUE_STRING ||
        argv[4].type != VALUE_STRING)
        return hajimu_bool(false);
    return add_route(string_to_method(argv[0].string.data),
                     argv[1].string.data, (int)argv[2].number,
                     argv[3].string.data, argv[4].string.data);
}

static Value fn_get(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_GET, argv[0].string.data, &argv[1]);
    if (argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return add_route(METHOD_GET, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_post(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_POST, argv[0].string.data, &argv[1]);
    if (argc >= 4 && argv[1].type == VALUE_NUMBER)
        return add_route(METHOD_POST, argv[0].string.data,
                         (int)argv[1].number, argv[2].string.data,
                         argv[3].string.data);
    if (argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return add_route(METHOD_POST, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_put(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_PUT, argv[0].string.data, &argv[1]);
    if (argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return add_route(METHOD_PUT, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_delete(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_DELETE, argv[0].string.data, &argv[1]);
    if (argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return add_route(METHOD_DELETE, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_patch(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_PATCH, argv[0].string.data, &argv[1]);
    if (argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return add_route(METHOD_PATCH, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_all_methods(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)
        return add_callback_route(METHOD_ALL, argv[0].string.data, &argv[1]);
    if (argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    return add_route(METHOD_ALL, argv[0].string.data, 200,
                     "text/html; charset=utf-8", argv[1].string.data);
}

static Value fn_json_route(int argc, Value *argv) {
    if (argc < 3 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_NUMBER || argv[2].type != VALUE_STRING)
        return hajimu_bool(false);
    return add_route(METHOD_GET, argv[0].string.data,
                     (int)argv[1].number,
                     "application/json; charset=utf-8",
                     argv[2].string.data);
}

static Value fn_json_post(int argc, Value *argv) {
    if (argc < 3 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_NUMBER || argv[2].type != VALUE_STRING)
        return hajimu_bool(false);
    return add_route(METHOD_POST, argv[0].string.data,
                     (int)argv[1].number,
                     "application/json; charset=utf-8",
                     argv[2].string.data);
}

/* --- ルートグループ --- */

static Value fn_group(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_STRING) return hajimu_bool(false);
    if (g_server.group_count >= HW_MAX_GROUPS) return hajimu_bool(false);
    int idx = g_server.group_count++;
    snprintf(g_server.groups[idx].prefix,
             sizeof(g_server.groups[idx].prefix),
             "%s", argv[0].string.data);
    g_server.groups[idx].active = 1;
    g_server.active_group = idx;
    printf("[hajimu_web] ルートグループ: %s\n", argv[0].string.data);
    return hajimu_bool(true);
}

static Value fn_group_end(int argc, Value *argv) {
    (void)argc; (void)argv;
    if (g_server.active_group >= 0)
        g_server.groups[g_server.active_group].active = 0;
    g_server.active_group = -1;
    return hajimu_bool(true);
}

/* --- エラーハンドラ --- */

static Value fn_error_page(int argc, Value *argv) {
    if (argc < 3 || argv[0].type != VALUE_NUMBER ||
        argv[1].type != VALUE_STRING || argv[2].type != VALUE_STRING)
        return hajimu_bool(false);
    if (g_server.error_handler_count >= HW_MAX_ERROR_HANDLERS)
        return hajimu_bool(false);

    ErrorHandler *eh =
        &g_server.error_handlers[g_server.error_handler_count++];
    eh->status_code = (int)argv[0].number;
    snprintf(eh->content_type, sizeof(eh->content_type),
             "%s", argv[1].string.data);
    int body_len = argv[2].string.byte_length;
    eh->body = (char *)malloc(body_len + 1);
    if (eh->body) {
        memcpy(eh->body, argv[2].string.data, body_len + 1);
        eh->body_len = body_len;
    }
    return hajimu_bool(true);
}

static Value fn_json_error_page(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_NUMBER ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    if (g_server.error_handler_count >= HW_MAX_ERROR_HANDLERS)
        return hajimu_bool(false);

    ErrorHandler *eh =
        &g_server.error_handlers[g_server.error_handler_count++];
    eh->status_code = (int)argv[0].number;
    snprintf(eh->content_type, sizeof(eh->content_type),
             "application/json; charset=utf-8");
    int body_len = argv[1].string.byte_length;
    eh->body = (char *)malloc(body_len + 1);
    if (eh->body) {
        memcpy(eh->body, argv[1].string.data, body_len + 1);
        eh->body_len = body_len;
    }
    return hajimu_bool(true);
}

/* --- テンプレート --- */

static Value fn_template_dir(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_STRING) return hajimu_bool(false);
    snprintf(g_server.template_dir, sizeof(g_server.template_dir),
             "%s", argv[0].string.data);
    int len = (int)strlen(g_server.template_dir);
    if (len > 0 && g_server.template_dir[len - 1] == '/')
        g_server.template_dir[len - 1] = '\0';
    printf("[hajimu_web] テンプレートディレクトリ: %s\n", g_server.template_dir);
    return hajimu_bool(true);
}

static Value fn_template_var(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    if (g_server.template_global_count >= HW_MAX_TEMPLATE_VARS)
        return hajimu_bool(false);

    /* 既存キーの更新 */
    for (int i = 0; i < g_server.template_global_count; i++) {
        if (strcmp(g_server.template_globals[i].key,
                   argv[0].string.data) == 0) {
            snprintf(g_server.template_globals[i].value,
                     HW_MAX_HEADER_VALUE, "%s", argv[1].string.data);
            return hajimu_bool(true);
        }
    }

    int idx = g_server.template_global_count++;
    snprintf(g_server.template_globals[idx].key, 256,
             "%s", argv[0].string.data);
    snprintf(g_server.template_globals[idx].value, HW_MAX_HEADER_VALUE,
             "%s", argv[1].string.data);
    return hajimu_bool(true);
}

static Value fn_template_render(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_string("");

    TemplateVar vars[HW_MAX_TEMPLATE_VARS];
    int var_count = 0;
    for (int i = 1; i + 1 < argc && var_count < HW_MAX_TEMPLATE_VARS;
         i += 2) {
        if (argv[i].type == VALUE_STRING &&
            argv[i + 1].type == VALUE_STRING) {
            snprintf(vars[var_count].key, 256,
                     "%s", argv[i].string.data);
            snprintf(vars[var_count].value, HW_MAX_HEADER_VALUE,
                     "%s", argv[i + 1].string.data);
            var_count++;
        }
    }

    char *output = render_template_file(
        argv[0].string.data, vars, var_count);
    if (!output) {
        fprintf(stderr,
            "[hajimu_web] error: cannot load template '%s'\n",
            argv[0].string.data);
        return hajimu_string("");
    }
    Value result = hajimu_string(output);
    free(output);
    return result;
}

static Value fn_template_string(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_string("");

    TemplateVar vars[HW_MAX_TEMPLATE_VARS];
    int var_count = 0;
    for (int i = 1; i + 1 < argc && var_count < HW_MAX_TEMPLATE_VARS;
         i += 2) {
        if (argv[i].type == VALUE_STRING &&
            argv[i + 1].type == VALUE_STRING) {
            snprintf(vars[var_count].key, 256,
                     "%s", argv[i].string.data);
            snprintf(vars[var_count].value, HW_MAX_HEADER_VALUE,
                     "%s", argv[i + 1].string.data);
            var_count++;
        }
    }

    char output[HW_TEMPLATE_BUF];
    template_render(argv[0].string.data, vars, var_count,
                    output, sizeof(output));
    return hajimu_string(output);
}

static Value fn_template_get(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);

    Value rendered = fn_template_render(argc - 1, argv + 1);
    if (rendered.type == VALUE_STRING && rendered.string.byte_length > 0) {
        return add_route(METHOD_GET, argv[0].string.data, 200,
                         "text/html; charset=utf-8",
                         rendered.string.data);
    }
    return hajimu_bool(false);
}

/* --- 設定 --- */

static Value fn_static_dir(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_STRING) return hajimu_bool(false);
    snprintf(g_server.static_dir, sizeof(g_server.static_dir),
             "%s", argv[0].string.data);
    int len = (int)strlen(g_server.static_dir);
    if (len > 0 && g_server.static_dir[len - 1] == '/')
        g_server.static_dir[len - 1] = '\0';
    printf("[hajimu_web] 静的ファイルディレクトリ: %s\n", g_server.static_dir);
    return hajimu_bool(true);
}

static Value fn_static_cache(int argc, Value *argv) {
    (void)argc;
    if (argv[0].type != VALUE_NUMBER) return hajimu_bool(false);
    double seconds=argv[0].number;
    if(!(seconds>=0 && seconds<=31536000) || seconds!=(int)seconds) return hajimu_bool(false);
    g_server.static_cache_seconds=(int)seconds;
    g_server.static_etag=seconds>0;
    return hajimu_bool(true);
}

static Value fn_cors_enable(int argc, Value *argv) {
    if (g_server.local_only) return hajimu_bool(false);
    (void)argc; (void)argv;
    g_server.cors_enabled = 1;
    return hajimu_bool(true);
}

static Value fn_cors_config(int argc, Value *argv) {
    if (g_server.local_only) return hajimu_bool(false);
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    g_server.cors_enabled = 1;
    snprintf(g_server.cors_origin, sizeof(g_server.cors_origin),
             "%s", argv[0].string.data);
    if (argc >= 2 && argv[1].type == VALUE_STRING)
        snprintf(g_server.cors_methods, sizeof(g_server.cors_methods),
                 "%s", argv[1].string.data);
    if (argc >= 3 && argv[2].type == VALUE_STRING)
        snprintf(g_server.cors_headers, sizeof(g_server.cors_headers),
                 "%s", argv[2].string.data);
    return hajimu_bool(true);
}

/* レートリミッタ設定(最大リクエスト数, ウィンドウ秒) */
static Value fn_rate_limit_config(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER)
        return hajimu_bool(false);
    g_server.rate_limit_max = (int)argv[0].number;
    if (argc >= 2 && argv[1].type == VALUE_NUMBER)
        g_server.rate_limit_window = (int)argv[1].number;
    else
        g_server.rate_limit_window = 60;
    return hajimu_bool(true);
}

/* --- レスポンスヘルパー --- */

static Value fn_redirect(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);

    int status = 302;
    if (argc >= 3 && argv[2].type == VALUE_NUMBER)
        status = (int)argv[2].number;

    /* v5.3: XSS防止 — URLをHTMLエスケープ */
    char esc_url[512];
    html_escape(argv[1].string.data, esc_url, sizeof(esc_url));
    char body[1024];
    snprintf(body, sizeof(body),
        "<!DOCTYPE html><html><head>"
        "<meta http-equiv=\"refresh\" content=\"0;url=%s\">"
        "</head><body><p>Redirecting... "
        "<a href=\"%s\">%s</a></p></body></html>",
        esc_url, esc_url, esc_url);

    if (g_server.route_count >= HW_MAX_ROUTES) return hajimu_bool(false);
    Route *r = &g_server.routes[g_server.route_count++];
    memset(r, 0, sizeof(*r));
    r->method = METHOD_GET;
    snprintf(r->pattern, sizeof(r->pattern), "%s", argv[0].string.data);
    r->has_static_response = 1;
    r->static_status = status;
    snprintf(r->static_content_type, sizeof(r->static_content_type),
             "text/html; charset=utf-8");
    int body_len = (int)strlen(body);
    r->static_body = (char *)malloc(body_len + 1);
    if (r->static_body) {
        memcpy(r->static_body, body, body_len + 1);
        r->static_body_len = body_len;
    }
    /* v5.1: 静的リダイレクトにもLocationヘッダーを付与 */
    snprintf(r->redirect_location, sizeof(r->redirect_location),
             "%s", argv[1].string.data);
    return hajimu_bool(true);
}

/* --- #2 Cookie 設定 --- */

/* Cookie設定(名前, 値)  または  Cookie設定(名前, 値, オプション文字列) */
static Value fn_set_cookie(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);

    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    char cookie[HW_MAX_HEADER_VALUE];
    if (argc >= 3 && argv[2].type == VALUE_STRING) {
        /* オプション付き: Cookie設定("token", "abc123", "Path=/; HttpOnly; Secure; Max-Age=3600") */
        snprintf(cookie, sizeof(cookie), "%s=%s; %s",
                 argv[0].string.data, argv[1].string.data,
                 argv[2].string.data);
    } else {
        snprintf(cookie, sizeof(cookie), "%s=%s; Path=/; HttpOnly",
                 argv[0].string.data, argv[1].string.data);
    }
    response_set_header(resp, "Set-Cookie", cookie);
    return hajimu_bool(true);
}

/* Cookie削除(名前) */
static Value fn_delete_cookie(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);

    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    char cookie[HW_MAX_HEADER_VALUE];
    snprintf(cookie, sizeof(cookie),
             "%s=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0",
             argv[0].string.data);
    response_set_header(resp, "Set-Cookie", cookie);
    return hajimu_bool(true);
}

/* --- #3 レスポンスヘッダー設定 --- */

/* ヘッダー設定(キー, 値) */
static Value fn_set_header(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);

    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    response_set_header(resp, argv[0].string.data, argv[1].string.data);
    return hajimu_bool(true);
}

/* --- #4 ステータスコード動的設定 --- */

/* ステータス設定(コード) */
static Value fn_set_status(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER)
        return hajimu_bool(false);

    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    resp->status_code = (int)argv[0].number;
    return hajimu_bool(true);
}

/* --- #5 Content-Type 動的設定 --- */

/* コンテンツタイプ設定(タイプ) */
static Value fn_set_content_type(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);

    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    snprintf(resp->content_type, sizeof(resp->content_type),
             "%s", argv[0].string.data);
    return hajimu_bool(true);
}

/* --- #6 JSON ユーティリティ --- */

/* JSON解析(文字列) → はじむ値。構文・表現不能な入力はnull。 */
static int parse_json_argument(const Value *value,Value *out) {
    return value->type==VALUE_STRING && value->string.byte_length>=0 &&
        hw_json_as_value(value->string.data,(size_t)value->string.byte_length,out);
}
static Value fn_json_parse(int argc, Value *argv) {
    (void)argc;
    Value decoded=hajimu_null();
    if(!parse_json_argument(&argv[0],&decoded)) return hajimu_null();
    return decoded;
}
/* JSONのnullと解析失敗を明確に区別する。 */
static Value fn_json_strict(int argc, Value *argv) {
    (void)argc;
    Value decoded=hajimu_null();
    int success=parse_json_argument(&argv[0],&decoded);
    Value result={0};result.type=VALUE_ARRAY;
    result.array.elements=calloc(2,sizeof(Value));
    if(!result.array.elements){if(success)free_request(decoded);return hajimu_null();}
    result.array.length=result.array.capacity=2;
    result.array.elements[0]=hajimu_bool(success);
    result.array.elements[1]=success?decoded:hajimu_null();
    return result;
}

/* JSON の構文を検証する。便利パーサーの結果を成功判定として用いない。 */
static Value fn_json_valid(int argc, Value *argv) {
    (void)argc;
    return hajimu_bool(argv[0].type==VALUE_STRING &&
        argv[0].string.byte_length>=0 && hw_json_validate(argv[0].string.data,(size_t)argv[0].string.byte_length));
}

/* JSON生成 — はじむ値 → JSON 文字列 */
static int json_inner(Value *val,char *buf,int buf_size,int depth);
static int value_to_json(Value *val,char *buf,int size){return json_inner(val,buf,size,0);}

static int json_inner(Value *val,char *buf,int buf_size,int depth) {
    if(depth>48) return stored_printf(buf,(size_t)buf_size,"null");
    int written = 0;
    if (!val || buf_size <= 0) return 0;

    switch (val->type) {
        case VALUE_NULL:
            written = stored_printf(buf, buf_size, "null");
            break;
        case VALUE_BOOL:
            written = stored_printf(buf, buf_size, "%s",
                               val->boolean ? "true" : "false");
            break;
        case VALUE_NUMBER: {
            double n = val->number;
            if (n>=INT_MIN && n<=INT_MAX && n == (int)n)
                written = stored_printf(buf, buf_size, "%d", (int)n);
            else
                written = stored_printf(buf, buf_size, "%g", n);
            break;
        }
        case VALUE_STRING: {
            written = stored_printf(buf, buf_size, "\"");
            for (int i = 0; i < val->string.byte_length && written < buf_size - 2; i++) {
                char c = val->string.data[i];
                switch (c) {
                    case '"':  written += stored_printf(buf+written, buf_size-written, "\\\""); break;
                    case '\\': written += stored_printf(buf+written, buf_size-written, "\\\\"); break;
                    case '\n': written += stored_printf(buf+written, buf_size-written, "\\n"); break;
                    case '\t': written += stored_printf(buf+written, buf_size-written, "\\t"); break;
                    case '\r': written += stored_printf(buf+written, buf_size-written, "\\r"); break;
                    default:   buf[written++] = c; break;
                }
            }
            written += stored_printf(buf+written, buf_size-written, "\"");
            break;
        }
        case VALUE_ARRAY: {
            /* 配列の各要素が2要素配列なら → JSON object として出力 */
            int is_kv = 1;
            if (val->array.length > 0) {
                for (int i = 0; i < val->array.length; i++) {
                    Value *elem = &val->array.elements[i];
                    if (elem->type != VALUE_ARRAY || elem->array.length != 2 ||
                        elem->array.elements[0].type != VALUE_STRING) {
                        is_kv = 0;
                        break;
                    }
                }
            } else {
                is_kv = 0;
            }

            if (is_kv) {
                if (written < buf_size - 1) buf[written++] = '{';
                for (int i = 0; i < val->array.length && written < buf_size - 4; i++) {
                    if (i > 0 && written < buf_size - 3) buf[written++] = ',';
                    Value *pair = &val->array.elements[i];
                    written += json_inner(&pair->array.elements[0],
                                             buf+written, buf_size-written,depth+1);
                    if (written < buf_size - 2) buf[written++] = ':';
                    written += json_inner(&pair->array.elements[1],
                                             buf+written, buf_size-written,depth+1);
                }
                if (written < buf_size - 1) buf[written++] = '}';
            } else {
                if (written < buf_size - 1) buf[written++] = '[';
                for (int i = 0; i < val->array.length && written < buf_size - 4; i++) {
                    if (i > 0 && written < buf_size - 3) buf[written++] = ',';
                    written += json_inner(&val->array.elements[i],
                                             buf+written, buf_size-written,depth+1);
                }
                if (written < buf_size - 1) buf[written++] = ']';
            }
            if (written < buf_size) buf[written] = '\0';
            break;
        }
        case VALUE_DICT: {
            if (written < buf_size - 1) buf[written++] = '{';
            for (int i = 0; i < val->dict.length && written < buf_size - 4; i++) {
                if (i > 0 && written < buf_size - 3) buf[written++] = ',';
                /* キー */
                Value key_val={0};key_val.type=VALUE_STRING;
                key_val.string.data=val->dict.keys[i];
                key_val.string.byte_length=(int)strlen(val->dict.keys[i]);
                written += json_inner(&key_val, buf+written, buf_size-written,depth+1);
                if (written < buf_size - 2) buf[written++] = ':';
                /* 値 */
                written += json_inner(&val->dict.values[i],
                                         buf+written, buf_size-written,depth+1);
            }
            if (written < buf_size - 1) buf[written++] = '}';
            if (written < buf_size) buf[written] = '\0';
            break;
        }
        default:
            written = stored_printf(buf, buf_size, "null");
            break;
    }
    return written;
}

/* JSON生成(値) → 文字列 */
static Value fn_json_stringify(int argc, Value *argv) {
    if (argc < 1) return hajimu_string("null");
    char buf[HW_TEMPLATE_BUF];
    value_to_json(&argv[0], buf, sizeof(buf));
    return hajimu_string(buf);
}

/* --- 情報取得 --- */

static Value fn_route_list(int argc, Value *argv) {
    (void)argc; (void)argv;
    Value arr = hajimu_array();
    for (int i = 0; i < g_server.route_count; i++) {
        char desc[HW_MAX_PATH];
        snprintf(desc, sizeof(desc), "%s %s",
                 method_to_string(g_server.routes[i].method),
                 g_server.routes[i].pattern);
        hajimu_array_push(&arr, hajimu_string(desc));
    }
    return arr;
}

/* --- サーバー起動 / 停止 --- */

static Value fn_server_start(int argc, Value *argv) {
    if (g_server.tls_requested || !g_server.configured || g_server.running) return hajimu_bool(false);
    if(g_server.owner_interval){
        if(!g_server.local_only||g_server.max_threads)return hajimu_bool(false);
        for(int i=0;i<g_server.route_count;i++)
            if(g_server.routes[i].is_wildcard==2)return hajimu_bool(false);
    }
    if (argc && ((argv[0].type != VALUE_FUNCTION && argv[0].type != VALUE_BUILTIN) ||
                 !hajimu_runtime_available())) return hajimu_bool(false);
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[hajimu_web] エラー: WinSock 初期化に失敗しました\n");
        return hajimu_bool(false);
    }
#endif

    g_server.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_server.listen_fd == INVALID_SOCK) {
        fprintf(stderr, "[hajimu_web] エラー: ソケット作成に失敗しました\n");
        goto start_failed;
    }

    int opt = 1;
#ifdef _WIN32
    /* Windows の REUSEADDR は待受中のアドレスにも再 bind できる。ローカル画面は排他。 */
    if (g_server.local_only) {
        if (setsockopt(g_server.listen_fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       (const char *)&opt, sizeof(opt)) != 0) goto start_failed;
    } else
#endif
    {
        setsockopt(g_server.listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, g_server.bind_address, &addr.sin_addr) != 1) goto start_failed;
    addr.sin_port = htons((uint16_t)g_server.port);
    if (bind(g_server.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[hajimu_web] bind port %d failed (code %d)\n", g_server.port, sock_errno);
        goto start_failed;
    }
    if (listen(g_server.listen_fd, 128) < 0) goto start_failed;
    if(g_server.owner_interval&&!hw_owner_socket_mode(g_server.listen_fd,1))goto start_failed;

    /* 空きポートを探して閉じ直さず、実際に listen したソケットから番号を得る。 */
    socklen_t addr_len = sizeof(addr);
    if (getsockname(g_server.listen_fd, (struct sockaddr *)&addr, &addr_len) != 0) goto start_failed;
    g_server.port = ntohs(addr.sin_port);
    if (g_server.local_only) {
        /* ブラウザは HTTP の既定ポート :80 を Origin から省略する。 */
        if (g_server.port == 80)
            snprintf(g_server.local_origin, sizeof(g_server.local_origin), "http://127.0.0.1");
        else
            snprintf(g_server.local_origin, sizeof(g_server.local_origin), "http://127.0.0.1:%d", g_server.port);
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif

    g_server.running = 1;

    printf("\n");
    printf("  +==========================================+\n");
    printf("  |   はじむウェブ v5.4 サーバー起動          |\n");
    printf("  |                                          |\n");
    printf("  |   http://%s:%d\n", g_server.bind_address,g_server.port);
    printf("  |                                          |\n");
    printf("  |   ルート数:        %3d                   |\n",
           g_server.route_count);
    printf("  |   ミドルウェア数:  %2d                    |\n",
           g_server.middleware_count);
    if (g_server.static_dir[0])
        printf("  |   静的ファイル: %-25s |\n", g_server.static_dir);
    if (g_server.template_dir[0])
        printf("  |   テンプレート: %-25s |\n", g_server.template_dir);
    printf("  |   Ctrl+C で停止                          |\n");
    printf("  +==========================================+\n");
    printf("\n");

    if (argc) {
        /* accept 前の呼出元スレッドで一度だけ通知。ハンドラは待たずに戻る。 */
        Value port = hajimu_number(g_server.port);
        Value result = hajimu_call(&argv[0], 1, &port);
        if (release_result) release_result(&result);
    }
    fflush(stdout);
    /* メインイベントループ (v5.0: スレッドプール) */
    while (!g_shutdown) {
        if(g_server.owner_interval){
            int ready=hw_owner_wait_readable(g_server.listen_fd,hw_owner_clock_ms()+1000.0);
            if(ready<0){
                if(!g_shutdown)g_server.owner_failed=1;
                break;
            }
            if(!ready)continue;
        }
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        socket_t client_fd = accept(g_server.listen_fd,
            (struct sockaddr *)&client_addr, &client_len);
        if (client_fd == INVALID_SOCK) {
            if (g_shutdown) break;
            continue;
        }
        if(g_server.owner_interval&&!hw_owner_socket_mode(client_fd,0)){
            close_socket(client_fd);continue;
        }
        /* v5.2: TCP_NODELAY — 小レスポンスの遅延を解消 */
        {
            int nodelay = 1;
            setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY,
                       (const char *)&nodelay, sizeof(nodelay));
        }
        /* スレッド数チェック */
        pthread_mutex_lock(&g_server.thread_mutex);
        int can_thread = (g_server.active_threads < g_server.max_threads);
        if (can_thread) g_server.active_threads++;
        pthread_mutex_unlock(&g_server.thread_mutex);
        if (can_thread) {
            ClientThreadArg *ca = (ClientThreadArg *)malloc(sizeof(ClientThreadArg));
            if (!ca) {
                handle_client(client_fd, &client_addr);
                pthread_mutex_lock(&g_server.thread_mutex);
                g_server.active_threads--;
                pthread_mutex_unlock(&g_server.thread_mutex);
                continue;
            }
            ca->fd = client_fd;
            ca->addr = client_addr;
            pthread_t th;
            pthread_attr_t attributes;
            int created=-1;
            if(pthread_attr_init(&attributes)==0) {
                /* リクエスト/レスポンス構造体とテンプレート処理に必要な余裕を取る。 */
                if(pthread_attr_setstacksize(&attributes,8u*1024u*1024u)==0)
                    created=pthread_create(&th,&attributes,client_thread_func,ca);
                pthread_attr_destroy(&attributes);
            }
            if (created == 0) {
                pthread_detach(th);
            } else {
                handle_client(client_fd, &client_addr);
                free(ca);
                pthread_mutex_lock(&g_server.thread_mutex);
                g_server.active_threads--;
                pthread_mutex_unlock(&g_server.thread_mutex);
            }
        } else if (g_server.max_threads > 0) {
            /* 予算が尽きたら新たなアプリ処理を開始しない。 */
            static const char busy[]="HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                "Cache-Control: no-store\r\nContent-Length: 0\r\n\r\n";
            send_all(client_fd,busy,sizeof(busy)-1,0);
            close_socket(client_fd);
        } else {
            handle_client(client_fd, &client_addr);
        }
    }

    /* クリーンアップ */
    if (g_server.listen_fd != INVALID_SOCK) {
        close_socket(g_server.listen_fd);
        g_server.listen_fd = INVALID_SOCK;
    }

    /* SSE クライアント切断 */
    pthread_mutex_lock(&g_server.sse_mutex);
    for (int i = 0; i < HW_MAX_SSE_CLIENTS; i++) {
        if (g_server.sse_clients[i].active) {
            shutdown(g_server.sse_clients[i].fd,2);
        }
    }
    pthread_mutex_unlock(&g_server.sse_mutex);
    /* The owning thread closes each accepted socket. Wait for all users of
     * callback state / mutexes, including streams not yet assigned a slot. */
    for(;;){
        pthread_mutex_lock(&g_server.thread_mutex);
        int done=!g_server.active_threads && !g_server.active_streams;
        pthread_mutex_unlock(&g_server.thread_mutex);
        if(done) break;
        hjp_sleep_us(10000);
    }
    // 接続を閉じた後も所有者の終了処理を協調実行し、結果が確定するまで待つ。
    int owner_ok=!g_server.owner_interval||hw_owner_drain();
    owner_ok=owner_ok&&!g_server.owner_failed;
    clear_server_config();
    g_server.running = 0;
#ifdef _WIN32
    WSACleanup();
#endif

    printf("\n[hajimu_web] サーバー停止 "
           "(リクエスト数: %lld, エラー数: %lld)\n",
           g_server.total_requests, g_server.error_count);
    return hajimu_bool(owner_ok);

start_failed:
    if (g_server.listen_fd != INVALID_SOCK) {
        close_socket(g_server.listen_fd);
        g_server.listen_fd = INVALID_SOCK;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return hajimu_bool(false);
}

static Value fn_server_stop(int argc, Value *argv) {
    (void)argc; (void)argv;
    if (!g_server.running) return hajimu_bool(true);
    g_shutdown = 1;
    if (g_server.listen_fd != INVALID_SOCK) {
        close_socket(g_server.listen_fd);
        g_server.listen_fd = INVALID_SOCK;
    }
    return hajimu_bool(true);
}

static Value fn_get_port(int argc, Value *argv) {
    (void)argc; (void)argv;
    return hajimu_number(g_server.port);
}

static Value fn_is_running(int argc, Value *argv) {
    (void)argc; (void)argv;
    return hajimu_bool(g_server.running && !g_shutdown);
}


/* ================================================================= */
/* v4.0 新プラグイン関数                                               */
/* ================================================================= */

/* --- ユーザー定義ミドルウェア --- */

/* 使用(関数) or 使用(パス, 関数) — ユーザー定義ミドルウェアを登録 (v5.0: パス限定) */
static Value fn_use(int argc, Value *argv) {
    Value *fn_arg = NULL;
    const char *path = NULL;
    if (argc >= 2 && argv[0].type == VALUE_STRING &&
        (argv[1].type == VALUE_FUNCTION || argv[1].type == VALUE_BUILTIN)) {
        path = argv[0].string.data;
        fn_arg = &argv[1];
    } else if (argc >= 1 &&
               (argv[0].type == VALUE_FUNCTION || argv[0].type == VALUE_BUILTIN)) {
        fn_arg = &argv[0];
    } else {
        return hajimu_bool(false);
    }
    if (g_server.middleware_count >= HW_MAX_MIDDLEWARES)
        return hajimu_bool(false);

    Middleware *mw = &g_server.middlewares[g_server.middleware_count++];
    memset(mw, 0, sizeof(*mw));
    mw->type = MW_USER_CALLBACK;
    mw->enabled = 1;
    mw->callback_func = *fn_arg;
    if (path) {
        snprintf(mw->path, sizeof(mw->path), "%s", path);
        mw->has_path = 1;
    }
    snprintf(mw->name, sizeof(mw->name), "user_%d", g_server.middleware_count);
    if (path)
        printf("[hajimu_web] ユーザーミドルウェア追加: %s\n", path);
    else
        printf("[hajimu_web] ユーザーミドルウェア追加\n");
    return hajimu_bool(true);
}

/* --- レスポンスAPI強化 --- */

/* JSON送信(値) — コールバック内でJSON応答 */
static Value fn_json_send(int argc, Value *argv) {
    if (argc < 1) return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    char buf[HW_TEMPLATE_BUF];
    value_to_json(&argv[0], buf, sizeof(buf));
    snprintf(resp->content_type, sizeof(resp->content_type),
             "application/json; charset=utf-8");
    response_set_body(resp, buf, (int)strlen(buf));
    return hajimu_bool(true);
}

/* テキスト送信(文字列) */
static Value fn_text_send(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    snprintf(resp->content_type, sizeof(resp->content_type),
             "text/plain; charset=utf-8");
    response_set_body(resp, argv[0].string.data, argv[0].string.byte_length);
    return hajimu_bool(true);
}

/* HTML送信(文字列) */
static Value fn_html_send(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    snprintf(resp->content_type, sizeof(resp->content_type),
             "text/html; charset=utf-8");
    response_set_body(resp, argv[0].string.data, argv[0].string.byte_length);
    return hajimu_bool(true);
}

/* ファイル送信(パス, ダウンロード名?) */
static Value fn_send_file(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* v5.3: パストラバーサル防止 */
    if (strstr(argv[0].string.data, "..") != NULL)
        return hajimu_bool(false);
    FILE *f = fopen(argv[0].string.data, "rb");
    if (!f) return hajimu_bool(false);
    fseek(f, 0, SEEK_END); long fsize = ftell(f); fseek(f, 0, SEEK_SET);
    if (fsize <= 0 || fsize > HW_MAX_BODY) { fclose(f); return hajimu_bool(false); }
    char *data = (char *)malloc(fsize);
    if (!data) { fclose(f); return hajimu_bool(false); }
    /* v5.4: fread 戻り値チェック */
    if ((long)fread(data, 1, fsize, f) != fsize) { free(data); fclose(f); return hajimu_bool(false); }
    fclose(f);
    const char *mime = get_mime_type(argv[0].string.data);
    snprintf(resp->content_type, sizeof(resp->content_type), "%s", mime);
    if (argc >= 2 && argv[1].type == VALUE_STRING) {
        char cd[512];
        snprintf(cd, sizeof(cd), "attachment; filename=\"%s\"",
                 argv[1].string.data);
        response_set_header(resp, "Content-Disposition", cd);
    }
    response_set_body(resp, data, (int)fsize);
    free(data);
    return hajimu_bool(true);
}

/* --- セッション管理 --- */

/* セッション取得(キー) — v5.4: スレッドセーフ */
static Value fn_session_get(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_null();
    char buf[HW_MAX_HEADER_VALUE];
    if (session_get_var_safe(ctx_session_id(), argv[0].string.data,
                             buf, sizeof(buf)))
        return hajimu_string(buf);
    return hajimu_null();
}

/* セッション設定(キー, 値) — v5.4: スレッドセーフ */
static Value fn_session_set(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING) return hajimu_bool(false);
    return hajimu_bool(session_set_var_safe(ctx_session_id(),
                       argv[0].string.data, argv[1].string.data));
}

/* セッション削除(キー) — v5.4: スレッドセーフ */
static Value fn_session_del(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    return hajimu_bool(session_delete_var_safe(ctx_session_id(),
                       argv[0].string.data));
}

/* セッション破棄() — v5.4: スレッドセーフ */
static Value fn_session_destroy(int argc, Value *argv) {
    (void)argc; (void)argv;
    int ok = session_destroy_safe(ctx_session_id());
    if (ok) {
        char *__sid = ctx_session_id();
        if (__sid) __sid[0] = '\0';
    }
    return hajimu_bool(ok);
}

/* セッション有効期限(秒) */
static Value fn_session_timeout(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER) return hajimu_bool(false);
    g_server.session_timeout = (int)argv[0].number;
    return hajimu_bool(true);
}

/* --- Keep-Alive 設定 --- */

/* キープアライブ(有効, タイムアウト秒?, 最大リクエスト?) */
static Value fn_keep_alive(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_BOOL)
        return hajimu_bool(false);
    if(!g_server.configured || g_server.running) return hajimu_bool(false);
    double timeout=argc>=2&&argv[1].type==VALUE_NUMBER?argv[1].number:argc>=2?-1:15;
    double requests=argc>=3&&argv[2].type==VALUE_NUMBER?argv[2].number:argc>=3?-1:100;
    if(!(timeout>=1&&timeout<=30) || timeout!=(int)timeout ||
       !(requests>=1&&requests<=1000) || requests!=(int)requests) return hajimu_bool(false);
    g_server.keep_alive_enabled=argv[0].boolean ? 1:0;
    g_server.keep_alive_timeout=(int)timeout;
    g_server.keep_alive_max_requests=(int)requests;
    return hajimu_bool(true);
}

/* --- SSE --- */

/* SSE(パス, コールバック?) */
static Value fn_sse_route(int argc, Value *argv) {
    if(g_server.owner_interval)return hajimu_bool(false);
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    if (g_server.route_count >= HW_MAX_ROUTES) return hajimu_bool(false);
    Route *r = &g_server.routes[g_server.route_count++];
    memset(r, 0, sizeof(*r));
    r->method = METHOD_GET;
    snprintf(r->pattern, sizeof(r->pattern), "%s", argv[0].string.data);
    r->has_callback = 1;
    r->is_wildcard = 2;  /* SSE マーカー */
    if (argc >= 2 && (argv[1].type == VALUE_FUNCTION ||
                      argv[1].type == VALUE_BUILTIN))
        r->callback_func = argv[1];
    /* SSE mutex は fn_server_create で初期化済み — 二重初期化しない */
    return hajimu_bool(true);
}

/* SSE送信(パス, イベント, データ) */
static Value fn_sse_send(int argc, Value *argv) {
    if (argc < 3 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING || argv[2].type != VALUE_STRING)
        return hajimu_bool(false);
    sse_send_to_path(argv[0].string.data, argv[1].string.data,
                     argv[2].string.data);
    return hajimu_bool(true);
}

/* SSEブロードキャスト(イベント, データ) */
static Value fn_sse_broadcast(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING) return hajimu_bool(false);
    sse_send_to_path(NULL, argv[0].string.data, argv[1].string.data);
    return hajimu_bool(true);
}

/* --- エラーハンドラコールバック --- */

/* エラーハンドラ(関数) — v5.0: 複数チェーン */
static Value fn_error_handler(int argc, Value *argv) {
    if (argc < 1 || (argv[0].type != VALUE_FUNCTION &&
                     argv[0].type != VALUE_BUILTIN))
        return hajimu_bool(false);
    if (g_server.error_callback_count >= HW_MAX_ERROR_CALLBACKS)
        return hajimu_bool(false);
    g_server.error_callbacks[g_server.error_callback_count++] = argv[0];
    return hajimu_bool(true);
}

/* --- バリデーション --- */

/* バリデーション(値, ルール) */
static Value fn_validate(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    const char *value = argv[0].string.data;
    const char *rule  = argv[1].string.data;

    if (strcmp(rule, "required") == 0 ||
        strcmp(rule, "\xe5\xbf\x85\xe9\xa0\x88") == 0)     /* 必須 */
        return hajimu_bool(value[0] != '\0');

    const char *colon = strchr(rule, ':');
    if (!colon) colon = strstr(rule, "\xef\xbc\x9a"); /* ： full-width */
    if (colon) {
        int param = atoi(colon + 1);
        /* ASCII colon or UTF-8 full-width colon */
        if (strncmp(rule, "min", 3) == 0 ||
            strncmp(rule, "\xe6\x9c\x80\xe5\xb0\x8f", 6) == 0)
            return hajimu_bool((int)strlen(value) >= param);
        if (strncmp(rule, "max", 3) == 0 ||
            strncmp(rule, "\xe6\x9c\x80\xe5\xa4\xa7", 6) == 0)
            return hajimu_bool((int)strlen(value) <= param);
    }

    if (strcmp(rule, "email") == 0 ||
        strcmp(rule, "\xe3\x83\xa1\xe3\x83\xbc\xe3\x83\xab") == 0)
        return hajimu_bool(strchr(value, '@') && strchr(value, '.'));

    if (strcmp(rule, "number") == 0 ||
        strcmp(rule, "\xe6\x95\xb0\xe5\x80\xa4") == 0) {
        char *end; strtod(value, &end);
        return hajimu_bool(end != value && *end == '\0');
    }

    if (strcmp(rule, "url") == 0 || strcmp(rule, "URL") == 0)
        return hajimu_bool(strncmp(value, "http://", 7) == 0 ||
                           strncmp(value, "https://", 8) == 0);

    return hajimu_bool(true);
}

/* --- HTTPS 設定 --- */

/* HTTPS設定(証明書パス, 鍵パス) */
static Value fn_tls_config(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    /* No TLS transport is wired to the accept/read/write path. Never claim
     * success or continue to serve HTTP when the caller required HTTPS. */
    g_server.tls_requested=1;
    g_server.tls_enabled=0;
    fprintf(stderr,"[hajimu_web] Terminate HTTPS at a reverse proxy.\n");
    return hajimu_bool(false);
}

/* --- 圧縮設定 --- */

/* 圧縮最小サイズ(バイト) */
static Value fn_compression_min_size(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER)
        return hajimu_bool(false);
    g_server.compression_min_size = (int)argv[0].number;
    return hajimu_bool(true);
}

/* --- アップロード設定 --- */

/* アップロードディレクトリ(パス) */
static Value fn_upload_dir(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    snprintf(g_server.upload_dir, HW_MAX_PATH, "%s", argv[0].string.data);
    return hajimu_bool(true);
}

/* アップロード最大サイズ(バイト) */
static Value fn_upload_max_size(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER) return hajimu_bool(false);
    g_server.upload_max_size = (int)argv[0].number;
    return hajimu_bool(true);
}

/* アップロード保存(リクエスト, インデックス, 保存パス?) */
static Value fn_upload_save(int argc, Value *argv) {
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_bool(false);
    if (argc < 1 || argv[0].type != VALUE_NUMBER) return hajimu_bool(false);
    int idx = (int)argv[0].number;
    if (idx < 0 || idx >= req->upload_count) return hajimu_bool(false);

    UploadedFile *uf = &req->uploads[idx];
    /* パストラバーサル防御: ファイル名から危険な文字を除去 */
    char safe_filename[256];
    snprintf(safe_filename, sizeof(safe_filename), "%s", uf->filename);
    if (strstr(safe_filename, "..") || safe_filename[0] == '/' ||
        safe_filename[0] == '\\') {
        /* basename のみ抽出 */
        const char *bn = strrchr(safe_filename, '/');
        if (!bn) bn = strrchr(safe_filename, '\\');
        if (bn) memmove(safe_filename, bn + 1, strlen(bn + 1) + 1);
        /* まだ .. を含む場合は拒否 */
        if (strstr(safe_filename, "..") || safe_filename[0] == '\0')
            return hajimu_bool(false);
    }
    char path[HW_MAX_PATH];
    if (argc >= 2 && argv[1].type == VALUE_STRING) {
        snprintf(path, sizeof(path), "%s", argv[1].string.data);
        /* 明示パスでもトラバーサルチェック */
        if (strstr(path, "..")) return hajimu_bool(false);
    } else if (g_server.upload_dir[0])
        snprintf(path, sizeof(path), "%s/%s",
                 g_server.upload_dir, safe_filename);
    else
        snprintf(path, sizeof(path), "%s", safe_filename);

    FILE *f = fopen(path, "wb");
    if (!f) return hajimu_bool(false);
    fwrite(uf->data, 1, uf->data_len, f);
    fclose(f);
    return hajimu_string(path);
}

/* --- ルーターマウント --- */

/* マウント(プレフィックス, ルート配列)
   ルート配列 = [["GET", "/path", コールバック], ...] */
static Value fn_mount(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_ARRAY)
        return hajimu_bool(false);

    const char *prefix = argv[0].string.data;
    int count = 0;
    for (int i = 0; i < argv[1].array.length; i++) {
        Value *entry = &argv[1].array.elements[i];
        if (entry->type != VALUE_ARRAY || entry->array.length < 3)
            continue;
        Value *method_v = &entry->array.elements[0];
        Value *path_v   = &entry->array.elements[1];
        Value *handler  = &entry->array.elements[2];
        if (method_v->type != VALUE_STRING ||
            path_v->type != VALUE_STRING) continue;
        if (handler->type != VALUE_FUNCTION &&
            handler->type != VALUE_BUILTIN) continue;
        if (g_server.route_count >= HW_MAX_ROUTES) break;

        HttpMethod method = string_to_method(method_v->string.data);
        char full_path[HW_MAX_PATH];
        snprintf(full_path, sizeof(full_path), "%s%s",
                 prefix, path_v->string.data);

        Route *r = &g_server.routes[g_server.route_count++];
        memset(r, 0, sizeof(*r));
        r->method = method;
        snprintf(r->pattern, sizeof(r->pattern), "%s", full_path);
        int plen = (int)strlen(r->pattern);
        if (plen >= 2 && r->pattern[plen-1] == '*' && r->pattern[plen-2] == '/')
            r->is_wildcard = 1;
        r->has_callback = 1;
        r->callback_func = *handler;
        count++;
    }
    printf("[hajimu_web] マウント: %s (%d ルート)\n", prefix, count);
    return hajimu_number(count);
}


/* ================================================================= */
/* v5.0 新プラグイン関数                                               */
/* ================================================================= */

/* --- 動的リダイレクト (コールバック内) --- */
/* リダイレクト(URL) or リダイレクト(URL, ステータス) */
static Value fn_dynamic_redirect(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    int status = 302;
    if (argc >= 2 && argv[1].type == VALUE_NUMBER)
        status = (int)argv[1].number;
    resp->status_code = status;
    response_set_header(resp, "Location", argv[0].string.data);
    /* v5.3: XSS防止 — URLをHTMLエスケープ */
    char esc_url2[512];
    html_escape(argv[0].string.data, esc_url2, sizeof(esc_url2));
    char body[512];
    int blen = stored_printf(body, sizeof(body),
        "<!DOCTYPE html><html><body>"
        "<p>Redirecting to <a href=\"%s\">%s</a></p>"
        "</body></html>",
        esc_url2, esc_url2);
    response_set_body(resp, body, blen);
    return hajimu_bool(true);
}

/* --- コールバック内テンプレート描画 --- */
/* 描画(ファイル名, キー1, 値1, ...) */
static Value fn_render(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    TemplateVar vars[HW_MAX_TEMPLATE_VARS];
    int var_count = 0;
    for (int i = 1; i + 1 < argc && var_count < HW_MAX_TEMPLATE_VARS; i += 2) {
        if (argv[i].type == VALUE_STRING && argv[i+1].type == VALUE_STRING) {
            snprintf(vars[var_count].key, 256, "%s", argv[i].string.data);
            snprintf(vars[var_count].value, HW_MAX_HEADER_VALUE,
                     "%s", argv[i+1].string.data);
            var_count++;
        }
    }
    char *output = render_template_file(argv[0].string.data, vars, var_count);
    if (!output) return hajimu_bool(false);
    snprintf(resp->content_type, sizeof(resp->content_type),
             "text/html; charset=utf-8");
    response_set_body(resp, output, (int)strlen(output));
    free(output);
    return hajimu_bool(true);
}

/* --- Chunked Transfer Encoding --- */
/* 書き込み(データ) — チャンク転送モードでデータを送信 */
static Value fn_write_chunk(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    socket_t fd = ctx_fd();
    if (!resp || fd == INVALID_SOCK) return hajimu_bool(false);
    const HttpRequest *request=ctx_req();
    if (!request || request->method==METHOD_HEAD || strcmp(request->http_version,"HTTP/1.0")==0 ||
        (resp->sent && !resp->chunked_started)) return hajimu_bool(false);

    if (!resp->sent) {
        /* 最初の書き込み: ヘッダーを送信 */
        char date[64];
        get_http_date(date, sizeof(date));
        /* v5.4: HTTP バージョンをリクエストに合わせる */
        HttpRequest *__creq = ctx_req();
        const char *__cver = (__creq && strcmp(__creq->http_version, "HTTP/1.0") == 0)
                              ? "HTTP/1.0" : "HTTP/1.1";
        char hdr[2048];
        int hlen = stored_printf(hdr, sizeof(hdr),
            "%s %d %s\r\n"
            "Content-Type: %s\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Date: %s\r\n"
            "Server: hajimu_web/5.4\r\n"
            "Connection: %s\r\n",
            __cver, resp->status_code, status_text(resp->status_code),
            resp->content_type, date,
            g_server.keep_alive_enabled ? "keep-alive" : "close");
        if(g_server.local_only)
            hlen += stored_printf(hdr+hlen,sizeof(hdr)-hlen,"Cache-Control: no-store\r\n");
        for (int i = 0; i < resp->header_count; i++)
            hlen += stored_printf(hdr + hlen, sizeof(hdr) - hlen,
                "%s: %s\r\n", resp->headers[i].key, resp->headers[i].value);
        hlen += stored_printf(hdr + hlen, sizeof(hdr) - hlen, "\r\n");
        if(hlen>=(int)sizeof(hdr)-1 || send_all(fd,hdr,hlen,0)<0) return hajimu_bool(false);
        resp->sent=1;
        resp->chunked_started = 1;
    }
    /* チャンクデータ送信 */
    char chunk_hdr[32];
    int ch = snprintf(chunk_hdr, sizeof(chunk_hdr), "%x\r\n",
                      argv[0].string.byte_length);
    if(!argv[0].string.byte_length) return hajimu_bool(true);
    if(send_all(fd,chunk_hdr,ch,0)<0 ||
       send_all(fd,argv[0].string.data,argv[0].string.byte_length,0)<0 ||
       send_all(fd,"\r\n",2,0)<0) return hajimu_bool(false);
    return hajimu_bool(true);
}

/* バイナリのチャンク送信（最大 65536 バイト/呼出）。 */
static Value fn_write_binary(int argc, Value *argv) {
    (void)argc;
    if(argv[0].type!=VALUE_ARRAY || argv[0].array.length<0 ||
       argv[0].array.length>65536) return hajimu_bool(false);
    char bytes[65536];
    for(int i=0;i<argv[0].array.length;i++){
        const Value *n=&argv[0].array.elements[i];
        if(n->type!=VALUE_NUMBER || !(n->number>=0 && n->number<=255) ||
           n->number!=(int)n->number) return hajimu_bool(false);
        bytes[i]=(char)(unsigned char)n->number;
    }
    Value input={0};
    input.type=VALUE_STRING;
    input.string.data=bytes;
    input.string.byte_length=argv[0].array.length;
    return fn_write_chunk(1,&input);
}

/* 終了(データ?) — チャンク転送を終了 */
static Value fn_end_chunk(int argc, Value *argv) {
    HttpResponse *resp = ctx_resp();
    socket_t fd = ctx_fd();
    if (!resp || fd == INVALID_SOCK || (resp->sent&&!resp->chunked_started)) return hajimu_bool(false);

    if(argc>=1 && argv[0].type==VALUE_STRING){
        if(!fn_write_chunk(argc,argv).boolean) return hajimu_bool(false);
    } else if(!resp->chunked_started){
        Value empty=hajimu_string("");
        Value ok=fn_write_chunk(1,&empty);
        free(empty.string.data);
        if(!ok.boolean) return hajimu_bool(false);
    }

    /* 終端チャンク */
    if(send_all(fd,"0\r\n\r\n",5,0)<0) return hajimu_bool(false);
    resp->sent = 1;
    resp->chunked_started = 0;
    return hajimu_bool(true);
}

/* --- コンテンツネゴシエーション --- */

/* v5.1: Accept ヘッダーをq値付きで解析 */
typedef struct {
    char type[128];
    double q;
} AcceptEntry;

static int parse_accept_header(const char *accept, AcceptEntry *entries, int max) {
    int count = 0;
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", accept);
    char *saveptr = NULL;
    char *token = strtok_r(buf, ",", &saveptr);
    while (token && count < max) {
        while (*token == ' ') token++;
        entries[count].q = 1.0;
        /* q= パラメータ解析 */
        char *semi = strchr(token, ';');
        if (semi) {
            *semi = '\0';
            char *qp = strstr(semi + 1, "q=");
            if (qp) entries[count].q = strtod(qp + 2, NULL);
        }
        /* 末尾空白除去 */
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') *end-- = '\0';
        snprintf(entries[count].type, sizeof(entries[count].type), "%s", token);
        count++;
        token = strtok_r(NULL, ",", &saveptr);
    }
    /* q値の降順ソート（簡易バブルソート） */
    for (int i = 0; i < count - 1; i++) {
        for (int j = i + 1; j < count; j++) {
            if (entries[j].q > entries[i].q) {
                AcceptEntry tmp = entries[i];
                entries[i] = entries[j];
                entries[j] = tmp;
            }
        }
    }
    return count;
}

static int accept_matches(const char *accept_type, const char *check_type) {
    if (strcmp(accept_type, "*/*") == 0) return 1;
    if (strcmp(accept_type, check_type) == 0) return 1;
    /* e.g. text/star vs text/html */
    char major[64];
    snprintf(major, sizeof(major), "%s", check_type);
    char *slash = strchr(major, '/');
    if (slash) {
        snprintf(slash, sizeof(major) - (slash - major), "/*");
        if (strcmp(accept_type, major) == 0) return 1;
    }
    return 0;
}

/* 受入確認(タイプ) — Accept ヘッダーに指定タイプが含まれるか */
static Value fn_accepts(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_bool(false);
    const char *accept = get_header(req, "Accept");
    if (!accept) return hajimu_bool(false);
    const char *type = argv[0].string.data;
    AcceptEntry entries[32];
    int n = parse_accept_header(accept, entries, 32);
    for (int i = 0; i < n; i++) {
        if (entries[i].q > 0 && accept_matches(entries[i].type, type))
            return hajimu_bool(true);
    }
    return hajimu_bool(false);
}

/* フォーマット応答(配列) — Content Negotiation で応答切替
   配列 = [["text/html", コールバック], ["application/json", コールバック], ...] */
static Value fn_format(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_ARRAY) return hajimu_bool(false);
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_bool(false);
    const char *accept = get_header(req, "Accept");
    if (!accept) accept = "*/*";

    AcceptEntry entries[32];
    int n = parse_accept_header(accept, entries, 32);

    /* q値降順で、最初にマッチするハンドラを実行 */
    for (int ai = 0; ai < n; ai++) {
        if (entries[ai].q <= 0) continue;
        for (int i = 0; i < argv[0].array.length; i++) {
            Value *entry = &argv[0].array.elements[i];
            if (entry->type != VALUE_ARRAY || entry->array.length < 2) continue;
            if (entry->array.elements[0].type != VALUE_STRING) continue;
            const char *type = entry->array.elements[0].string.data;
            if (accept_matches(entries[ai].type, type)) {
                Value *handler = &entry->array.elements[1];
                if (handler->type == VALUE_FUNCTION || handler->type == VALUE_BUILTIN) {
                    HttpResponse *resp = ctx_resp();
                    if (resp)
                        snprintf(resp->content_type, sizeof(resp->content_type),
                                 "%s", type);
                    Value rv = hajimu_call(handler, 0, NULL);
                    return rv;
                } else if (handler->type == VALUE_STRING) {
                    return *handler;
                }
            }
        }
    }
    return hajimu_bool(false);
}

/* --- ヘッダーユーティリティ --- */

/* ヘッダー追加(キー, 値) — 既存ヘッダーにカンマ区切りで追記 */
static Value fn_append_header(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* 既存ヘッダー検索 */
    for (int i = 0; i < resp->header_count; i++) {
        if (strcasecmp(resp->headers[i].key, argv[0].string.data) == 0) {
            char combined[HW_MAX_HEADER_VALUE];
            snprintf(combined, sizeof(combined), "%s, %s",
                     resp->headers[i].value, argv[1].string.data);
            snprintf(resp->headers[i].value, HW_MAX_HEADER_VALUE, "%s", combined);
            return hajimu_bool(true);
        }
    }
    /* 新規追加 */
    response_set_header(resp, argv[0].string.data, argv[1].string.data);
    return hajimu_bool(true);
}

/* Location設定(URL) */
static Value fn_location(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    response_set_header(resp, "Location", argv[0].string.data);
    return hajimu_bool(true);
}

/* ダウンロード(パス, ファイル名?) — Content-Disposition: attachment */
static Value fn_download(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING) return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* v5.3: パストラバーサル防止 */
    if (strstr(argv[0].string.data, "..") != NULL)
        return hajimu_bool(false);
    FILE *f = fopen(argv[0].string.data, "rb");
    if (!f) return hajimu_bool(false);
    fseek(f, 0, SEEK_END); long fsize = ftell(f); fseek(f, 0, SEEK_SET);
    if (fsize <= 0 || fsize > HW_MAX_BODY) { fclose(f); return hajimu_bool(false); }
    char *data = (char *)malloc(fsize);
    if (!data) { fclose(f); return hajimu_bool(false); }
    /* v5.4: fread 戻り値チェック */
    if ((long)fread(data, 1, fsize, f) != fsize) { free(data); fclose(f); return hajimu_bool(false); }
    fclose(f);
    const char *mime = get_mime_type(argv[0].string.data);
    snprintf(resp->content_type, sizeof(resp->content_type), "%s", mime);
    /* ファイル名決定 */
    const char *dl_name = argv[0].string.data;
    if (argc >= 2 && argv[1].type == VALUE_STRING)
        dl_name = argv[1].string.data;
    else {
        const char *sl = strrchr(dl_name, '/');
        if (sl) dl_name = sl + 1;
    }
    char cd[512];
    snprintf(cd, sizeof(cd), "attachment; filename=\"%s\"", dl_name);
    response_set_header(resp, "Content-Disposition", cd);
    response_set_body(resp, data, (int)fsize);
    free(data);
    return hajimu_bool(true);
}

/* --- ホスト名・プロトコル取得 --- */

/* ホスト名取得() */
static Value fn_hostname(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_string("");
    const char *host = get_header(req, "Host");
    if (!host) return hajimu_string("");
    char hn[256];
    snprintf(hn, sizeof(hn), "%s", host);
    char *colon = strchr(hn, ':');
    if (colon) *colon = '\0';
    return hajimu_string(hn);
}

/* プロトコル取得() */
static Value fn_protocol(int argc, Value *argv) {
    (void)argc; (void)argv;
    if (g_server.tls_enabled) return hajimu_string("https");
    HttpRequest *__pr = ctx_req();
    if (g_server.trust_proxy && __pr) {
        const char *fp = get_header(__pr, "X-Forwarded-Proto");
        if (fp) return hajimu_string(fp);
    }
    return hajimu_string("http");
}

/* 安全確認() — HTTPS かどうか */
static Value fn_is_secure(int argc, Value *argv) {
    (void)argc; (void)argv;
    Value proto = fn_protocol(0, NULL);
    return hajimu_bool(proto.type == VALUE_STRING &&
                       strcmp(proto.string.data, "https") == 0);
}

/* --- 設定関数 --- */

/* 静的ファイル追加(パス) — 追加の静的ファイルディレクトリ */
static Value fn_static_dir_add(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    if (g_server.static_dir_extra_count >= HW_MAX_STATIC_DIRS)
        return hajimu_bool(false);
    int idx = g_server.static_dir_extra_count++;
    snprintf(g_server.static_dirs_extra[idx], HW_MAX_PATH,
             "%s", argv[0].string.data);
    int len = (int)strlen(g_server.static_dirs_extra[idx]);
    if (len > 0 && g_server.static_dirs_extra[idx][len-1] == '/')
        g_server.static_dirs_extra[idx][len-1] = '\0';
    printf("[hajimu_web] 追加静的ファイル: %s\n", g_server.static_dirs_extra[idx]);
    return hajimu_bool(true);
}

/* ディレクトリ一覧設定(有効) */
static Value fn_directory_listing(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_BOOL) return hajimu_bool(false);
    g_server.directory_listing = argv[0].boolean ? 1 : 0;
    return hajimu_bool(true);
}

/* 信頼プロキシ(有効) */
static Value fn_trust_proxy(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_BOOL) return hajimu_bool(false);
    if(g_server.local_only && argv[0].boolean) return hajimu_bool(false);
    g_server.trust_proxy = argv[0].boolean ? 1 : 0;
    return hajimu_bool(true);
}

/* 最大スレッド数(数) */
static Value fn_max_threads(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER) return hajimu_bool(false);
    double number=argv[0].number;
    if (!g_server.configured || g_server.running || g_server.owner_interval || !(number>=1 && number<=HW_MAX_THREADS) ||
        number!=(int)number) return hajimu_bool(false);
    int n = (int)number;
    g_server.max_threads = n;
    return hajimu_bool(true);
}

/* ================================================================= */
/* v5.1 新規API                                                       */
/* ================================================================= */

/* IP一覧取得() — X-Forwarded-For の全プロキシチェーンを配列で返す */
static Value fn_ips(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_array();
    Value arr = hajimu_array();
    if (g_server.trust_proxy) {
        const char *xff = get_header(req, "X-Forwarded-For");
        if (xff) {
            char buf[1024];
            snprintf(buf, sizeof(buf), "%s", xff);
            char *saveptr = NULL;
            char *tok = strtok_r(buf, ",", &saveptr);
            while (tok) {
                while (*tok == ' ') tok++;
                char *end = tok + strlen(tok) - 1;
                while (end > tok && *end == ' ') *end-- = '\0';
                hajimu_array_push(&arr, hajimu_string(tok));
                tok = strtok_r(NULL, ",", &saveptr);
            }
            return arr;
        }
    }
    hajimu_array_push(&arr, hajimu_string(req->client_ip));
    return arr;
}

/* Vary設定(フィールド) — Vary ヘッダーを追加/追記 */
static Value fn_vary(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* 既存の Vary ヘッダーを検索 */
    for (int i = 0; i < resp->header_count; i++) {
        if (strcasecmp(resp->headers[i].key, "Vary") == 0) {
            /* 既に含まれていなければ追記 */
            if (!strstr(resp->headers[i].value, argv[0].string.data)) {
                char combined[HW_MAX_HEADER_VALUE];
                snprintf(combined, sizeof(combined), "%s, %s",
                         resp->headers[i].value, argv[0].string.data);
                snprintf(resp->headers[i].value, sizeof(resp->headers[i].value),
                         "%s", combined);
            }
            return hajimu_bool(true);
        }
    }
    response_set_header(resp, "Vary", argv[0].string.data);
    return hajimu_bool(true);
}

/* リンク設定(配列) — Link ヘッダーを設定
   配列 = [["next", "/page/2"], ["last", "/page/5"]] */
static Value fn_links(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_ARRAY)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    char link_buf[2048] = {0};
    int written = 0;
    for (int i = 0; i < argv[0].array.length; i++) {
        Value *pair = &argv[0].array.elements[i];
        if (pair->type != VALUE_ARRAY || pair->array.length < 2) continue;
        if (pair->array.elements[0].type != VALUE_STRING ||
            pair->array.elements[1].type != VALUE_STRING) continue;
        if (written > 0)
            written += stored_printf(link_buf + written,
                sizeof(link_buf) - written, ", ");
        written += stored_printf(link_buf + written, sizeof(link_buf) - written,
            "<%s>; rel=\"%s\"",
            pair->array.elements[1].string.data,
            pair->array.elements[0].string.data);
    }
    if(written >= (int)sizeof(link_buf)-1) return hajimu_bool(false);
    if (written > 0)
        response_set_header(resp, "Link", link_buf);
    return hajimu_bool(true);
}

/* タイプ設定(短縮名) — Content-Type を短縮名で設定
   "json" → "application/json", "html" → "text/html", etc. */
static Value fn_type(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    const char *t = argv[0].string.data;
    const char *full = t; /* デフォルト: そのまま */
    if (strcmp(t, "json") == 0) full = "application/json; charset=utf-8";
    else if (strcmp(t, "html") == 0) full = "text/html; charset=utf-8";
    else if (strcmp(t, "text") == 0) full = "text/plain; charset=utf-8";
    else if (strcmp(t, "xml") == 0) full = "application/xml; charset=utf-8";
    else if (strcmp(t, "css") == 0) full = "text/css; charset=utf-8";
    else if (strcmp(t, "js") == 0) full = "application/javascript; charset=utf-8";
    else if (strcmp(t, "png") == 0) full = "image/png";
    else if (strcmp(t, "jpg") == 0 || strcmp(t, "jpeg") == 0) full = "image/jpeg";
    else if (strcmp(t, "gif") == 0) full = "image/gif";
    else if (strcmp(t, "svg") == 0) full = "image/svg+xml";
    else if (strcmp(t, "pdf") == 0) full = "application/pdf";
    else if (strcmp(t, "bin") == 0) full = "application/octet-stream";
    else if (strcmp(t, "form") == 0) full = "application/x-www-form-urlencoded";
    else if (strcmp(t, "multipart") == 0) full = "multipart/form-data";
    snprintf(resp->content_type, sizeof(resp->content_type), "%s", full);
    return hajimu_bool(true);
}

/* ステータス送信(コード) — ステータスコードとその説明テキストを即送信 */
static Value fn_send_status(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_NUMBER)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    int code = (int)argv[0].number;
    resp->status_code = code;
    const char *text = status_text(code);
    snprintf(resp->content_type, sizeof(resp->content_type),
             "text/plain; charset=utf-8");
    response_set_body(resp, text, (int)strlen(text));
    return hajimu_bool(true);
}

/* フレッシュ確認() — リクエストがキャッシュ的に "新鮮" か判定
   ETag / If-None-Match + If-Modified-Since 対応 */
/* v5.2: HTTP日付パース (RFC 7231) */
static time_t parse_http_date(const char *date_str) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    /* RFC 7231: "Sun, 06 Nov 1994 08:49:37 GMT" */
    if (strptime(date_str, "%a, %d %b %Y %H:%M:%S GMT", &tm))
        return timegm(&tm);
    /* RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT" */
    if (strptime(date_str, "%A, %d-%b-%y %H:%M:%S GMT", &tm))
        return timegm(&tm);
    /* asctime: "Sun Nov  6 08:49:37 1994" */
    if (strptime(date_str, "%a %b %d %H:%M:%S %Y", &tm))
        return timegm(&tm);
    return (time_t)-1;
}

static Value fn_is_fresh(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    HttpResponse *resp = ctx_resp();
    if (!req || !resp) return hajimu_bool(false);
    /* If-None-Match vs ETag */
    const char *inm = get_header(req, "If-None-Match");
    if (inm) {
        for (int i = 0; i < resp->header_count; i++) {
            if (strcasecmp(resp->headers[i].key, "ETag") == 0)
                return hajimu_bool(hw_etag_matches(inm,resp->headers[i].value));
        }
        return hajimu_bool(false);
    }
    /* v5.2: If-Modified-Since — 日付比較 */
    const char *ims = get_header(req, "If-Modified-Since");
    if (ims) {
        time_t ims_time = parse_http_date(ims);
        if (ims_time == (time_t)-1) return hajimu_bool(false);
        for (int i = 0; i < resp->header_count; i++) {
            if (strcasecmp(resp->headers[i].key, "Last-Modified") == 0) {
                time_t lm_time = parse_http_date(resp->headers[i].value);
                if (lm_time == (time_t)-1) return hajimu_bool(false);
                return hajimu_bool(lm_time <= ims_time);
            }
        }
    }
    return hajimu_bool(false);
}

static Value fn_is_stale(int argc, Value *argv) {
    Value fresh = fn_is_fresh(argc, argv);
    return hajimu_bool(!(fresh.type == VALUE_BOOL && fresh.boolean));
}

/* ================================================================= */
/* v5.2 新規API                                                       */
/* ================================================================= */

/* v5.2: VALUE_DICT からキーで値を取得するヘルパー */
static Value dict_lookup(Value *dict, const char *key) {
    if (dict->type != VALUE_DICT) return hajimu_null();
    for (int i = 0; i < dict->dict.length; i++) {
        if (dict->dict.keys[i] && strcmp(dict->dict.keys[i], key) == 0)
            return dict->dict.values[i];
    }
    return hajimu_null();
}

/* --- Cookie 構造化オプション --- */
/* Cookie詳細設定(名前, 値, オプション辞書) */
/* オプション辞書: {"maxAge": 3600, "httpOnly": 真, "secure": 真, "sameSite": "Lax", "path": "/", "domain": ".example.com"} */
static Value fn_set_cookie_opts(int argc, Value *argv) {
    if (argc < 3 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING || argv[2].type != VALUE_DICT)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);

    char cookie[HW_MAX_HEADER_VALUE];
    int clen = stored_printf(cookie, sizeof(cookie), "%s=%s",
        argv[0].string.data, argv[1].string.data);

    /* パス (デフォルト: /) */
    Value vpath = dict_lookup(&argv[2], "path");
    if (vpath.type == VALUE_STRING)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen,
            "; Path=%s", vpath.string.data);
    else
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen, "; Path=/");

    /* domain */
    Value vdom = dict_lookup(&argv[2], "domain");
    if (vdom.type == VALUE_STRING)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen,
            "; Domain=%s", vdom.string.data);

    /* maxAge */
    Value vmax = dict_lookup(&argv[2], "maxAge");
    if (vmax.type == VALUE_NUMBER)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen,
            "; Max-Age=%d", (int)vmax.number);

    /* httpOnly */
    Value vhttp = dict_lookup(&argv[2], "httpOnly");
    if (vhttp.type == VALUE_BOOL && vhttp.boolean)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen, "; HttpOnly");

    /* secure */
    Value vsec = dict_lookup(&argv[2], "secure");
    if (vsec.type == VALUE_BOOL && vsec.boolean)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen, "; Secure");

    /* sameSite */
    Value vss = dict_lookup(&argv[2], "sameSite");
    if (vss.type == VALUE_STRING)
        clen += stored_printf(cookie + clen, sizeof(cookie) - clen,
            "; SameSite=%s", vss.string.data);

    if(clen >= (int)sizeof(cookie)-1) return hajimu_bool(false);
    response_set_header(resp, "Set-Cookie", cookie);
    return hajimu_bool(true);
}

/* --- req.get(header) — リクエストヘッダー取得 --- */
static Value fn_req_get(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_null();
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_null();
    const char *val = get_header(req, argv[0].string.data);
    return val ? hajimu_string(val) : hajimu_null();
}

/* --- req.is(type) — Content-Type 一致チェック --- */
static Value fn_req_is(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_bool(false);
    const char *ct = get_header(req, "Content-Type");
    if (!ct) return hajimu_bool(false);
    const char *check = argv[0].string.data;
    /* 短縮形対応 */
    if (strcmp(check, "json") == 0) check = "application/json";
    else if (strcmp(check, "html") == 0) check = "text/html";
    else if (strcmp(check, "text") == 0) check = "text/plain";
    else if (strcmp(check, "xml") == 0) check = "application/xml";
    else if (strcmp(check, "form") == 0) check = "application/x-www-form-urlencoded";
    else if (strcmp(check, "multipart") == 0) check = "multipart/form-data";
    return hajimu_bool(strstr(ct, check) != NULL);
}

/* --- res.get(header) — レスポンスヘッダー読み取り --- */
static Value fn_res_get(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_null();
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_null();
    for (int i = 0; i < resp->header_count; i++) {
        if (strcasecmp(resp->headers[i].key, argv[0].string.data) == 0)
            return hajimu_string(resp->headers[i].value);
    }
    return hajimu_null();
}

/* --- res.locals 操作 --- */
/* ローカル変数設定(キー, 値) */
static Value fn_locals_set(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* 既存キー更新 */
    for (int i = 0; i < resp->local_count; i++) {
        if (strcmp(resp->locals[i].key, argv[0].string.data) == 0) {
            snprintf(resp->locals[i].value, HW_MAX_HEADER_VALUE,
                     "%s", argv[1].string.data);
            return hajimu_bool(true);
        }
    }
    /* 新規追加 */
    if (resp->local_count < HW_MAX_QUERY_PARAMS) {
        snprintf(resp->locals[resp->local_count].key, 256,
                 "%s", argv[0].string.data);
        snprintf(resp->locals[resp->local_count].value, HW_MAX_HEADER_VALUE,
                 "%s", argv[1].string.data);
        resp->local_count++;
        return hajimu_bool(true);
    }
    return hajimu_bool(false);
}

/* ローカル変数取得(キー) */
static Value fn_locals_get(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_null();
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_null();
    for (int i = 0; i < resp->local_count; i++) {
        if (strcmp(resp->locals[i].key, argv[0].string.data) == 0)
            return hajimu_string(resp->locals[i].value);
    }
    return hajimu_null();
}

/* --- セッション再生成 (セッション固定攻撃対策) v5.4: スレッドセーフ --- */
static Value fn_session_regenerate(int argc, Value *argv) {
    (void)argc; (void)argv;
    if (!g_server.session_enabled) return hajimu_bool(false);
    char *old_sid=ctx_session_id(), fresh[HW_SESSION_ID_LEN];
    if(!old_sid || !acquire_session_id(old_sid,1,fresh)) return hajimu_bool(false);
    memcpy(old_sid,fresh,sizeof(fresh));
    HttpRequest *req=ctx_req();
    if(req) memcpy(req->session_id,fresh,sizeof(fresh));
    return hajimu_bool(true);
}

/* --- ログフォーマット設定 --- */

static Value fn_log_format(int argc, Value *argv) {
    if (argc < 1 || argv[0].type != VALUE_STRING)
        return hajimu_bool(false);
    snprintf(g_log_format, sizeof(g_log_format), "%s", argv[0].string.data);
    return hajimu_bool(true);
}

/* --- X-Response-Time ミドルウェア --- */

static Value fn_response_time(int argc, Value *argv) {
    (void)argc; (void)argv;
    /* v5.4: スレッドローカルのリクエスト開始時刻から計算 */
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_null();
    RequestContext *__ctx = get_ctx();
    if (!__ctx) return hajimu_null();
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double ms = (now.tv_sec - __ctx->request_start.tv_sec) * 1000.0
              + (now.tv_nsec - __ctx->request_start.tv_nsec) / 1e6;
    char timebuf[64];
    snprintf(timebuf, sizeof(timebuf), "%.3fms", ms);
    response_set_header(resp, "X-Response-Time", timebuf);
    return hajimu_string(timebuf);
}

/* --- X-Request-Id 生成 --- */
static Value fn_request_id(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_null();
    /* 既に X-Request-Id があればそれを返す */
    for (int i = 0; i < resp->header_count; i++) {
        if (strcasecmp(resp->headers[i].key, "X-Request-Id") == 0)
            return hajimu_string(resp->headers[i].value);
    }
    /* 新規生成 (簡易UUID風) */
    char id[37];
    static const char hex[] = "0123456789abcdef";
#if defined(__APPLE__) || defined(__FreeBSD__)
    uint32_t r[4];
    for (int i = 0; i < 4; i++) r[i] = arc4random();
    snprintf(id, sizeof(id),
        "%08x-%04x-%04x-%04x-%04x%08x",
        r[0], (r[1] >> 16) & 0xFFFF, (r[1] & 0x0FFF) | 0x4000,
        ((r[2] >> 16) & 0x3FFF) | 0x8000,
        r[2] & 0xFFFF, r[3]);
#else
    FILE *urand = fopen("/dev/urandom", "rb");
    unsigned char rb[16];
    if (urand) { fread(rb, 1, 16, urand); fclose(urand); }
    else memset(rb, 0, 16);
    rb[6] = (rb[6] & 0x0F) | 0x40; rb[8] = (rb[8] & 0x3F) | 0x80;
    int p = 0;
    for (int i = 0; i < 16; i++) {
        id[p++] = hex[(rb[i] >> 4) & 0xF];
        id[p++] = hex[rb[i] & 0xF];
        if (i == 3 || i == 5 || i == 7 || i == 9) id[p++] = '-';
    }
    id[p] = '\0';
#endif
    (void)hex;
    response_set_header(resp, "X-Request-Id", id);
    return hajimu_string(id);
}

/* --- req.xhr — XMLHttpRequest 判定 --- */
static Value fn_is_xhr(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_bool(false);
    const char *xrw = get_header(req, "X-Requested-With");
    return hajimu_bool(xrw && strcasecmp(xrw, "XMLHttpRequest") == 0);
}

/* --- req.subdomains — サブドメイン配列 --- */
static Value fn_subdomains(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_null();
    const char *host = get_header(req, "Host");
    if (!host) return hajimu_null();
    char hostbuf[256];
    snprintf(hostbuf, sizeof(hostbuf), "%s", host);
    /* ポート番号除去 */
    char *colon = strchr(hostbuf, ':');
    if (colon) *colon = '\0';
    /* ドットで分割 (最後の2セグメント=ドメイン、残り=サブドメイン) */
    char *parts[16]; int pc = 0;
    /* v5.3: strtok → strtok_r (スレッド安全) */
    char *save_sub = NULL;
    char *tok = strtok_r(hostbuf, ".", &save_sub);
    while (tok && pc < 16) { parts[pc++] = tok; tok = strtok_r(NULL, ".", &save_sub); }
    Value arr = hajimu_array();
    /* サブドメインは最後の2セグメントを除いた部分 (逆順) */
    for (int i = pc - 3; i >= 0; i--)
        hajimu_array_push(&arr, hajimu_string(parts[i]));
    return arr;
}

/* --- req.originalUrl — クエリ付きオリジナルURL --- */
static Value fn_original_url(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpRequest *req = ctx_req();
    if (!req) return hajimu_null();
    if (req->raw_query[0]) {
        char url[HW_MAX_PATH * 2];
        snprintf(url, sizeof(url), "%s?%s", req->path, req->raw_query);
        return hajimu_string(url);
    }
    return hajimu_string(req->path);
}

/* --- res.append(header, value) — ヘッダー追記 --- */
static Value fn_res_append(int argc, Value *argv) {
    if (argc < 2 || argv[0].type != VALUE_STRING ||
        argv[1].type != VALUE_STRING)
        return hajimu_bool(false);
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    /* 既存ヘッダーに追記 */
    for (int i = 0; i < resp->header_count; i++) {
        if (strcasecmp(resp->headers[i].key, argv[0].string.data) == 0) {
            char combined[HW_MAX_HEADER_VALUE];
            snprintf(combined, sizeof(combined), "%s, %s",
                resp->headers[i].value, argv[1].string.data);
            snprintf(resp->headers[i].value, HW_MAX_HEADER_VALUE,
                "%s", combined);
            return hajimu_bool(true);
        }
    }
    /* 新規追加 */
    response_set_header(resp, argv[0].string.data, argv[1].string.data);
    return hajimu_bool(true);
}

/* --- res.headersSent — ヘッダー送信済みか確認 --- */
static Value fn_headers_sent(int argc, Value *argv) {
    (void)argc; (void)argv;
    HttpResponse *resp = ctx_resp();
    if (!resp) return hajimu_bool(false);
    return hajimu_bool(resp->sent);
}

/* --- サーバー情報 v5.2 (辞書型で返す) --- */
static Value fn_server_info_v2(int argc, Value *argv) {
    (void)argc; (void)argv;
    /* VALUE_DICT を手動構築 */
    int nkeys = 10;
    Value info;
    memset(&info, 0, sizeof(info));
    info.type = VALUE_DICT;
    info.dict.keys = (char **)calloc(nkeys, sizeof(char *));
    info.dict.values = (Value *)calloc(nkeys, sizeof(Value));
    info.dict.length = nkeys;
    info.dict.capacity = nkeys;
    info.dict.keys[0] = strdup("version");
    info.dict.values[0] = hajimu_string("5.5.0");
    info.dict.keys[1] = strdup("port");
    info.dict.values[1] = hajimu_number(g_server.port);
    info.dict.keys[2] = strdup("routes");
    info.dict.values[2] = hajimu_number(g_server.route_count);
    info.dict.keys[3] = strdup("middlewares");
    info.dict.values[3] = hajimu_number(g_server.middleware_count);
    info.dict.keys[4] = strdup("total_requests");
    info.dict.values[4] = hajimu_number((double)g_server.total_requests);
    info.dict.keys[5] = strdup("errors");
    info.dict.values[5] = hajimu_number((double)g_server.error_count);
    info.dict.keys[6] = strdup("active_threads");
    info.dict.values[6] = hajimu_number(g_server.active_threads);
    info.dict.keys[7] = strdup("keep_alive");
    info.dict.values[7] = hajimu_bool(g_server.keep_alive_enabled);
    info.dict.keys[8] = strdup("trust_proxy");
    info.dict.values[8] = hajimu_bool(g_server.trust_proxy);
    info.dict.keys[9] = strdup("tls");
    info.dict.values[9] = hajimu_bool(g_server.tls_enabled);
    return info;
}

/* ================================================================= */
/* 関数テーブル（v5.2 全機能）                                              */
/* ================================================================= */

static HajimuPluginFunc functions[] = {
    /* サーバー管理 (7) */
    {"サーバー作成",         fn_server_create,      1, 2},
    {"ローカルサーバー作成", fn_local_server_create, 0, 1},
    {"ローカル書込トークン", fn_local_write_token,   1, 1},
    {"local_write_token",     fn_local_write_token,   1, 1},
    {"起動",               fn_server_start,        0, 1},
    {"停止",               fn_server_stop,         0, 0},
    {"バイナリRPC",         fn_binary_rpc,         4, 4},
    {"binary_rpc",          fn_binary_rpc,         4, 4},
    {"ローカルライフサイクル",fn_owner_lifecycle, 3, 3},
    {"local_owner_lifecycle",fn_owner_lifecycle, 3, 3},
    {"本文上限",            fn_body_limit,         1, 1},
    {"本文バイト数",        fn_body_length,        0, 0},
    {"本文バイト列",        fn_body_bytes,         2, 2},
    {"バイト列書き込み",    fn_write_binary,       1, 1},
    {"ポート取得",          fn_get_port,            0, 0},
    {"実行中",             fn_is_running,          0, 0},
    {"サーバー情報",        fn_server_info_v2,      0, 0},
    /* ミドルウェア (2) */
    {"ミドルウェア",         fn_middleware,           1, 1},
    {"ミドルウェア一覧",     fn_middleware_list,      0, 0},
    /* ルーティング (10) */
    {"ルート追加",          fn_route_add,            5, 5},
    {"GET",                fn_get,                  2, 2},
    {"POST",               fn_post,                 2, 4},
    {"PUT",                fn_put,                  2, 2},
    {"DELETE",             fn_delete,               2, 2},
    {"PATCH",              fn_patch,                2, 2},
    {"ALL",                fn_all_methods,          2, 2},
    {"JSON応答",           fn_json_route,           3, 3},
    {"JSON_POST",          fn_json_post,            3, 3},
    {"ルート一覧",          fn_route_list,           0, 0},
    /* ルートグループ (2) */
    {"グループ",            fn_group,                1, 1},
    {"グループ終了",        fn_group_end,            0, 0},
    /* エラーハンドリング (2) */
    {"エラーページ",        fn_error_page,           3, 3},
    {"JSONエラーページ",    fn_json_error_page,      2, 2},
    /* テンプレート (5) */
    {"テンプレートディレクトリ",  fn_template_dir,         1, 1},
    {"テンプレート変数",         fn_template_var,         2, 2},
    {"テンプレート描画",         fn_template_render,      1, -1},
    {"テンプレート文字列",       fn_template_string,      1, -1},
    {"テンプレートGET",         fn_template_get,         2, -1},
    /* レスポンスヘルパー (2) */
    {"リダイレクト応答",    fn_redirect,             2, 3},
    {"リダイレクト",        fn_dynamic_redirect,     1, 2},
    /* Cookie (2) */
    {"Cookie設定",         fn_set_cookie,           2, 3},
    {"Cookie削除",         fn_delete_cookie,        1, 1},
    /* レスポンス制御 (3) */
    {"ヘッダー設定",        fn_set_header,           2, 2},
    {"ステータス設定",      fn_set_status,           1, 1},
    {"コンテンツタイプ設定", fn_set_content_type,     1, 1},
    /* JSON ユーティリティ (2) */
    {"JSON解析",           fn_json_parse,           1, 1},
    {"JSON厳密解析",       fn_json_strict,          1, 1},
    {"JSON妥当性",         fn_json_valid,           1, 1},
    {"JSON生成",           fn_json_stringify,       1, 1},
    /* 設定 (5) */
    {"静的ファイル",        fn_static_dir,           1, 1},
    {"固定ESM登録",         fn_pinned_esm,           2, 2},
    {"pinned_esm",          fn_pinned_esm,           2, 2},
    {"静的キャッシュ",      fn_static_cache,         1, 1},
    {"CORS有効",           fn_cors_enable,          0, 0},
    {"CORS設定",           fn_cors_config,          1, 3},
    {"レート制限設定",      fn_rate_limit_config,    1, 2},
    /* v4.0 ユーザー定義ミドルウェア (1) */
    {"使用",               fn_use,                  1, 2},
    /* v4.0 レスポンスAPI (4) */
    {"JSON送信",           fn_json_send,            1, 1},
    {"テキスト送信",        fn_text_send,            1, 1},
    {"HTML送信",           fn_html_send,            1, 1},
    {"ファイル送信",        fn_send_file,            1, 2},
    /* v4.0 セッション管理 (5) */
    {"セッション取得",      fn_session_get,          1, 1},
    {"セッション設定",      fn_session_set,          2, 2},
    {"セッション削除",      fn_session_del,          1, 1},
    {"セッション破棄",      fn_session_destroy,      0, 0},
    {"セッション有効期限",   fn_session_timeout,      1, 1},
    /* v4.0 Keep-Alive (1) */
    {"キープアライブ",      fn_keep_alive,           1, 3},
    /* v4.0 SSE (3) */
    {"SSE",                fn_sse_route,            1, 2},
    {"SSE送信",            fn_sse_send,             3, 3},
    {"SSEブロードキャスト",  fn_sse_broadcast,        2, 2},
    /* v4.0 エラーハンドラ (1) */
    {"エラーハンドラ",      fn_error_handler,        1, 1},
    /* v4.0 バリデーション (1) */
    {"バリデーション",      fn_validate,             2, 2},
    /* v4.0 HTTPS (1) */
    {"HTTPS設定",          fn_tls_config,           2, 2},
    /* v4.0 圧縮設定 (1) */
    {"圧縮最小サイズ",      fn_compression_min_size, 1, 1},
    /* v4.0 アップロード (3) */
    {"アップロードディレクトリ", fn_upload_dir,       1, 1},
    {"アップロード最大サイズ",   fn_upload_max_size,  1, 1},
    {"アップロード保存",        fn_upload_save,      1, 2},
    /* v4.0 ルーターマウント (1) */
    {"マウント",            fn_mount,                2, 2},
    /* v5.0 テンプレート描画 (1) */
    {"描画",               fn_render,               1, -1},
    /* v5.0 Chunked Transfer (2) */
    {"書き込み",            fn_write_chunk,          1, 1},
    {"応答終了",            fn_end_chunk,            0, 1},
    /* v5.0 コンテンツネゴシエーション (2) */
    {"受入確認",            fn_accepts,              1, 1},
    {"フォーマット応答",     fn_format,               1, 1},
    /* v5.0 ヘッダーユーティリティ (2) */
    {"ヘッダー追加",        fn_append_header,        2, 2},
    {"Location設定",       fn_location,             1, 1},
    /* v5.0 ダウンロード (1) */
    {"ダウンロード",        fn_download,             1, 2},
    /* v5.0 ホスト・プロトコル (3) */
    {"ホスト名取得",        fn_hostname,             0, 0},
    {"プロトコル取得",      fn_protocol,             0, 0},
    {"安全確認",            fn_is_secure,            0, 0},
    /* v5.0 設定 (4) */
    {"静的ファイル追加",    fn_static_dir_add,       1, 1},
    {"ディレクトリ一覧",    fn_directory_listing,    1, 1},
    {"信頼プロキシ",        fn_trust_proxy,          1, 1},
    {"最大スレッド数",      fn_max_threads,          1, 1},
    /* v5.1 新規API (7) */
    {"IP一覧取得",          fn_ips,                  0, 0},
    {"Vary設定",            fn_vary,                 1, 1},
    {"リンク設定",          fn_links,                1, 1},
    {"タイプ設定",          fn_type,                 1, 1},
    {"ステータス送信",      fn_send_status,          1, 1},
    {"フレッシュ確認",      fn_is_fresh,             0, 0},
    {"陳腐確認",            fn_is_stale,             0, 0},
    /* v5.2 新規API (16) */
    {"Cookie詳細設定",      fn_set_cookie_opts,      3, 3},
    {"リクエストヘッダー取得", fn_req_get,             1, 1},
    {"リクエストタイプ確認",   fn_req_is,             1, 1},
    {"レスポンスヘッダー取得", fn_res_get,             1, 1},
    {"ローカル変数設定",      fn_locals_set,          2, 2},
    {"ローカル変数取得",      fn_locals_get,          1, 1},
    {"セッション再生成",      fn_session_regenerate,  0, 0},
    {"ログフォーマット",      fn_log_format,          1, 1},
    {"応答時間",             fn_response_time,        0, 0},
    {"リクエストID",         fn_request_id,           0, 0},
    {"XHR確認",             fn_is_xhr,               0, 0},
    {"サブドメイン",         fn_subdomains,           0, 0},
    {"オリジナルURL",        fn_original_url,         0, 0},
    {"ヘッダー追記",         fn_res_append,           2, 2},
    {"ヘッダー送信済み",     fn_headers_sent,         0, 0},
};

/* ================================================================= */
/* プラグイン初期化                                                    */
/* ================================================================= */

HAJIMU_PLUGIN_ABI_EXPORT()

HAJIMU_PLUGIN_EXPORT HajimuPluginInfo *hajimu_plugin_init(void) {
    static HajimuPluginInfo info = {
        .name           = "hajimu_web",
        .version        = "5.5.0",
        .author         = "はじむ開発チーム",
        .description    = "HTTP ウェブサーバー v5.4 — スレッドローカルコンテキスト・TOCTOU防止・HTTP/1.0対応・Slowloris防御・レートLRU・テンプレート再帰制限・chunkedリクエスト対応",
        .functions      = functions,
        .function_count = sizeof(functions) / sizeof(functions[0]),
    };
    return &info;
}
