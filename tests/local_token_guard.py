"""Native loopback token ingress + early RPC bounds, synthetic data only."""
import contextlib
import gzip
import http.client
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

exe=pathlib.Path(sys.argv[1]).resolve()
plugin=pathlib.Path(sys.argv[2]).resolve()
legacy="--legacy" in sys.argv[3:]
# Test-only constants. Real application secrets must be generated afresh.
A="ab"*32
B="cd"*32

@contextlib.contextmanager
def server(root,name,token=None):
    assets=root/"assets"
    ready=root/(name+".port")
    calls=root/(name+".calls")
    middleware=root/(name+".middleware")
    script=root/(name+".jp")
    configure='assert(not W.ローカル書込トークン("invalid"),"invalid first")'
    if token:
        configure+=f'\nassert(W.local_write_token("{token}"),"valid token")\nassert(not W.ローカル書込トークン("bad"),"bad replacement")'
    script.write_text(f'''取り込む "{plugin}" として W
変数 呼出=0
変数 前処理=0
関数 通知(番号):
    assert(not W.ローカル書込トークン("{B}"),"no rotation while serving")
    書き込む("{ready}",文字列化(番号))
終わり
関数 前処理検証(要求):
    assert(is_null(W.リクエストヘッダー取得("X-Hajimu-Token")),"secret header not exposed")
    前処理=前処理+1
    書き込む("{middleware}",文字列化(前処理))
    返す 真
終わり
関数 書込処理(要求):
    呼出=呼出+1
    書き込む("{calls}",文字列化(呼出))
    返す "ok"
終わり
関数 RPC処理(本文):
    呼出=呼出+1
    書き込む("{calls}",文字列化(呼出))
    返す 本文
終わり
assert(W.ローカルサーバー作成(),"local")
{configure}
W.ミドルウェア("security")
W.ミドルウェア("session")
W.ミドルウェア("gzip")
W.静的ファイル("{assets}")
W.静的キャッシュ(30)
W.使用("/write",前処理検証)
W.使用("/__rpc",前処理検証)
W.POST("/write",書込処理)
W.GET("/api","dynamic")
assert(W.バイナリRPC("/__rpc/bytes","rev-1",65536,RPC処理)=={"偽" if legacy else "真"},"ABI")
W.起動(通知)
''',encoding="utf-8")
    proc=subprocess.Popen([exe,script],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            if ready.exists() and ready.read_text().strip():
                yield int(ready.read_text()),calls,middleware
                return
            if proc.poll() is not None: raise RuntimeError(proc.communicate())
            time.sleep(.02)
        raise RuntimeError("missing readiness")
    finally:
        if proc.poll() is None:proc.terminate()
        proc.communicate(timeout=6)

def request(port,method,path,headers=None,data=None,chunked=False):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
    try:
        conn.request(method,path,body=data,headers=headers or {},encode_chunked=chunked)
        r=conn.getresponse()
        return r.status,dict(r.getheaders()),r.read()
    finally:
        conn.close()

def incomplete(port,path,header_lines,tail=b""):
    # Deliberately do not send the declared body or advertised chunk payload.
    # A valid authorization/size rejection is terminal now rather than a
    # 100 Continue or a socket receive timeout later.
    raw=f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"+"\r\n".join(header_lines)+"\r\n\r\n"
    with socket.create_connection(("127.0.0.1",port),timeout=1.2) as s:
        s.sendall(raw.encode()+tail)
        result=b""
        while b"\r\n\r\n" not in result:
            result+=s.recv(4096)
        assert not result.startswith(b"HTTP/1.1 100"),result
        return int(result.split(b" ")[1]),result

with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td);assets=root/"assets";assets.mkdir()
    contents=b"static synthetic text"*300
    (assets/"index.html").write_bytes(contents)
    with server(root,"failed") as (port,calls,mw):
        origin=f"http://127.0.0.1:{port}"
        assert request(port,"GET","/api")[0]==200
        assert request(port,"POST","/write",{"Origin":origin,"X-Hajimu-Token":A},b"x")[0]==403
        assert not calls.exists() and not mw.exists()
    with server(root,"first",A) as (port,calls,mw):
        origin=f"http://127.0.0.1:{port}"
        for headers in (
            {"Origin":origin},
            {"Origin":origin,"X-Hajimu-Token":B},
            {"Origin":"null","X-Hajimu-Token":A},
            {"Origin":origin,"Host":"not-local","X-Hajimu-Token":A},
            {"Origin":origin,"X-Hajimu-Token":A[:-1]},
            {"Origin":origin,"X-Hajimu-Token":A.upper()},
            {"Origin":origin,"Cookie":"X-Hajimu-Token="+A},
        ):
            status,hdr,body=request(port,"POST","/write",headers,b"data")
            assert (status,body)==(403,b"") and hdr["Cache-Control"]=="no-store"
            assert "Set-Cookie" not in hdr and "Access-Control-Allow-Origin" not in hdr
        for lines in [
            [f"Origin: {origin}","Content-Length: 1024","Expect: 100-continue"],
            [f"Origin: {origin}",f"X-Hajimu-Token: {A}",f"x-hajimu-token: {A}","Content-Length: 1024","Expect: 100-continue"],
        ]:
            assert incomplete(port,"/write",lines)[0]==403
        assert not calls.exists() and not mw.exists()
        assert request(port,"GET","/api")[1]["Cache-Control"]=="no-store"
        static=request(port,"GET","/index.html")
        tag=static[1]["ETag"]
        assert static[0]==200 and static[2]==contents and tag.startswith('W/"')
        for condition in (tag,tag[2:],'  "other,tag", '+tag,'*'):
            code,hdr,body=request(port,"GET","/index.html",{"If-None-Match":condition})
            assert (code,body,hdr["ETag"],hdr["Cache-Control"])==(304,b"",tag,"private, max-age=30")
            code,hdr,body=request(port,"HEAD","/index.html",{"If-None-Match":condition,"Accept-Encoding":"gzip"})
            assert (code,body)==(304,b"")
        for bad in ('"other"',tag+', broken',tag+',','*, '+tag):
            assert request(port,"GET","/index.html",{"If-None-Match":bad})[0]==200
        gz=request(port,"GET","/index.html",{"Accept-Encoding":"gzip"})
        assert gzip.decompress(gz[2])==contents
        assert request(port,"HEAD","/index.html",{"Accept-Encoding":"gzip"})[1]["Content-Length"]==str(len(gz[2]))
        assert request(port,"GET","/api",{"If-None-Match":"*"})[0]==200

        if not legacy:
            common=[f"Origin: {origin}",f"X-Hajimu-Token: {A}","Content-Type: application/octet-stream"]
            for path,extra,status in [
                ("/__rpc/bytes",["X-Hajimu-Generation: old","Content-Length: 2048","Expect: 100-continue"],409),
                ("/__rpc/bytes",["X-Hajimu-Generation: rev-1","Content-Length: 65537","Expect: 100-continue"],413),
                ("/__rpc/unknown",["X-Hajimu-Generation: rev-1","Content-Length: 2048","Expect: 100-continue"],404),
            ]:
                assert incomplete(port,path,common+extra)[0]==status
            assert incomplete(port,"/__rpc/bytes",common+["X-Hajimu-Generation: rev-1","Transfer-Encoding: chunked"],b"10001\r\n")[0]==413
            assert not calls.exists() and not mw.exists()
            valid={"Origin":origin,"X-Hajimu-Token":A,"X-Hajimu-Generation":"rev-1","Content-Type":"application/octet-stream"}
            payload=bytes(range(256))*256
            status,hdr,body=request(port,"POST","/__rpc/bytes",valid,iter(payload[i:i+4096] for i in range(0,len(payload),4096)),True)
            assert (status,body)==(200,payload) and hdr["X-Hajimu-Generation"]=="rev-1"
            assert calls.read_text()==mw.read_text()=="1"
        assert request(port,"POST","/write",{"Origin":origin,"x-haJimu-ToKeN":A},b"ok")[0]==200
        assert calls.read_text()==mw.read_text()==("1" if legacy else "2")
    with server(root,"second",B) as (port,calls,mw):
        origin=f"http://127.0.0.1:{port}"
        assert request(port,"POST","/write",{"Origin":origin,"X-Hajimu-Token":A},b"old")[0]==403
        assert not calls.exists() and not mw.exists()
        assert request(port,"POST","/write",{"Origin":origin,"X-Hajimu-Token":B},b"new")[0]==200
        assert calls.read_text()==mw.read_text()=="1"
print("PASS local token ingress, rejected callbacks/middleware zero, token hidden, restart rotation, conditional GET/HEAD/gzip"+(" (legacy typed RPC unavailable)" if legacy else ", pre-body generation/size and chunk bound"))
