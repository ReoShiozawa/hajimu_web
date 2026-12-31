"""Local-server policy and bounded read/write integration (only synthetic assets)."""
import gzip
import http.client
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

exe = str(pathlib.Path(sys.argv[1]).resolve())
plugin = pathlib.Path(sys.argv[2]).resolve().as_posix()
with tempfile.TemporaryDirectory() as temp:
    d = pathlib.Path(temp)
    assets = d / "assets"
    assets.mkdir()
    asset = b"static asset"*1024
    (assets / "index.html").write_bytes(asset)
    notice = d / "ready"
    source = d / "server.jp"
    source.write_text(f'''取り込む "{plugin}" として W
関数 通知(番号):
    書き込む("{notice}", 文字列化(番号))
終わり
関数 サイズ(要求):
    変数 n = W.本文バイト数()
    W.コンテンツタイプ設定("application/octet-stream")
    W.バイト列書き込み(W.本文バイト列(0, 2))
    W.バイト列書き込み(W.本文バイト列(n-2, 2))
    W.応答終了()
終わり
W.ローカルサーバー作成()
W.本文上限(16777216)
W.静的ファイル("{assets}")
W.静的キャッシュ(30)
W.ミドルウェア("gzip")
W.GET("/api", "dynamic")
W.POST("/bin", サイズ)
W.POST("/json", "valid")
W.起動(通知)
''', encoding="utf-8")
    p = subprocess.Popen([exe, str(source)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(300):
            if p.poll() is not None:
                raise RuntimeError(p.communicate())
            if notice.exists() and notice.read_text().strip():
                port = int(notice.read_text())
                break
            time.sleep(.02)
        else:
            raise RuntimeError("no readiness notification")
        origin = f"http://127.0.0.1:{port}"
        def request(method,path,body=None,headers=None,chunked=False):
            conn = http.client.HTTPConnection("127.0.0.1",port,timeout=8)
            try:
                conn.request(method,path,body,headers or {},encode_chunked=chunked)
                r=conn.getresponse()
                return r.status,dict(r.getheaders()),r.read()
            finally:
                conn.close()
        result=request("GET","/index.html")
        assert result[0]==200 and result[2]==asset and result[1]["Cache-Control"]=="private, max-age=30"
        tag=result[1]["ETag"]
        head=request("HEAD","/index.html")
        assert head[0]==200 and head[2]==b"" and head[1]["Content-Length"]==str(len(asset))
        encoded=request("GET","/index.html",headers={"Accept-Encoding":"gzip"})
        assert encoded[1]["Content-Encoding"]=="gzip" and gzip.decompress(encoded[2])==asset
        assert encoded[1]["Vary"]=="Accept-Encoding" and len(encoded[2])<len(asset)
        gzip_head=request("HEAD","/index.html",headers={"Accept-Encoding":"gzip"})
        assert gzip_head[1]["Content-Length"]==str(len(encoded[2])) and gzip_head[2]==b""
        assert request("GET","/index.html",headers={"Accept-Encoding":"gzip;q=0"})[2]==asset
        unchanged=request("GET","/index.html",headers={"If-None-Match":tag})
        assert unchanged[0]==304 and unchanged[1]["ETag"]==tag and unchanged[2]==b""
        for path in ("/api","/not-found"):
            assert request("GET",path)[1]["Cache-Control"]=="no-store"
        h={"Origin":origin,"Content-Type":"application/octet-stream"}
        body=b"\0\xff"+bytes(8*1024*1024)+b"\xfe\0"
        result=request("POST","/bin",body,h)
        assert result[0]==200 and result[1]["Cache-Control"]=="no-store" and result[2]==b"\0\xff\xfe\0"
        result=request("POST","/bin",iter([b"\0\xff",b"middle",b"\xfe\0"]),h,True)
        assert result[0]==200 and result[2]==b"\0\xff\xfe\0"
        json={"Origin":origin,"Content-Type":"application/json"}
        assert request("POST","/json",b'{"x":[1,2]}',json)[0]==200
        assert request("POST","/json",b'{"x":[1,]}',json)[0]==400
        assert request("POST","/json",b'null extra',json)[0]==400
        assert request("POST","/json",b'{"x":1,"\\u0078":2}',json)[0]==400
        status,_,_=request("POST","/bin",None,{**h,"Content-Length":"16777217"})
        assert status==413
    finally:
        p.terminate()
        p.communicate(timeout=5)
    notice = d / "ready-budget"
    source.write_text(f'''取り込む "{plugin}" として W
関数 通知(番号):
    書き込む("{notice}", 文字列化(番号))
終わり
W.ローカルサーバー作成()
W.最大スレッド数(1)
W.GET("/", "ok")
W.起動(通知)
''',encoding="utf-8")
    p=subprocess.Popen([exe,str(source)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        for _ in range(200):
            if p.poll() is not None: raise RuntimeError(p.communicate())
            if notice.exists() and notice.read_text().strip():
                port=int(notice.read_text());break
            time.sleep(.02)
        else: raise RuntimeError("no port")
        with socket.create_connection(("127.0.0.1",port),timeout=3) as held:
            held.sendall(b"GET / HTTP/1.1\r\n")
            time.sleep(.1)
            with socket.create_connection(("127.0.0.1",port),timeout=3) as refused:
                assert b"503" in refused.recv(1024)
        time.sleep(.1)
        assert request("GET","/")[0]==200
    finally:
        p.terminate();p.communicate(timeout=8)
print("PASS bounded HTTP and binary transfer, no-store vs static cache, strict JSON ingress")
