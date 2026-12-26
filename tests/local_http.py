"""End-to-end checks with the packaged Hajimu interpreter, only on loopback."""
import http.client
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

exe = str(pathlib.Path(sys.argv[1]).resolve())
plugin = pathlib.Path(sys.argv[2]).resolve().as_posix()
with tempfile.TemporaryDirectory() as td:
    folder = pathlib.Path(td)
    (folder / "index.html").write_text("static works")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    source = folder / "server.jp"
    source.write_text(f'''取り込む "{plugin}" として W
W.サーバー作成({port})
W.ミドルウェア("session")
W.静的ファイル("{folder.as_posix()}")
関数 送信本文を返す(リクエスト):
    返す リクエスト[3]
終わり
関数 セッション値を返す(リクエスト):
    W.セッション設定("name", "green")
    W.セッション再生成()
    返す W.セッション取得("name")
終わり
W.POST("/echo", 送信本文を返す)
W.GET("/rotate", セッション値を返す)
W.起動()
''',encoding="utf-8")
    proc = subprocess.Popen([exe, str(source)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(tuple(x.decode(errors="replace") for x in proc.communicate()))
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.3):
                    break
            except OSError:
                time.sleep(.05)
        def request(method,path,*args,**kwargs):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=4)
            try:
                conn.request(method,path,*args,**kwargs)
                r=conn.getresponse()
                return r.status,dict(r.getheaders()),r.read()
            finally:
                conn.close()
        assert request("GET","/index.html")[::2]==(200,b"static works")
        assert request("HEAD","/index.html")[::2]==(200,b"")
        assert request("POST","/echo",b"Hello!")[::2]==(200,b"Hello!")
        assert request("POST","/echo",iter([b"Hello",b" ",b"world"]),encode_chunked=True)[::2]==(200,b"Hello world")
        status, hdr, body=request("GET","/rotate")
        assert status==200 and body==b"green"
        first=hdr["Set-Cookie"].split(";")[0]
        status, hdr, body=request("GET","/rotate",headers={"Cookie":first})
        assert status==200 and body==b"green" and hdr["Set-Cookie"].split(";")[0]!=first
    finally:
        proc.terminate()
        try: proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.communicate()
    source.write_text(f'''取り込む "{plugin}" として W
表示(W.サーバー作成({port}, "127.0.0.1"))
表示(W.HTTPS設定("cert","key"))
表示(W.起動())
''', encoding="utf-8")
    r=subprocess.run([exe,str(source)],timeout=5,capture_output=True,text=True,check=True)
    assert r.stdout.splitlines()==["真","偽","偽"],r
    print("PASS local HTTP, HEAD, length/chunked echo, session rotation and HTTPS startup guard")
