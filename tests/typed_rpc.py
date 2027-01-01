"""Real native runtime + ordinary HTTP for synthetic byte-only RPC.
No production service, file or external network is used.
"""
import contextlib
import http.client
import pathlib
import subprocess
import sys
import tempfile
import time

EXE = str(pathlib.Path(sys.argv[1]).resolve())
PLUGIN = pathlib.Path(sys.argv[2]).resolve().as_posix()


@contextlib.contextmanager
def server(root, generation):
    ready = root / ("ready-" + generation)
    calls = root / ("calls-" + generation)
    source = root / ("app-" + generation + ".jp")
    source.write_text(f'''取り込む "{PLUGIN}" として W
関数 起動通知(番号):
    書き込む("{ready}", 文字列化(番号))
終わり
変数 呼出数 = 0
関数 バイト変換関数(データ):
    呼出数 = 呼出数 + 1
    書き込む("{calls}", 文字列化(呼出数))
    assert(is_numeric_array(データ),"must be a typed vector")
    assert(not W.バイト列書き込み([123]),"no direct stream")
    assert(not W.応答終了(),"no direct termination")
    もし len(データ) > 0 なら
        データ[0] = 255
    終わり
    返す データ
終わり
関数 失敗関数(データ):
    もし len(データ) > 0 なら
        データ[len(データ)-1] = 256
    終わり
    返す データ
終わり
関数 別型関数(データ):
    返す [42]
終わり
関数 停止関数(データ):
    W.停止()
    返す データ
終わり
関数 通常関数(要求):
    返す "ordinary"
終わり
assert(W.ローカルサーバー作成(),"loopback")
W.ミドルウェア("security")
W.GET("/health", 通常関数)
# Ordinary routes may coexist, but cannot shadow a typed endpoint.
W.POST("/__rpc/convert","untyped")
W.GET("/__rpc/*","untyped fallback")
assert(W.バイナリRPC("/__rpc/convert","{generation}",65536,バイト変換関数),"registration")
assert(W.binary_rpc("/__rpc/invalid","{generation}",65536,失敗関数),"registration")
assert(W.binary_rpc("/__rpc/wrong_type","{generation}",65536,別型関数),"registration")
assert(W.binary_rpc("/__rpc/stop","{generation}",65536,停止関数),"registration")
assert(not W.バイナリRPC("/__rpc/convert","{generation}",1,バイト変換関数),"duplicate")
assert(not W.バイナリRPC("/abc","{generation}",1,バイト変換関数),"namespace")
assert(not W.バイナリRPC("/__rpc/extra","{generation}",1048577,バイト変換関数),"limit")
W.起動(起動通知)
''', encoding="utf-8")
    proc = subprocess.Popen([EXE, str(source)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if ready.exists() and ready.read_text().strip():
                yield int(ready.read_text()), calls, proc
                return
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            time.sleep(.03)
        raise RuntimeError("ready timeout")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=6)


def request(port, method, path, generation=None, data=None, headers=None, chunked=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    hdr = {"Content-Type":"application/octet-stream", "Origin":f"http://127.0.0.1:{port}"}
    if generation is not None:
        hdr["X-Hajimu-Generation"] = generation
    if headers:
        hdr.update(headers)
    try:
        conn.request(method, path, body=data, headers=hdr, encode_chunked=chunked)
        response = conn.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        conn.close()


with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    with server(root, "rev-1") as (port, calls, proc):
        assert request(port,"GET","/health")[:2] == (200, b"ordinary")
        for method, path, generation, hdr, body, status in [
            ("POST", "/__rpc/convert", None, {}, b"abc", 409),
            ("POST", "/__rpc/convert", "old", {}, b"abc", 409),
            ("POST", "/__rpc/convert", "rev-1", {"Origin":"null"}, b"abc", 403),
            ("POST", "/__rpc/convert", "rev-1", {"Host":"localhost"}, b"abc", 403),
            ("POST", "/__rpc/convert", "rev-1", {"Content-Encoding":"gzip"}, b"abc", 415),
            ("POST", "/__rpc/convert", "rev-1", {"Content-Type":"application/json"}, b"{}",415),
            ("POST", "/__rpc/convert?arg=1", "rev-1", {}, b"abc", 400),
            ("POST", "/__rpc/convert", "rev-1", {}, b"a"*65537, 413),
            ("GET", "/__rpc/convert", "rev-1", {}, None, 405),
            ("GET", "/__rpc/missing", "rev-1", {}, None, 404),
        ]:
            actual, content, response_headers = request(port, method, path, generation, body, hdr)
            assert (actual, content) == (status, b""), (path, status, actual)
            assert response_headers["Cache-Control"] == "no-store"
            if status == 405:
                assert response_headers["Allow"] == "POST"
        assert not calls.exists(), "rejected calls must not enter the application"
        for payload, chunked in [(b"", False), (bytes(range(256)), False), (bytes(range(256))*256, True)]:
            wire = iter(payload[i:i+4096] for i in range(0,len(payload),4096)) if chunked else payload
            status, content, hdr = request(port,"POST","/__rpc/convert","rev-1",wire,chunked=chunked)
            assert status == 200
            assert content == (b"\xff"+payload[1:] if payload else b"")
            assert hdr["Content-Type"] == "application/octet-stream"
            assert hdr["Content-Length"] == str(len(payload)) and "Transfer-Encoding" not in hdr
            assert hdr["Cache-Control"] == "no-store" and hdr["X-Hajimu-Generation"] == "rev-1"
            assert hdr["Content-Security-Policy"] == "default-src 'self'"
        assert calls.read_text() == "3"
        for suffix in ("invalid", "wrong_type"):
            status, result, hdr = request(port,"POST","/__rpc/"+suffix,"rev-1",b"abcdef")
            assert (status,result) == (500,b"")  # no prefix of failed result published
            assert "X-Hajimu-Generation" not in hdr
    # Restarted server uses a new application-supplied generation. A late result
    # or queued request can no longer be identified as belonging to this new epoch.
    with server(root,"rev-2") as (port,calls,proc):
        assert request(port,"POST","/__rpc/convert","rev-1",b"old")[:2] == (409,b"")
        assert not calls.exists()
        status, content, hdr = request(port,"POST","/__rpc/convert","rev-2",b"new")
        assert (status,content,hdr["X-Hajimu-Generation"]) == (200,b"\xffew","rev-2")
        # Explicit cooperative stop with a ready-to-return value: never publish it.
        assert request(port,"POST","/__rpc/stop","rev-2",b"cancelled")[:2] == (503,b"")
        assert proc.wait(timeout=5) == 0
print("PASS: 2 actual server epochs, explicit binary limits, no rejected callbacks, typed vectors and atomic result; CSP/Origin/no-store retained")
