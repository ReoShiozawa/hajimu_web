"""Start a loopback-only Hajimu app, using a trusted release manifest and two tiny modules."""
import contextlib
import hashlib
import http.client
import json
import pathlib
import subprocess
import sys
import tempfile
import time

EXE = str(pathlib.Path(sys.argv[1]).resolve())
PLUGIN = pathlib.Path(sys.argv[2]).resolve().as_posix()
TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "esm_manifest.py"
V1 = "export const greeting='ようこそ';\n".encode()
V2 = b"export const greeting='hello';\n"
NESTED = b"export default 42;\n"


@contextlib.contextmanager
def app(root, name, setup, startup=""):
    ready = root / (name + ".port")
    script = root / (name + ".jp")
    script.write_text(f'''取り込む "{PLUGIN}" として W
assert(W.ローカルサーバー作成(),"create")
W.ミドルウェア("security")
W.静的ファイル("{root.as_posix()}")
W.GET("/ordinary", "ok")
{setup}
関数 起動通知(番号):
    {startup or '表示("ready")'}
    書き込む("{ready.as_posix()}", 文字列化(番号))
終わり
W.起動(起動通知)
''', encoding="utf-8")
    proc = subprocess.Popen([EXE, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if ready.exists() and ready.read_text().strip():
                yield int(ready.read_text())
                return
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            time.sleep(.02)
        raise AssertionError("app readiness not observed")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=5)


def request(port, method, suffix, *, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, suffix, body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read(), dict(r.getheaders())
    finally:
        conn.close()


with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    (root / "nested").mkdir()
    (root / "main.mjs").write_bytes(V1)
    (root / "nested" / "part.mjs").write_bytes(NESTED)
    (root / "not-selected.mjs").write_bytes(b"export default 0;")
    (root / ".__not_a_module.txt").write_text("not selected")
    def manifest():
        return json.loads(subprocess.check_output([sys.executable, str(TOOL), str(root),
            "nested/part.mjs", "main.mjs"], text=True))

    pins = manifest()
    assert pins == [["main.mjs", hashlib.sha256(V1).hexdigest()],
                    ["nested/part.mjs", hashlib.sha256(NESTED).hexdigest()]]
    def install(rows):
        return f'W.固定ESM登録("{root.as_posix()}", {json.dumps(rows)})'
    rejected = [
        [], [["nested/part.mjs", "bad"]],
        [pins[0], ["main.mjs", pins[0][1]]],
        [pins[1], ["missing.mjs", pins[0][1]]],
        [pins[1], ["main.mjs", "0"*64]],
        [[".other.mjs", pins[0][1]]],
    ]
    setup = 'assert(' + install(pins) + ',"install")\n' + "\n".join(
        f'assert(not {install(rows)},"must preserve the prior complete snapshot")' for rows in rejected)
    with app(root, "first", setup, 'assert(not ' + install(pins) + ',"read-only after listen")') as port:
        (root / "main.mjs").write_bytes(V2)
        for method, route, status, body in [
            ("GET", "/__esm/main.mjs", 200, V1),
            ("HEAD", "/__esm/main.mjs", 200, b""),
            ("GET", "/__esm/nested/part.mjs", 200, NESTED),
            ("GET", "/__esm/not-selected.mjs", 404, b""),
            ("GET", "/__esm/unknown.mjs", 404, b""),
        ]:
            code, content, hdr = request(port, method, route)
            assert (code, content) == (status, body), (code, content)
            assert hdr["Cache-Control"] == "no-store"
            assert hdr["Content-Security-Policy"] == "default-src 'self'"
            assert hdr["X-Content-Type-Options"] == "nosniff"
            if status == 200:
                assert hdr["Content-Type"].startswith("application/javascript")
            if method == "HEAD":
                assert int(hdr["Content-Length"]) == len(V1)
        status,body,hdr=request(port,"GET","/__esm/main.mjs",headers={"If-None-Match":"*"})
        assert (status,body,hdr["Cache-Control"])==(200,V1,"no-store")
        assert request(port, "GET", "/not-selected.mjs")[0] == 404
        assert request(port, "GET", "/ordinary")[1] == b"ok"
        assert request(port, "POST", "/__esm/main.mjs", headers={"Origin":f"http://127.0.0.1:{port}"})[0] == 405

    # The manifest pins v1, but the directory now holds v2. Nothing is served.
    with app(root, "mismatch", f'assert(not {install(pins)},"wrong version")') as port:
        assert request(port, "GET", "/__esm/main.mjs")[:2] == (404, b"")
        assert request(port, "GET", "/main.mjs")[0] == 404
    with app(root, "upgraded", f'assert({install(manifest())},"upgrade")') as port:
        assert request(port, "GET", "/__esm/main.mjs")[1] == V2
    (root / "main.mjs").write_bytes(V1)
    with app(root, "rollback", f'assert({install(pins)},"rollback")') as port:
        assert request(port, "GET", "/__esm/main.mjs")[1] == V1

print("PASS: actual loopback GET/HEAD, immutable v1, unknown/tamper refusal, v2 switch and v1 rollback; CSP unchanged")
