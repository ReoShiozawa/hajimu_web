"""Exercise a real Hajimu process through the documented desktop-server API."""
import contextlib
import http.client
import pathlib
import subprocess
import sys
import tempfile
import time

EXE = str(pathlib.Path(sys.argv[1]).resolve())
PLUGIN = pathlib.Path(sys.argv[2]).resolve().as_posix()


def run_script(directory, name, text):
    script = directory / (name + ".jp")
    script.write_text(f'取り込む "{PLUGIN}" として W\n' + text, encoding="utf-8")
    return [EXE, str(script)]


@contextlib.contextmanager
def live_app(directory, name):
    notice = directory / (name + ".ready")
    cmd = run_script(directory, name, f'''関数 準備完了(番号):
    書き込む("{notice.as_posix()}", 文字列化(番号))
終わり
関数 加算(要求):
    返す 文字列化(W.ポート取得())
終わり
表示(W.ローカルサーバー作成())
表示(W.ポート取得())
表示(W.CORS有効())
W.GET("/port", 加算)
W.POST("/port", 加算)
W.起動(準備完了)
''')
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            if notice.exists() and notice.read_text().strip():
                port = int(notice.read_text().strip())
                assert 0 < port <= 65535
                yield port
                return
            time.sleep(.02)
        raise RuntimeError("ready callback not observed")
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise


def request(port, method, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, "/port", headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        conn.close()


with tempfile.TemporaryDirectory() as td:
    folder = pathlib.Path(td)
    # Two simultaneous instances get different ports without probe-and-close.
    with live_app(folder, "one") as p, live_app(folder, "two") as q:
        assert p != q
        for port in (p, q):
            expected = str(port).encode()
            assert request(port, "GET")[:2] == (200, expected)
            assert request(port, "HEAD")[:2] == (200, b"")
            origin = f"http://127.0.0.1:{port}"
            assert request(port, "POST", {"Origin": origin})[:2] == (200, expected)
            status, body, headers = request(port, "POST")
            assert (status, body, headers.get("Cache-Control")) == (403, b"", "no-store")
            assert "Access-Control-Allow-Origin" not in headers
        # A failed bind must not notify readiness or retain the failed socket.
        result = subprocess.run(run_script(folder, "occupied", f'''関数 通知(番号):
    表示("unexpected")
終わり
表示(W.ローカルサーバー作成({p}))
表示(W.起動(通知))
'''), timeout=5, capture_output=True, text=True, check=True)
        assert result.stdout.splitlines() == ["真", "偽"], result
    # Stop from readiness, recreate with the same process, no double initialization.
    result = subprocess.run(run_script(folder, "reuse", '''関数 停止通知(番号):
    表示(W.ポート取得() == 番号)
    表示(W.実行中())
    表示(W.起動())
    W.停止()
終わり
表示(W.起動())
表示(W.サーバー作成(-1))
表示(W.ローカルサーバー作成(0))
表示(W.ポート取得())
表示(W.CORS有効())
表示(W.起動(42))
表示(W.起動(停止通知))
表示(W.実行中())
表示(W.起動())
表示(W.サーバー作成(0))
表示(W.起動(停止通知))
'''), timeout=5, capture_output=True, text=True, check=True)
    flags = [line for line in result.stdout.splitlines() if line in {"真", "偽", "0"}]
    assert flags == ["偽","偽","真","0","偽","偽", "真","真","偽","真",
                     "偽","偽","真", "真","真","偽","真"], result
print("PASS local apps: OS ports, readiness, HTTP, origin contract, occupied port, stop and recreate")
