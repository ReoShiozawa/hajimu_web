"""The optional typed API fails closed if the legacy runtime has no result-release hook."""
import pathlib
import subprocess
import sys
import tempfile

runtime, plugin = (pathlib.Path(x).resolve() for x in sys.argv[1:])
with tempfile.TemporaryDirectory() as temp:
    source = pathlib.Path(temp) / "legacy.jp"
    source.write_text(f'''取り込む "{plugin.as_posix()}" として W
関数 バイト変換関数(本文):
    返す 本文
終わり
assert(W.ローカルサーバー作成(),"create")
assert(not W.binary_rpc("/__rpc/echo","rev-1",1024,バイト変換関数),"missing runtime release hook")
表示("legacy safe")
''', encoding="utf-8")
    proc = subprocess.run([str(runtime),str(source)], capture_output=True, text=True, check=True, timeout=10)
    assert proc.stdout.strip() == "legacy safe", proc
print("PASS: typed RPC registration fails closed on runtime without the required value-release ABI")
