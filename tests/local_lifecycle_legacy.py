"""Older ABI cannot safely release callback results; registration must fail closed."""
import pathlib
import subprocess
import sys
import tempfile

runtime, plugin = (pathlib.Path(arg).resolve() for arg in sys.argv[1:])
with tempfile.TemporaryDirectory() as td:
    source=pathlib.Path(td)/"legacy.jp"
    source.write_text(f'''import "{plugin}" as W
関数 ownerTick(段階):
    return true
end
assert(W.ローカルサーバー作成(),"create")
assert(not W.ローカルライフサイクル(20,3000,ownerTick),"legacy must refuse")
表示("safe legacy mode")
''')
    result=subprocess.run([str(runtime),str(source)],capture_output=True,text=True,timeout=10,check=True)
    assert result.stdout.strip()=="safe legacy mode",result
print("PASS: legacy missing callback-result ownership API refuses owner lifecycle; ordinary server unaffected")
