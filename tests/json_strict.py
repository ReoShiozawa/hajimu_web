import json
import pathlib
import subprocess
import sys
import tempfile

exe=str(pathlib.Path(sys.argv[1]).resolve())
plugin=str(pathlib.Path(sys.argv[2]).resolve())
tests=[
  ('null','表示(結果[0])\n表示(結果[1])',['真','null']),
  ('"\\u65e5\\u672c\\ud83d\\ude00"','表示(結果[0])\n表示(結果[1])',['真','日本😀']),
  ('{"\\u0061":"value","b":[true,null,3]}','表示(結果[0])\n表示(結果[1]["a"])\n表示(結果[1]["b"][2])',['真','value','3']),
  ('{"x":1,"\\u0078":2}','表示(結果[0])',['偽']),
  ('"\\u0000"','表示(結果[0])',['偽']),
  ('{"x":1,}','表示(結果[0])',['偽']),
  ('9007199254740992','表示(結果[0])',['偽']),
  ('true false','表示(結果[0])',['偽']),
  ('"'+("a"*16000)+'"','表示(結果[0])\n表示(長さ(結果[1]))',['真','16000']),
  ('{'+','.join(json.dumps(f"key{i}")+':'+str(i) for i in range(300))+'}',
      '表示(結果[0])\n表示(結果[1]["key299"])',['真','299']),
]
with tempfile.TemporaryDirectory() as td:
    script=pathlib.Path(td)/"parse.jp"
    code=[f'取り込む "{plugin}" として P']
    wanted=[]
    for i,(source,check,expected) in enumerate(tests):
        call='P["JSON厳密解析"]('+json.dumps(source,ensure_ascii=False)+')'
        code.append(('変数 結果 = ' if i==0 else '結果 = ')+call)
        code.append(check)
        wanted+=expected
    code.append('表示(P["JSON解析"]("123 junk"))')
    wanted.append('null')
    script.write_text("\n".join(code),encoding="utf-8")
    r=subprocess.run([exe,str(script)],timeout=10,capture_output=True,text=True,check=True)
    assert r.stdout.splitlines()==wanted, (r.stdout,r.stderr,wanted)
print("PASS strict JSON decoding, Unicode, full strings/keys, null distinction and rejection")
