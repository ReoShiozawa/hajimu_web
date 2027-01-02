"""Actual HTTP owner-loop integration with the hajimu_jobs/system supervisor.
The existing trusted worker fixture comes from the jobs repository; no second
worker supervisor or network target is implemented here.
"""
import http.client
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

runtime, web, jobs, system, fixture = (pathlib.Path(arg).resolve() for arg in sys.argv[1:])
assert all(path.is_file() for path in (runtime,web,jobs,system,fixture))
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    worker=root/"job-worker"
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra",str(fixture),"-o",str(worker)],check=True)
    source=root/"app.jp"
    ready=root/"ready"
    progress=root/"progress-state"
    closed=root/"closed"
    source.write_text(f'''import "{web}" as W
import "{jobs}" as J
import "{system}" as S
var h=J.supervisor_open(S,"{worker}","{root}",8,2,262144)
assert(h!=null,"supervisor")
var epoch=1
var progress_job=0
var prior_progress=-1
var tick_count=0
関数 ownerTick(phase):
    assert(is_null(W.本文バイト数()),"no stale HTTP context")
    if phase=="running" then
        J.supervisor_poll(h)
        tick_count=tick_count+1
        if progress_job!=0 then
            var s=J.supervisor_status(h,progress_job)
            if s[3]>prior_progress then
                prior_progress=s[3]
                書き込む("{progress}",json_encode(s))
            end
        end
        return true
    end
    if J.supervisor_close(h) then
        書き込む("{closed}","drained")
        return true
    end
    J.supervisor_poll(h)
    return false
end
関数 payload(r):
    return JSON解析(r[3])
end
関数 response(code,data):
    return [code,"application/json",json_encode(data)]
end
関数 launchJob(r):
    var msg=payload(r)
    if msg["epoch"]!=epoch then
        return response(409,null)
    end
    var mode=msg["mode"]
    // Fixed trusted worker and bounded explicit data modes, not shell or URL input.
    if mode!="progress" and mode!="late" and mode!="next" and mode!="slow" then
        return response(400,null)
    end
    var id=J.supervisor_submit(h,mode,5000,0)
    if mode=="progress" then
        progress_job=id
    end
    return response(200,[id,epoch])
end
関数 stateJob(r):
    var msg=payload(r)
    return response(200,J.supervisor_status(h,msg["id"]))
end
関数 resultJob(r):
    var msg=payload(r)
    if msg["epoch"]!=epoch then
        return response(409,null)
    end
    var packet=J.supervisor_take(h,msg["id"],epoch)
    if packet==null then
        return response(200,null)
    end
    var text=S.utf8_decode(packet[2])
    S.buffer_close(packet[2])
    return response(200,text)
end
関数 cancelJob(r):
    var msg=payload(r)
    if msg["epoch"]!=epoch then
        return response(409,null)
    end
    return response(200,J.supervisor_cancel(h,msg["id"]))
end
関数 nextEpoch(r):
    var msg=payload(r)
    if msg["epoch"]!=epoch then
        return response(409,null)
    end
    epoch=J.supervisor_advance(h)
    return response(200,epoch)
end
関数 stopServer(r):
    W.停止()
    return response(200,true)
end
関数 serverReady(port):
    書き込む("{ready}",文字列化(port))
end
assert(W.サーバー作成(0),"generic server")
assert(not W.ローカルライフサイクル(15,3000,ownerTick),"must require explicit local mode")
assert(W.ローカルサーバー作成(),"loopback")
assert(not W.ローカルライフサイクル(1,3000,ownerTick),"bounded interval")
assert(W.ローカルライフサイクル(15,3000,ownerTick),"lifecycle")
assert(not W.最大スレッド数(1),"only owner thread")
assert(not W.SSE("/unavailable",ownerTick),"no other thread via SSE")
W.キープアライブ(真,1,5)
W.ミドルウェア("security")
W.POST("/start",launchJob)
W.POST("/state",stateJob)
W.POST("/result",resultJob)
W.POST("/cancel",cancelJob)
W.POST("/advance",nextEpoch)
W.POST("/shutdown",stopServer)
assert(W.起動(serverReady),"native workers fully drained")
assert(tick_count>5,"owner ticks")
''',encoding="utf-8")
    proc=subprocess.Popen([str(runtime),str(source)],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    port=None
    def wait_until(predicate, seconds=5):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            val=predicate()
            if val: return val
            if proc.poll() is not None: raise RuntimeError(proc.communicate())
            time.sleep(.02)
        raise AssertionError("timeout waiting for " + str(predicate))

    def request(path, data, origin=True):
        conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
        try:
            headers={"Content-Type":"application/json","Origin":f"http://127.0.0.1:{port}" if origin else "null"}
            conn.request("POST",path,json.dumps(data),headers)
            r=conn.getresponse()
            content=r.read()
            assert r.getheader("Cache-Control")=="no-store"
            return r.status,json.loads(content) if content else None
        finally:
            conn.close()

    def start(mode, epoch):
        status, value=request("/start",{"mode":mode,"epoch":epoch})
        assert status==200 and value[0] is not None
        return value[0]

    def state(id):
        status,val=request("/state",{"id":id})
        assert status==200
        return val

    def result(id, epoch):
        return request("/result",{"id":id,"epoch":epoch})

    def gone(pid):
        try: os.kill(pid,0)
        except ProcessLookupError: return True
        return False

    try:
        port=wait_until(lambda:int(ready.read_text()) if ready.is_file() and ready.read_text().strip() else 0)
        assert request("/start",{"mode":"late","epoch":1},origin=False)==(403,None)
        assert not (root/"late.started").exists()
        a=start("progress",1)
        # Idle progress and read deadlines continue on the owner thread even if
        # an ordinary local connection has only sent part of its header.
        with socket.create_connection(("127.0.0.1",port),timeout=2) as held:
            held.sendall(b"GET /health HTTP/1.1\r\n")
            def terminal_file():
                if not progress.exists(): return False
                try: row=json.loads(progress.read_text())
                except json.JSONDecodeError: return False
                return row[2]=="succeeded" and row[3]==100
            assert wait_until(terminal_file,3), "worker stopped progressing during partial request"
            held.settimeout(3)
            received=b""
            while True:
                chunk=held.recv(4096)
                if not chunk: break
                received+=chunk
            assert b"408 Request Timeout" in received and b"Cache-Control: no-store" in received
        assert result(a,1)==(200,"ok")
        assert result(a,1)==(200,None)  # one-shot receipt

        b=start("late",1)
        wait_until(lambda:(root/"late.started").exists())
        assert request("/advance",{"epoch":1})==(200,2)
        c=start("next",2)
        wait_until(lambda:state(c)[2]=="succeeded")
        wait_until(lambda:(root/"late.emitted").exists())
        assert result(b,1)==(409,None)
        assert result(b,2)==(200,None)
        assert result(c,2)==(200,"B new")
        assert state(b)[2]=="cancelled"

        p=start("slow",2)
        pidfile=root/"slow.pid"
        pid=wait_until(lambda:int(pidfile.read_text()) if pidfile.exists() and pidfile.read_text().strip() else 0)
        assert request("/cancel",{"id":p,"epoch":2})==(200,True)
        wait_until(lambda:state(p)[2]=="cancelled" and not state(p)[4])
        assert result(p,2)==(200,None) and gone(pid)

        q=start("slow",2)
        new_pid=wait_until(lambda:int(pidfile.read_text()) if pidfile.read_text().strip() not in ("",str(pid)) else 0)
        assert request("/shutdown",{})==(200,True)
        assert proc.wait(timeout=8)==0,proc.communicate()
        assert closed.read_text()=="drained" and gone(new_pid)
    finally:
        if proc.poll() is None:
            # Signal handler requests cooperative shutdown; only our isolated
            # test process is touched.
            proc.terminate()
        proc.communicate(timeout=8)

    # A drain failure is explicit, not silently reported as successful closure.
    source.write_text(f'''import "{web}" as W
関数 noDrain(phase):
    return false
end
assert(W.ローカルサーバー作成(),"create")
assert(W.ローカルライフサイクル(10,50,noDrain),"register")
assert(not W.起動(),"must report undrained shutdown")
表示("timeout observed")
''',encoding="utf-8")
    r=subprocess.run([str(runtime),str(source)],cwd=root,capture_output=True,text=True,check=True,timeout=5)
    assert "timeout observed" in r.stdout
print("PASS: actual owner-thread web/jobs/system integration; idle + partial-request progression, old epoch and late stdout refused, cancel, reaping, truthful drain timeout, no-store")
