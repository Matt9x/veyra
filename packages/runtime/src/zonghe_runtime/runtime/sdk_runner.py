"""Isolated SDK RPC guest. Never receives a Core client, host capability or credentials."""
import sys,json,io,contextlib

class BoundedText(io.TextIOBase):
    def __init__(self,maximum):self.maximum=maximum;self.data=bytearray();self.partial=False
    def write(self,value):
        raw=str(value).encode("utf-8");available=self.maximum-len(self.data)
        self.data.extend(raw[:available]);self.partial|=len(raw)>available
        return len(value)
    def text(self):return bytes(self.data).decode("utf-8",errors="ignore")

def emit(value):
    sys.__stdout__.write(json.dumps(value,ensure_ascii=True)+"\n");sys.__stdout__.flush()

class SDK:
    def __init__(self):self.sequence=0
    def call(self,tool,arguments):
        self.sequence+=1;identity="sdk-"+str(self.sequence)
        emit(dict(type="callback",call_id=identity,tool=tool,arguments=arguments))
        line=sys.__stdin__.buffer.readline(131073)
        if not line or len(line)>131072:raise RuntimeError("SDK reply unavailable")
        reply=json.loads(line)
        if reply.get("call_id")!=identity:raise RuntimeError("SDK reply identity mismatch")
        result=reply["result"]
        if result.get("status")!="RETURNED":raise RuntimeError("SDK callback refused: "+str(result.get("reason","unknown")))
        return result

def main():
    line=sys.__stdin__.buffer.readline(262145)
    if not line or len(line)>262144:return 2
    envelope=json.loads(line);stdout=BoundedText(envelope["max_output_bytes"]);stderr=BoundedText(envelope["max_output_bytes"])
    code=envelope["code"];exit_code=0
    with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
        try:exec(compile(code,"<sdk snippet>","exec"),{"sdk":SDK(),"__name__":"__main__"})
        except BaseException as exc:
            exit_code=1;stderr.write(type(exc).__name__+": "+str(exc))
    emit(dict(type="result",exit_code=exit_code,stdout=stdout.text(),stderr=stderr.text(),partial=stdout.partial or stderr.partial))
    return exit_code

if __name__=="__main__":raise SystemExit(main())
