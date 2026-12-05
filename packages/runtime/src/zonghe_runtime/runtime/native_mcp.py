"""Owner-only MCP producer. Every transport dispatch uses a fresh Core one-shot claim."""
from __future__ import annotations
from pathlib import Path
from dataclasses import dataclass,field
from datetime import datetime,timezone
import hashlib,json,threading,time,os,http.client
import ipaddress
import socket
from urllib.parse import urlsplit
from uuid import uuid4
from .real_core_client_v05 import (HostMcpContract,McpAction,McpPlanRequest,McpClaimDispatchRequest,
    McpProcessRef,McpStartedRequest,McpAliveRequest,McpExchangePlanRequest,McpClaimExchangeRequest,
    McpImportRawRequest,McpExchangeResultRequest,McpTerminalRequest,McpRevokeRequest,
    McpControlRequest,McpRecoverCompletionRequest)
from .real_core_client_v05 import ResourceBounds
from .tools import ToolOutcome
from .native_lifecycle import LifecycleSettlement
from .tool_adapters import _OwnedProcessTree
from .extension_processes import _extension_child_environment,_CHILD_ENV_ALLOWLIST
from .native_jobs import _owned_windows_tree_empty
from .native_paths import reject_reparse_segments
from .extension_tool_bridge import _SNAPSHOT_SECRET
# The Host operation dispatcher (NativeMcpOperationDispatcher) is in this module, and it needs
# the same action primitives the rest of the dispatch path uses. These are imported here
# rather than inside the methods so a missing one is an import error, not a NameError at the
# moment a caller asks for an operation.
from .action import ActionAttempt,ActionProposal
from .tool_args import ToolCallArgs


class NativeMcpRefused(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)

def _remaining(deadline):
    if not isinstance(deadline,str):raise NativeMcpRefused('MCP_CORE_DEADLINE_REQUIRED')
    try:
        parsed=datetime.fromisoformat(deadline.replace('Z','+00:00'))
        if parsed.utcoffset() is None or parsed.utcoffset().total_seconds()!=0:raise ValueError()
        remaining=(parsed-datetime.now(timezone.utc)).total_seconds()
    except ValueError:raise NativeMcpRefused('MCP_CORE_DEADLINE_REQUIRED') from None
    if remaining<=0:raise NativeMcpRefused('MCP_DEADLINE_EXPIRED')
    return remaining


class McpRawStorage:
    """Private finite byte storage in Core's independently checked original-raw format."""
    streams=frozenset(('stdout','stderr','stdin','http_request','http_headers','http_body'))
    def __init__(self,root,*,max_bytes,max_records):
        if type(max_bytes) is not int or max_bytes<1 or type(max_records) is not int or max_records<1:raise NativeMcpRefused('RAW_LIMIT')
        selected=Path(root);reject_reparse_segments(selected);selected.mkdir(parents=True,exist_ok=True)
        self.root=selected.resolve();self.max_bytes=max_bytes;self.max_records=max_records
    def paths(self,identifier):
        if not self.is_private_identifier(identifier) or len(identifier)!=72 or any(c not in '0123456789abcdef' for c in identifier[8:]):raise NativeMcpRefused('RAW_ID')
        token=hashlib.sha256(identifier.encode()).hexdigest()
        return self.root/(token+'.bin'),self.root/(token+'.raw.meta.json')
    @staticmethod
    def is_private_identifier(identifier):
        # Reserved forever, including malformed IDs and records from a closed producer.
        return type(identifier) is str and identifier.startswith('mcp-raw:')
    def save(self,identifier,stream,data,complete):
        if stream not in self.streams or type(data) is not bytes or type(complete) is not bool:raise NativeMcpRefused('RAW_SHAPE')
        body,meta=self.paths(identifier);sha=hashlib.sha256(data).hexdigest()
        document=dict(version=1,storage_kind='raw_bytes',artifact_id=identifier,stream=stream,
            size_bytes=len(data),sha256=sha,capture_complete=complete,readable=True)
        if meta.exists() or body.exists():
            if not(meta.exists() and body.exists()) or json.loads(meta.read_bytes())!=document or body.read_bytes()!=data:raise NativeMcpRefused('RAW_CONFLICT')
            return sha
        files=tuple(self.root.iterdir())
        if len(files)>self.max_records*3 or any(p.is_symlink() or bool(getattr(p.stat(),'st_file_attributes',0)&1024) for p in files):raise NativeMcpRefused('RAW_STORAGE_CHANGED')
        if sum(p.stat().st_size for p in files if p.suffix in ('.bin','.tmp'))+len(data)>self.max_bytes or sum(p.name.endswith('.raw.meta.json') for p in files)>=self.max_records:raise NativeMcpRefused('RAW_LIMIT')
        for path,value in ((body,data),(meta,json.dumps(document,sort_keys=True).encode())):
            temporary=self.root/('capture-'+uuid4().hex+'.tmp')
            with temporary.open('xb') as out:out.write(value);out.flush();os.fsync(out.fileno())
            temporary.replace(path)
        return sha
    def read(self,identifier):
        body,meta=self.paths(identifier);document=json.loads(meta.read_bytes());data=body.read_bytes()
        if hashlib.sha256(data).hexdigest()!=document['sha256'] or len(data)!=document['size_bytes']:raise NativeMcpRefused('RAW_STORAGE_CHANGED')
        return data


@dataclass
class McpTransfer:
    body:bytes=b''
    headers:bytes=b''
    status:int|None=None
    endpoint:str|None=None
    eof:bool=False
    observed_size:int=0
    observed_sha256:str=''


class OwnedMcpStdio:
    """Readers/timer retain bounded binary facts and only signal their original owned tree."""
    def __init__(self,contract):
        self.contract=contract;self.tree=_OwnedProcessTree();self.lock=threading.RLock()
        self.buffers=[bytearray(),bytearray()];self.offsets=[0,0];self.observed=[0,0]
        self.eof=[False,False];self.lost=False;self.reason='';self.threads=[];self.timer=None
        self.tail_hashes=[hashlib.sha256(),hashlib.sha256()]
    def start(self,claim,*,environment=None):
        remaining=_remaining(claim.deadline)
        anchored=time.monotonic()
        self._spawn(claim, environment, anchored + remaining)
        process=self.tree._process
        for number,stream in enumerate((process.stdout,process.stderr)):
            thread=threading.Thread(target=self._drain,args=(number,stream),daemon=True);self.threads.append(thread);thread.start()
        try:remaining=min(remaining-(time.monotonic()-anchored),_remaining(claim.deadline))
        except NativeMcpRefused:
            self.signal('timeout');raise
        if remaining<=0:
            self.signal('timeout');raise NativeMcpRefused('MCP_DEADLINE_EXPIRED')
        self.timer=threading.Timer(remaining,self._deadline);self.timer.daemon=True;self.timer.start()
        return McpProcessRef(owned_pid=process.pid,ownership_mechanism=self.tree.ownership_mechanism,
            execution_argv=claim.execution_argv,execution_cwd=claim.execution_cwd)
    def _spawn(self, claim, environment, deadline):
        self.tree._start(claim.execution_argv,cwd=claim.execution_cwd,
            env=_extension_child_environment() if environment is None else environment,require_owned=True)
    def _tree_empty(self):
        return _owned_windows_tree_empty(self.tree)
    def _reclaim(self, *, closing=False):
        self.tree.reclaim_owned()
    def _deadline(self):
        if not self._tree_empty():self.signal('timeout')
    def _drain(self,number,stream):
        try:
            while True:
                data=stream.read1(4096)
                if not data:
                    with self.lock:self.eof[number]=True
                    break
                with self.lock:
                    self.observed[number]+=len(data)
                    room=max(0,self.contract.limits.max_raw_bytes-sum(len(b) for b in self.buffers))
                    self.buffers[number].extend(data[:room]);self.lost|=len(data)>room
                    if len(data)>room:self.tail_hashes[number].update(data[room:])
                if self.lost:self.signal('capture_lost')
        except (OSError,ValueError):
            with self.lock:self.lost=True
            self.signal('capture_lost')
        finally:stream.close()
    def signal(self,reason):
        with self.lock:self.reason=self.reason or reason
        self._reclaim()
    def send(self,wire):
        if self.tree._process.poll() is not None:raise NativeMcpRefused('MCP_PROCESS_EXITED')
        amount=self.tree._process.stdin.write(wire);self.tree._process.stdin.flush()
        if amount!=len(wire):raise NativeMcpRefused('MCP_PARTIAL_SEND')
    def snapshot(self):
        with self.lock:return tuple(bytes(b) for b in self.buffers),tuple(self.observed),tuple(self.eof),self.lost
    def tail_hash(self,number):
        with self.lock:return self.tail_hashes[number].hexdigest()
    def _send_claim(self, claim, wire):
        self.send(wire)
    def exchange(self,claim):
        wire=bytes.fromhex(claim.request_hex);self._send_claim(claim, wire)
        request=json.loads(wire);deadline=datetime.fromisoformat(claim.deadline.replace('Z','+00:00')).timestamp()
        if 'id' not in request:return McpTransfer(eof=True)
        while time.time()<deadline:
            buffers,observed,eof,lost=self.snapshot();body=buffers[0]
            for line in body.splitlines(keepends=True):
                if not line.endswith(b'\n'):continue
                try:message=json.loads(line)
                except (ValueError,UnicodeError):continue
                messages=message if isinstance(message,list) else [message]
                if any(isinstance(item,dict) and item.get('id')==request['id'] and ('result' in item or 'error' in item) for item in messages):
                    # Only Core classifies this original byte range. Host does not authorize it.
                    return McpTransfer(body=body,eof=True,observed_size=observed[0])
            if lost or eof[0] or self.reason:break
            time.sleep(.01)
        return McpTransfer(body=self.snapshot()[0][0],eof=False,observed_size=self.snapshot()[1][0])
    def close(self):
        if self.timer:self.timer.cancel()
        if self.tree._process is None:return None
        if self.tree._process.stdin:
            try:self.tree._process.stdin.close()
            except OSError:pass
        try:self.tree._process.wait(timeout=1)
        except Exception:self.signal('cancelled')
        if not self._tree_empty():
            with self.lock:self.reason=self.reason or 'cancelled'
        self._reclaim(closing=True)
        for thread in self.threads:thread.join(1)
        return self.tree._process.poll()


class IsolatedMcpStdio(OwnedMcpStdio):
    def __init__(self, contract, isolation, supply, enabled_check):
        super().__init__(contract)
        self.isolation, self.supply = isolation, supply
        self.enabled_check = enabled_check

    def _spawn(self, claim, environment, deadline):
        from .extension_packages import load_extension_package, ExtensionPackageRefused
        from .process_isolation import IsolationUnavailable

        contract = self.contract
        root = Path(contract.package_root)
        manifest = root / contract.manifest_path
        if (claim.execution_argv != contract.argv or claim.execution_cwd != contract.cwd
                or contract.executable_sha256 != self.supply.python_exe_sha256
                or any(tool.operation_scope != "echo_no_workspace" for tool in contract.reviewed_tools)):
            raise NativeMcpRefused("MCP_ISOLATED_SUPPLY_BINDING_CHANGED")
        try:
            package = load_extension_package(dict(package_root=str(root), manifest_path=str(manifest),
                                                  approved_source_digest=contract.package_digest))
            files = {entry.path: entry.sha256 for entry in contract.package_files}
            files[contract.manifest_path] = package.manifest_sha256
            process = self.isolation.launch_extension(
                argv=claim.execution_argv, cwd=claim.execution_cwd, package_root=root,
                package_files=files, supply=self.supply, piped_input=True,
                environment={name: value for name, value in (environment or {}).items() if name.startswith("MCP_")},
                deadline=deadline, may_resume=lambda: not self.reason and self.enabled_check())
        except ExtensionPackageRefused:
            raise NativeMcpRefused("MCP_PACKAGE_CHANGED") from None
        except (IsolationUnavailable, OSError, ValueError):
            raise NativeMcpRefused("MCP_PRODUCTION_ISOLATION_UNAVAILABLE") from None
        self.tree._process = process
        self.tree._mechanism = process.ownership_mechanism
        if self.reason or not self.enabled_check():
            self.signal("cancelled")
            raise NativeMcpRefused("MCP_DISABLED")

    def _send_claim(self, claim, wire):
        remaining = _remaining(claim.deadline)
        done, errors = threading.Event(), []

        def write():
            try:
                self.send(wire)
            except (OSError, ValueError):
                errors.append("MCP_SEND_UNKNOWN")
            finally:
                done.set()

        thread = threading.Thread(target=write, daemon=True)
        thread.start()
        if not done.wait(remaining):
            self.signal("timeout")
            raise NativeMcpRefused("MCP_SEND_TIMEOUT")
        if errors:
            self.signal("capture_lost")
            raise NativeMcpRefused(errors[0])

    def _tree_empty(self):
        process = self.tree._process
        return process is not None and process.tree_empty()

    def _reclaim(self, *, closing=False):
        process = self.tree._process
        if process is None:
            return
        if closing:
            process.close()
            self.tree._owned_reclamation = process.reclaimed_known
        else:
            process.signal()


class _OriginalHeaders:
    def __init__(self,stream):self.stream=stream;self.raw=bytearray();self.done=False
    def readline(self,*args):
        line=self.stream.readline(*args)
        if not self.done:
            if len(self.raw)+len(line)>65536:raise NativeMcpRefused('MCP_HEADER_LIMIT')
            self.raw.extend(line)
            if line in (b'\r\n',b'\n',b''):self.done=True
        return line
    def __getattr__(self,name):return getattr(self.stream,name)


class _OriginalHttpResponse(http.client.HTTPResponse):
    def begin(self):
        self.original_headers=_OriginalHeaders(self.fp);self.fp=self.original_headers
        return super().begin()


class ExactMcpHttp:
    """One reviewed transfer per claim, no redirects, automatic GET, DELETE or reconnect.

    **Why a transfer may run on its own thread.** Cancelling an in-flight request requires the
    single Runtime owner to do bounded control work *while* that request is still unanswered.
    Two facts rule out the obvious shortcut of slicing the owner's blocking read:

      * a timed-out read poisons the stream on this interpreter (`socket.SocketIO` raises
        "cannot read from timed out object" for every later read), so the transfer could never
        be resumed; and
      * Core's peer refuses any RPC that does not arrive on its owner thread
        (`CORE_OWNER_THREAD_REQUIRED`), so the control work cannot move off the owner.

    So the byte transfer -- which touches no Core state and no Runtime state -- runs on a
    worker thread, and the owner waits for it in bounded slices, performing at most one piece
    of control work per slice. Everything authoritative (raw import, exchange result,
    settlement) still happens on the owner after the worker is joined.
    """
    #: How long the owner waits before offering itself one bounded piece of control work.
    PUMP_SLICE_SECONDS=0.05
    def __init__(self,contract):
        self.contract=contract;self.connection=None;self.closed=False
        self.last_transfer=McpTransfer();self.request_complete=False
        self._thread=None
        #: **A pump failure belongs to the exchange that was running when it happened.** It is
        #: held here only so the owner can attribute it (see `exchange`); it is cleared at the
        #: start of every exchange, because an error from an earlier exchange must never be
        #: inherited by a later, unrelated one. Core's own record stays the settlement truth.
        self.pump_error=None
        #: Identifies the exchange that is currently allowed to own this transport's mutable
        #: state. Any other caller is refused rather than silently overwriting it.
        self._exchange_owner=None
        self._owner_lock=threading.Lock()
    def start(self,claim,*,environment=None):return None
    def signal(self,reason):
        # Closing the connection from the owner is what aborts a blocked worker read; the
        # worker sees an OSError and reports the transfer it actually observed.
        connection=self.connection
        if connection:
            try:connection.close()
            except OSError:pass
    def exchange(self,claim,*,operation,pump=None):
        """Run ONE exchange, and own this transport's mutable state for its whole duration.

        **Ownership, not luck.** `connection`, `last_transfer` and `request_complete` describe
        the exchange that is currently running. A second caller (a nested GET, DELETE or
        `respond` issued while the original POST is still blocked) must not be allowed to
        overwrite them: doing so corrupts the outer transfer -- the failure that showed up as
        `'NoneType' object has no attribute 'close'` when an inner exchange cleared
        `self.connection` under the outer one. The caller is refused explicitly instead, and
        deferred work keeps its own durable record until the outer exchange has returned.
        """
        if self.closed:raise NativeMcpRefused('MCP_TRANSPORT_CLOSED')
        owner=getattr(claim,'claim_id',None) or getattr(claim,'exchange_id',None)
        if not owner:raise NativeMcpRefused('MCP_TRANSPORT_OWNER_REQUIRED')
        # Per-transport serialisation only. The cross-operation decision ("defer this nested
        # GET/DELETE/respond instead of running it now") belongs to the producer, which is the
        # only place that knows whether the wire is busy -- the transport just guarantees that
        # two exchanges can never interleave on one connection.
        with self._owner_lock:
            if self._exchange_owner is not None:raise NativeMcpRefused('MCP_TRANSPORT_BUSY')
            self._exchange_owner=owner
        # A pump failure from an EARLIER exchange must never be inherited by this one, and a
        # failure during THIS exchange must be attributable to it. Reset, then let the caller
        # take it (see NativeMcpProducer.exchange -> MCP_CONTROL_PUMP_FAILED).
        self.pump_error=None
        try:
            if pump is None:return self._transfer(claim,operation)
            # Worker mode: the owner waits in slices and ticks. The worker NEVER calls Core.
            outcome={};failure={}
            def body():
                try:outcome['transfer']=self._transfer(claim,operation)
                except BaseException as exc:failure['error']=exc
            worker=threading.Thread(target=body,daemon=True,name='mcp-http-transfer')
            self._thread=worker;worker.start()
            try:
                while worker.is_alive():
                    worker.join(self.PUMP_SLICE_SECONDS)
                    if not worker.is_alive():break
                    # One bounded control unit per slice. A pump that raises must not turn a
                    # network transfer into a crash: the transfer's own outcome is what matters,
                    # and the pump's failure is recorded for the caller to inspect.
                    if self.pump_error is None:
                        try:pump()
                        except Exception as exc:self.pump_error=exc
            finally:
                self._thread=None
            if 'error' in failure:raise failure['error']
            return outcome['transfer']
        finally:
            self._exchange_owner=None
    def take_pump_error(self):
        """This exchange's pump failure, if it had one.

        Kept as an explicit accessor so the attribution is visible at the call site. It is
        deliberately NOT cleared here: the next exchange clears it in its own prologue, which
        is the one place that makes "an error belongs to the exchange that raised it" true for
        both the raising exchange and the exchange that follows it.
        """
        return self.pump_error
    def _transfer(self,claim,operation):
        if self.closed:raise NativeMcpRefused('MCP_TRANSPORT_CLOSED')
        endpoint=claim.endpoint;url=urlsplit(endpoint)
        if endpoint!=self.contract.endpoint or url.username or url.password or url.fragment:raise NativeMcpRefused('MCP_ENDPOINT_CHANGED')
        policy = getattr(self.contract, "endpoint_policy", "reviewed_https")
        if policy == "numeric_loopback_fixture":
            if url.scheme != "http" or url.hostname != "127.0.0.1":
                raise NativeMcpRefused("MCP_LOOPBACK_PROFILE_REQUIRED")
        elif policy != "reviewed_https" or url.scheme != "https" or url.query:
            raise NativeMcpRefused("MCP_HTTPS_PROFILE_REQUIRED")
        remaining=_remaining(claim.deadline)
        original_remaining=remaining;anchored=time.monotonic()
        connection_class=http.client.HTTPSConnection if url.scheme=='https' else http.client.HTTPConnection
        self.connection=connection_class(url.hostname,url.port,timeout=remaining)
        if policy == "reviewed_https":
            def connect_reviewed(address, timeout, source_address):
                host, port = address
                if host != url.hostname or port != (url.port or 443) or source_address is not None:
                    raise NativeMcpRefused("MCP_CONNECTION_TARGET_CHANGED")
                records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                if not records or len(records) > 64:
                    raise NativeMcpRefused("MCP_DNS_RESULT_REFUSED")
                resolved = {ipaddress.ip_address(row[4][0]) for row in records}
                if any(not ip.is_global or ip.is_multicast or ip.is_reserved
                       or getattr(ip, "ipv4_mapped", None) is not None for ip in resolved):
                    raise NativeMcpRefused("MCP_DNS_RESULT_REFUSED")
                selected = sorted(resolved, key=lambda ip: (ip.version, int(ip)))[0]
                sock = socket.create_connection((str(selected),port),timeout=min(timeout,_remaining(claim.deadline)))
                try:
                    peer = sock.getpeername()
                    if ipaddress.ip_address(peer[0]) != selected or peer[1] != port:
                        raise NativeMcpRefused("MCP_CONNECTION_TARGET_CHANGED")
                    return sock
                except BaseException:
                    sock.close()
                    raise

            self.connection._create_connection = connect_reviewed
        self.connection.response_class=_OriginalHttpResponse
        wire=bytes.fromhex(claim.request_hex);method={'post_rpc':'POST','get_events':'GET','delete_session':'DELETE'}[operation]
        self.last_transfer=McpTransfer(endpoint=endpoint);self.request_complete=False
        response=None;body=bytearray();sha=hashlib.sha256();observed=0;raw_headers=b''
        def tighten():
            left=min(original_remaining-(time.monotonic()-anchored),_remaining(claim.deadline))
            if left<=0:raise NativeMcpRefused('MCP_DEADLINE_EXPIRED')
            self.connection.timeout=left
            sock=getattr(self.connection,'sock',None)
            if sock is None and response is not None:
                headers=getattr(response,'original_headers',None)
                stream=getattr(headers,'stream',None)
                sock=getattr(getattr(stream,'raw',None),'_sock',None)
            if sock is not None:sock.settimeout(left)
            return left
        try:
            tighten()
            self.connection.request(method,url.path+(('?'+url.query) if url.query else ''),body=wire,headers=claim.headers)
            self.request_complete=True;tighten()
            response=self.connection.getresponse()
            raw_headers=bytes(response.original_headers.raw)
            self.last_transfer=McpTransfer(headers=raw_headers,status=response.status,endpoint=endpoint)
            tighten();eof=False
            while True:
                tighten()
                part=response.read1(4096)
                observed+=len(part);sha.update(part);room=max(0,self.contract.limits.max_raw_bytes-len(body));body.extend(part[:room])
                self.last_transfer=McpTransfer(bytes(body),raw_headers,response.status,endpoint,False,observed,sha.hexdigest())
                # An EOF received after the original deadline is not a complete transfer.
                tighten()
                if not part:eof=True;break
                if len(part)>room:break
            self.last_transfer=McpTransfer(bytes(body),raw_headers,response.status,endpoint,eof,observed,sha.hexdigest())
            return self.last_transfer
        finally:self.connection.close();self.connection=None
    def close(self):self.closed=True;self.signal('connection_closed');return 0


class NativeMcpProducer:
    """One Runtime owner, original Core session and durable one-shot send cutoff."""
    def __init__(self,*,core,contract,artifact_root,transport_factory=None,environment_recipes=None,
                 credential_recipes=None,enabled_check=None,formal_stdio_fixture=False,
                 stdio_isolation=None):
        if not isinstance(contract,HostMcpContract):raise NativeMcpRefused('MCP_TRUSTED_CONTRACT_REQUIRED')
        self.core=core;self.contract=contract;self.owner=threading.get_ident();self.lock=threading.RLock()
        self.raw=McpRawStorage(Path(artifact_root)/'raw',max_bytes=contract.limits.max_spool_bytes,max_records=contract.limits.max_chunks+32)
        self.claim_path=Path(artifact_root)/('mcp-claims-'+hashlib.sha256((contract.extension_id+':'+contract.resource_id).encode()).hexdigest()+'.json')
        self.spent=set(json.loads(self.claim_path.read_bytes())) if self.claim_path.exists() else set()
        self.factory=transport_factory or (OwnedMcpStdio if contract.transport=='stdio' else ExactMcpHttp)
        self.transport=None;self.session_id=None;self.attempt_id=None;self.start_action=None;self.process_ref=None;self.protocol_ready=False;self.protocol_state='NEW'
        self.claim_id=None;self.generation=None;self.disabled=False;self.closed=False;self.completions={};self.admission=None;self.raw_lost=False
        self.raw_offset={'stdout':0,'stderr':0};self.raw_ids={'stdout':[],'stderr':[]}
        #: Exchange id -> the JSON-RPC request id Core itself put on the wire for it. A cancel
        #: may only name a request that is still in flight, and the notification's `params`
        #: must carry that ORIGINAL rpc id -- an opaque exchange ref is not a substitute.
        self.inflight={}
        #: Core-issued server-request ref -> the reply Core itself derived for it. The Host
        #: never invents an answer: it echoes back the derivation Core already published in
        #: its own `server_requests` receipt, and Core re-derives and compares on respond.
        self.server_replies={}
        self.answered_server_requests=set()
        #: The exchange currently on the wire, or None. Read by the Host operation surface to
        #: decide whether a nested operation must be deferred; never authority.
        self._wire_exchange=None
        #: Owner-thread control hook, installed by the trusted Host that owns this producer.
        #: It is called between bounded worker slices so a queued cancel can be performed by
        #: the same single owner thread that is blocked waiting for the transfer.
        self.control_pump=None
        self._pumping=False
        self.environment_recipes=json.loads(json.dumps(environment_recipes or {},allow_nan=False))
        self.credential_recipes=json.loads(json.dumps(credential_recipes or {},allow_nan=False))
        self.enabled_check=enabled_check or (lambda:True)
        self.review = contract.startup_descriptor.get("mcp_review")
        self.formal_stdio_fixture = formal_stdio_fixture is True
        self.stdio_isolation = stdio_isolation
        if self.review is not None and contract.transport == "stdio" and stdio_isolation is not None:
            self.factory = lambda contract: IsolatedMcpStdio(contract, *stdio_isolation, self.enabled_check)
        self.review_deadline = None
        self.health = "OFF"
        self.health_reason = "MCP_NOT_STARTED"
        self._sensitive_values = ()

    def review_available(self):
        return (self.protocol_ready and not self.closed and not self.disabled and self.enabled_check()
                and (self.review is None or self.health == "HEALTHY"
                     and self.review_deadline is not None and time.monotonic() < self.review_deadline))

    def _observe_protocol_health(self, result, method):
        if self.review is None:
            return
        state = result.protocol_state
        if state == "MCP_REVIEWED_LIST_BOUND":
            self.review_deadline = time.monotonic() + self.review["ttl_seconds"]
            self.health, self.health_reason = "STARTING", "MCP_PING_REQUIRED"
        elif state == "MCP_PING_HEALTHY" and self.review_deadline is not None:
            self.health, self.health_reason = "HEALTHY", "MCP_LIVE_REVIEWED"
        elif (method in ("initialize", "tools/list", "ping") and state not in ("INITIALIZE_REPLIED", "READY")
              or state in ("MCP_HTTP_REDIRECT_REFUSED", "MCP_TOOL_LIST_CHANGED", "SESSION_EXPIRED_REQUIRES_NEW_AUTHORIZED_STARTUP")):
            self.review_deadline = None
            self.health = "EXPIRED" if (state or "").startswith("SESSION_EXPIRED") else "DEGRADED"
            self.health_reason = state or "MCP_PROTOCOL_UNKNOWN"
    def _environment(self, *, resolve=False):
        ref=self.contract.environment_recipe_ref
        if ref is None:return None
        if self.review is not None:
            return self._reviewed_environment(ref, resolve=resolve)
        values=self.environment_recipes.get(ref)
        if not isinstance(values,dict) or any(type(k) is not str or k.upper() not in _CHILD_ENV_ALLOWLIST or type(v) is not str for k,v in values.items()):
            raise NativeMcpRefused('MCP_PRIVATE_ENVIRONMENT_RECIPE_REQUIRED')
        encoded=json.dumps(values,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
        if hashlib.sha256(encoded).hexdigest()!=self.contract.environment_digest:raise NativeMcpRefused('MCP_ENVIRONMENT_DIGEST_CHANGED')
        return dict(values)

    def _reviewed_environment(self, ref, *, resolve):
        import re

        recipe = self.credential_recipes.get(ref)
        if (ref in self.environment_recipes or not isinstance(recipe,list) or not 1<=len(recipe)<=16
                or any(type(row) is not dict or set(row)!={"env_name","credential_handle"}
                       or type(row["env_name"]) is not str or type(row["credential_handle"]) is not str
                       or not re.fullmatch(r"MCP_[A-Z0-9_]{1,120}",row["env_name"])
                       or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}",row["credential_handle"]) for row in recipe)):
            raise NativeMcpRefused("MCP_PRIVATE_ENVIRONMENT_RECIPE_REQUIRED")
        bindings = {row["env_name"]:row["credential_handle"] for row in recipe}
        if len(bindings)!=len(recipe):
            raise NativeMcpRefused("MCP_PRIVATE_ENVIRONMENT_RECIPE_REQUIRED")
        canonical = json.dumps(bindings,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        if hashlib.sha256(canonical).hexdigest()!=self.contract.environment_digest:
            raise NativeMcpRefused("MCP_ENVIRONMENT_DIGEST_CHANGED")
        if not resolve:
            return bindings
        try:
            from types import SimpleNamespace
            from ..desktop.credential_store import WindowsCredentialStore

            store = WindowsCredentialStore(target_prefix="Zonghe/mcp")
            values = {name:store.resolve(SimpleNamespace(provider_id=handle)) for name,handle in bindings.items()}
            if any("\x00" in value for value in values.values()):
                raise ValueError()
        except Exception:
            raise NativeMcpRefused("MCP_CREDENTIAL_UNAVAILABLE") from None
        sensitive = set()
        for value in values.values():
            sensitive.add(value.encode("utf-8"))
            for ascii_only in (False,True):
                sensitive.add(json.dumps(value,ensure_ascii=ascii_only)[1:-1].encode("utf-8"))
        self._sensitive_values = tuple(sensitive)
        return _extension_child_environment() | values
    def _owner(self):
        if threading.get_ident()!=self.owner:raise NativeMcpRefused('MCP_OWNER_THREAD_REQUIRED')
    def _consume(self,claim):
        if not claim.sendable or claim.receipt_only or not claim.claim_id or claim.claim_id in self.spent:raise NativeMcpRefused('MCP_RECEIPT_NOT_SENDABLE')
        limit = (self.contract.limits.max_exchanges + 1) * (3 if self.review is not None else 1)
        if len(self.spent)>=limit:raise NativeMcpRefused('MCP_CLAIM_LIMIT')
        self.spent.add(claim.claim_id);temporary=self.claim_path.with_suffix('.tmp')
        with temporary.open('wb') as out:out.write(json.dumps(sorted(self.spent)).encode());out.flush();os.fsync(out.fileno())
        temporary.replace(self.claim_path)
    def start(self,action:McpAction):
        self._owner()
        with self.lock:
            if self.disabled or self.closed or self.session_id or not self.enabled_check():raise NativeMcpRefused('MCP_STARTUP_STATE')
            if (self.review is not None and self.contract.transport=="stdio"
                    and not self.formal_stdio_fixture and self.stdio_isolation is None):
                raise NativeMcpRefused("MCP_PRODUCTION_ISOLATION_UNAVAILABLE")
            environment=self._environment()
            admission=self.core.mcp_admission_binding(invocation_id=action.invocation_id)
            self.admission=admission
            plan=self.core.host_mcp_plan(McpPlanRequest(idempotency_key='mcp-plan:'+action.invocation_id,action=action,attempt_id=admission.attempt_id))
            if self._environment()!=environment:raise NativeMcpRefused('MCP_ENVIRONMENT_DIGEST_CHANGED')
            claim=self.core.host_mcp_claim_dispatch(McpClaimDispatchRequest(idempotency_key='mcp-claim:'+action.invocation_id,plan_id=plan.plan_id,attempt_id=admission.attempt_id))
            if not claim.sendable or claim.receipt_only:raise NativeMcpRefused('MCP_RECEIPT_NOT_SENDABLE')
            _remaining(claim.deadline)
            if not self.enabled_check():raise NativeMcpRefused('MCP_DISABLED')
            self._consume(claim)
            self.health, self.health_reason = "STARTING", "MCP_STARTUP_CLAIMED"
            self.start_action=action;self.session_id=claim.session_id;self.attempt_id=admission.attempt_id
            self.claim_id=claim.claim_id;self.generation=claim.enabled_generation
            if self._environment()!=environment:raise NativeMcpRefused('MCP_ENVIRONMENT_DIGEST_CHANGED')
            _remaining(claim.deadline)
            self.transport=self.factory(self.contract)
            try:
                if self.review is not None:
                    environment=self._environment(resolve=True)
                self.process_ref=self.transport.start(claim,environment=environment)
                return self.core.host_mcp_started(McpStartedRequest(idempotency_key='mcp-started:'+action.invocation_id,claim_id=claim.claim_id,process_ref=self.process_ref))
            except BaseException:
                try:
                    self.close()
                except Exception:
                    self._sensitive_values = ()
                raise
    def _import(self,source,stream,body,*,offset=0,observed=None,sha=None,complete=True):
        observed=len(body) if observed is None else observed
        identifier='mcp-raw:'+hashlib.sha256((source+':'+stream+':'+str(offset)).encode()).hexdigest()
        if self.review is not None and body and self._capture_refused(stream, body):
            self.health, self.health_reason = "DEGRADED", "MCP_SECRET_BOUNDARY"
            self.review_deadline = None
            self.raw_lost = True
            complete = False
            if self.transport is not None:
                self.transport.signal("capture_lost")
        else:
            try:self.raw.save(identifier,stream,body,complete)
            except NativeMcpRefused as exc:
                if exc.code not in ('RAW_LIMIT','RAW_STORAGE_CHANGED'):raise
                self.raw_lost=True;complete=False
        receipt=self.core.host_mcp_import_raw(McpImportRawRequest(idempotency_key='import:'+identifier,session_id=self.session_id,
            source_claim_id=source,stream=stream,artifact_id=identifier,start_offset=offset,observed_size=observed,
            observed_sha256=sha or hashlib.sha256(body).hexdigest(),capture_complete=complete))
        if receipt.halted:self.transport.signal('capture_lost')
        return identifier

    def _capture_refused(self, stream, body):
        if any(value in body for value in self._sensitive_values):
            return True
        try:
            text = body.decode("utf-8")
        except UnicodeError:
            return True
        if stream == "stderr":
            return True
        if _SNAPSHOT_SECRET.search(text):
            return True
        if stream in ("request", "stdin", "stdout", "http_request", "http_body"):
            try:
                if stream == "http_body" and any(line.startswith("data:") for line in text.splitlines()):
                    frames = ["\n".join(line[5:].lstrip(" ") for line in event.splitlines() if line.startswith("data:"))
                              for event in text.replace("\r\n", "\n").split("\n\n")]
                elif stream == "stdout":
                    frames = text.splitlines()
                else:
                    frames = [text]
                for frame in frames:
                    if not frame.strip():
                        continue
                    decoded = json.dumps(json.loads(frame), ensure_ascii=False)
                    if _SNAPSHOT_SECRET.search(decoded) or any(value in decoded.encode("utf-8")
                                                            for value in self._sensitive_values):
                        return True
            except (ValueError, RecursionError):
                # Uninspectable output cannot be retained for a credential-bearing producer.
                return bool(self._sensitive_values) or stream == "stdout"
        return False

    def flush_stdio(self,*,final=False):
        self._owner()
        buffers,observed,eof,lost=self.transport.snapshot()
        for number,stream in enumerate(('stdout','stderr')):
            offset=self.raw_offset[stream];body=buffers[number][offset:];count=observed[number]-offset
            if self.review is not None and not count and not final:
                continue
            if self.review is not None and stream=="stdout" and not final:
                boundary = body.rfind(b"\n") + 1
                if boundary < len(body) or count != len(body):
                    body = body[:boundary]
                    count = len(body)
                    if not count:
                        continue
            if count or not self.raw_ids[stream]:
                if count!=len(body):
                    # Retained prefix is independent proof; missing tail remains host-attested.
                    if body:
                        identifier=self._import(self.claim_id,stream,body,offset=offset);self.raw_ids[stream].append(identifier);offset+=len(body)
                    if not final:
                        self.raw_offset[stream]=offset
                        continue
                    identifier=self._import(self.claim_id,stream,b'',offset=offset,observed=observed[number]-offset,
                        sha=self.transport.tail_hash(number),complete=False)
                else:identifier=self._import(self.claim_id,stream,body,offset=offset)
                self.raw_ids[stream].append(identifier);self.raw_offset[stream]+=count
        return observed,eof,lost
    def exchange(self,action:McpAction,**wire_fields):
        self._owner()
        with self.lock:
            if self.closed or self.disabled or not self.session_id or not self.enabled_check():raise NativeMcpRefused('MCP_STARTUP_REQUIRED')
            data=dict(session_id=self.session_id,**wire_fields)
            planned=self.core.host_mcp_exchange_plan(McpExchangePlanRequest(idempotency_key='mcp-exchange:'+action.invocation_id+':'+str(wire_fields.get('method')),action=action,**data))
            claim=self.core.host_mcp_claim_exchange(McpClaimExchangeRequest(idempotency_key='mcp-send:'+planned.exchange_id,exchange_id=planned.exchange_id))
            if not claim.sendable or claim.receipt_only:raise NativeMcpRefused('MCP_RECEIPT_NOT_SENDABLE')
            _remaining(claim.deadline)
            if not self.enabled_check():raise NativeMcpRefused('MCP_DISABLED')
            if self.review is not None and self._capture_refused("request", bytes.fromhex(claim.request_hex)):
                raise NativeMcpRefused("MCP_SECRET_BOUNDARY")
            self._consume(claim)
            # A request is in flight from the moment its claim is consumed until Core has
            # accepted its result. This is the ONLY set a cancel may name: an exchange Core
            # already settled is not in flight, and cancelling it would be a fabricated fact.
            # The rpc id is Core's own (`native_mcp.py:816` gives a request exchange its own
            # id), never the opaque exchange ref and never anything the caller supplied.
            kind=wire_fields.get('message_kind')
            if kind=='request':self.inflight[planned.exchange_id]=planned.exchange_id
            # The producer is the one place that knows which exchange is on the wire. Publishing
            # that fact is what lets the Host DEFER a nested GET/DELETE/respond instead of
            # corrupting the blocked transfer: the original exchange still owns the transport.
            # A cancel legitimately nests here (the outer POST is still unanswered), so the
            # marker is saved and restored rather than simply cleared: after the cancel returns,
            # the ORIGINAL exchange is still the one on the wire.
            outer_wire=self._wire_exchange
            self._wire_exchange=planned.exchange_id
            # **A cancel must not share the connection of the transfer it is cancelling.**
            # The original transfer is blocked inside `ExactMcpHttp._transfer`, which owns
            # `self.connection`; re-entering it would overwrite that connection, its
            # `last_transfer` and its `request_complete` under the running worker. The cancel
            # therefore gets its own transport instance, built by the same reviewed factory
            # from the same contract -- same endpoint, same headers, same limits, no second
            # policy.
            transport=self.transport
            if wire_fields.get('method')=='notifications/cancelled':
                transport=self._cancel_transport()
            try:
                transfer_failed=False
                if self.contract.transport=='streamable_http':
                    try:
                        # Only a genuine request is worth pumping for: a notification is answered
                        # with a bare 202 and holding the owner inside a worker wait for it would
                        # be waiting on a send that is already bounded by its own deadline.
                        pump=self._pump if kind=='request' else None
                        transfer=transport.exchange(claim,operation=wire_fields['operation'],pump=pump)
                    except (NativeMcpRefused,OSError,http.client.HTTPException):
                        # Keep original observed prefix/size/hash; the consumed grant stays unknown.
                        transfer=transport.last_transfer;transfer_failed=True
                else:transfer=transport.exchange(claim)
                request_stream='stdin' if self.contract.transport=='stdio' else 'http_request'
                sent=self.contract.transport=='stdio' or transport.request_complete
                request_id=self._import(claim.claim_id,request_stream,bytes.fromhex(claim.request_hex) if sent else b'',complete=sent)
                header_id=None
                if self.contract.transport=='stdio':
                    self.flush_stdio();ids=list(self.raw_ids['stdout'])
                else:
                    header_id=self._import(claim.claim_id,'http_headers',transfer.headers,complete=transfer.status is not None)
                    ids=[self._import(claim.claim_id,'http_body',transfer.body,observed=transfer.observed_size,
                        sha=transfer.observed_sha256,complete=not transfer_failed and transfer.eof and transfer.observed_size==len(transfer.body))]
                result=self.core.host_mcp_exchange_result(McpExchangeResultRequest(idempotency_key='mcp-result:'+planned.exchange_id,
                    exchange_id=planned.exchange_id,request_artifact_id=request_id,header_artifact_id=header_id,body_artifact_ids=ids,
                    status=transfer.status,actual_endpoint=transfer.endpoint,transfer_eof=transfer.eof))
            finally:
                # Whatever Core answered, this exchange is no longer cancellable here: it is
                # either settled or Core refused the result, and in both cases a later cancel
                # would be claiming an in-flight request that no longer exists.
                self.inflight.pop(planned.exchange_id,None)
                self._wire_exchange=outer_wire
            if result.invocation_id:self.completions[result.invocation_id]=result
            self.protocol_state=result.protocol_state or self.protocol_state
            if result.protocol_state=='READY':self.protocol_ready=True
            self._observe_protocol_health(result, wire_fields.get("method"))
            # Core publishes the answer it derived for every server-initiated request it saw.
            # Remembering it is what lets a later `respond` echo the derivation back instead
            # of inventing one; Core re-derives and compares, so this is not a trust anchor.
            for record in (result.server_requests or ()):
                ref=record.get('server_request_ref');reply=record.get('response')
                if isinstance(ref,str) and isinstance(reply,dict):
                    self.server_replies[ref]=dict(method=record.get('method'),reply=reply)
            # Preserve the actual transfer and Core's settlement before surfacing a
            # control failure: the effect may already have happened, so the records above are
            # written first. Then attribute THIS exchange's pump failure to THIS exchange --
            # `take_pump_error` consumes it, so a later exchange cannot inherit it, and no
            # exception body is ever published.
            pump_error=transport.take_pump_error() if hasattr(transport,'take_pump_error') else getattr(transport,'pump_error',None)
            if pump_error is not None:raise NativeMcpRefused('MCP_CONTROL_PUMP_FAILED') from pump_error
            return result
    def _cancel_transport(self):
        """A fresh transport for one cancel notification, from the same reviewed factory.

        The original transfer owns `self.connection` while it is blocked on the network, so a
        cancel that shared it would overwrite the connection, `last_transfer` and
        `request_complete` of the transfer it is cancelling. A separate instance is the same
        contract, the same endpoint and the same limits -- it is not a second policy.

        This is the ONLY operation that gets a second transport during an in-flight exchange.
        `get_events`, `delete_session` and `respond` are deferred instead (see
        `NativeMcpOperationDispatcher` and the Host pump): they carry no such emergency, and a
        second connection for them would be a second wire surface built only so that something
        could run while the first one is busy.
        """
        return self.factory(self.contract)
    def poll(self):
        self._owner()
        if self.closed or not self.transport:return None
        if self.review_deadline is not None and time.monotonic() >= self.review_deadline:
            self.review_deadline = None
            self.health, self.health_reason = "EXPIRED", "MCP_LIVE_DESCRIPTOR_EXPIRED"
            return self.close()
        if self.contract.transport=='stdio':
            observed,eof,lost=self.flush_stdio()
            receipt=self.core.host_mcp_alive(McpAliveRequest(idempotency_key='alive:'+self.session_id+':'+str(sum(observed)),
                session_id=self.session_id,attempt_id=self.attempt_id,observed_stdout_bytes=observed[0],observed_stderr_bytes=observed[1]))
            if receipt.halted:self.transport.signal('capture_lost')
            if self.transport.tree._process.poll() is not None:return self.close()
            return receipt
    def initialize(self):
        self._owner()
        capabilities={'roots':{'listChanged':False}} if self.contract.enable_roots else {}
        operation='stdio_rpc' if self.contract.transport=='stdio' else 'post_rpc'
        result=self.exchange(self.start_action,operation=operation,message_kind='request',method='initialize',
            params=dict(protocolVersion='2025-03-26',capabilities=capabilities,clientInfo=dict(name='VeritasNative',version='1')))
        if result.protocol_state!='INITIALIZE_REPLIED':raise NativeMcpRefused('MCP_INITIALIZE_UNKNOWN')
        if self.contract.transport=='stdio':
            result=self.exchange(self.start_action,operation='stdio_rpc',message_kind='notification',method='notifications/initialized')
        self.protocol_ready=result.protocol_state=='READY'
        # HTTP initialized notification is a different network operation and requires its own grant.
        return result
    def _pump(self):
        """Owner-thread control tick while a transfer is blocked on the network.

        This is deliberately NOT a second dispatcher and NOT a Core call site: it forwards to
        the trusted Host callback that installed it, and that callback is responsible for
        doing at most one bounded unit of already-authorized work (performing a queued cancel,
        or applying a decided approval). Everything it does still travels the ordinary Broker
        and Core path on this same owner thread; the pump only decides *when*.

        **Not reentrant.** The pump performs a cancel, and a cancel is itself an exchange. If
        the cancel's own transfer pumped again, one queued cancel could nest arbitrarily deep.
        The reentrancy guard is per-producer and held only for the duration of one tick.
        """
        pump=self.control_pump
        if pump is None or self._pumping:return
        self._pumping=True
        try:pump()
        finally:self._pumping=False
    def pump_snapshot(self):
        """Diagnostics only: what the pump did or failed to do. Never authority."""
        transport=self.transport
        return dict(installed=self.control_pump is not None,
            error=None if transport is None or getattr(transport,'pump_error',None) is None
            else type(transport.pump_error).__name__,
            in_flight=tuple(sorted(self.inflight)),
            server_requests=tuple(sorted(self.server_replies)))
    def server_request_refs(self):
        """Core-issued refs of server requests this producer observed and has not answered.

        A ref is a handle, not an answer: a consumer may name one, and Core derives and
        validates the reply. Publishing the ref is what makes `respond` reachable at all --
        an operation whose only legal argument is a ref nobody can see is unreachable, and
        an unreachable positive path is not a qualified positive path.
        """
        return tuple(sorted(ref for ref in self.server_replies if ref not in self.answered_server_requests))
    def signal_cancel(self):
        # Called from input/timer: original handle signal only, never Core or claims.
        transport=self.transport
        if transport is not None:transport.signal('cancelled')
    def disable(self):
        self._owner()
        with self.lock:
            if self.disabled:return self.close()
            self.disabled=True
            self.health, self.health_reason = "OFF", "MCP_DISABLED"
            error=None
            try:
                if self.generation is not None:
                    receipt=self.core.host_mcp_revoke(McpRevokeRequest(idempotency_key='revoke:'+self.session_id,extension_id=self.contract.extension_id,
                        resource_id=self.contract.resource_id,expected_enabled_generation=self.generation))
                    self.generation=receipt.enabled_generation
            except Exception as exc:error=exc
            finally:
                # Lost revoke ACK cannot leave an original owned transport running.
                self.signal_cancel()
            try:result=self.close()
            except Exception:
                if error is not None:raise error
                raise
            if error is not None:raise error
            return result
    def close(self):
        self._owner()
        with self.lock:
            if self.closed:return self.completions.get(getattr(self.start_action,'invocation_id',''))
            self.closed=True
            if not self.disabled and self.health != "EXPIRED":
                self.health, self.health_reason = "CLOSED", "MCP_LOCAL_TRANSPORT_CLOSED"
            if self.transport is None:return None
            exit_code=self.transport.close()
            if self.contract.transport=='stdio':
                observed,eof,lost=self.flush_stdio(final=True);reclaimed=self.transport.tree.reclaimed_known
                reason=self.transport.reason or ('normal_exit' if exit_code is not None and all(eof) and not lost else 'capture_lost')
            else:eof=(True,True);reclaimed=True;reason='connection_closed'
            if self.raw_lost:reason='capture_lost'
            self._sensitive_values = ()
            result=self.core.host_mcp_terminal(McpTerminalRequest(idempotency_key='terminal:'+self.session_id,session_id=self.session_id,
                attempt_id=self.attempt_id,process_ref=self.process_ref,stdout_eof=eof[0],stderr_eof=eof[1],exit_code=exit_code,
                stop_reason=reason,reclaimed=reclaimed))
            if result.invocation_id:self.completions[result.invocation_id]=result
            return result


class NativeMcpAdapter:
    """Broker adapter for one reviewed action; startup is separate from read/tool dispatch."""
    def __init__(self,contract,*,tool_id,enabled):
        self.contract=contract;self.tool_id=tool_id;self.enabled=enabled;self.producer=None
        self.bindings={};self.closures={};self.closed=False;self.is_native_mcp=True;self.attempts={}
    def bind(self,producer):
        if self.producer is not None and self.producer is not producer:raise NativeMcpRefused('MCP_ADAPTER_ALREADY_BOUND')
        self.producer=producer
    def rebind_reclaimed(self, previous, replacement):
        if self.producer is not previous or not previous.closed or replacement.contract != self.contract:
            raise NativeMcpRefused("MCP_ADAPTER_REBIND_REFUSED")
        self.producer = replacement
    def contract_effect_class(self):
        """The effect class a Host operation on this contract carries.

        Every HTTP operation is a network command with an external effect that may or may not
        have happened, which is exactly what NON_IDEMPOTENT_COMMAND means. It is NOT read from
        the caller: the reviewed contract and Core's own admission already fixed the class for
        the startup action, and an operation that reused it must not be able to soften it.
        """
        from .effect_class import EffectClass
        return EffectClass.NON_IDEMPOTENT_COMMAND
    def dispatch_budget_bounds(self,args):
        startup=self.tool_id==self.contract.startup_action and 'session_id' not in args
        http=self.contract.transport=='streamable_http'
        return ResourceBounds(requests=1 if http else 0,tool_calls=1,tokens=0,
            output_bytes=self.contract.limits.max_raw_bytes if startup or http else 0,
            wall_seconds=self.contract.limits.max_lifetime_s if startup else self.contract.limits.max_exchange_s)
    def prepare_dispatch(self,*,attempt,invocation_id,authority_epoch,core,log=None):
        if self.closed or not self.enabled() or self.producer is None:raise NativeMcpRefused('MCP_DISABLED_OR_UNBOUND')
        bound=core.tool_budget_binding(invocation_id)
        self.bindings[attempt.attempt_id]=McpAction(invocation_id=invocation_id,reservation_id=bound['reservation_id'],
            action=attempt.proposal.tool_id,args_digest=attempt.proposal.args_digest,binding_digest=attempt.identity.body_digest(),
            effect_class=attempt.effect_class.value,actual_args=bound['actual_args'])
        self.attempts[invocation_id]=(attempt,log,authority_epoch)
        if self.tool_id!=self.contract.startup_action and (not self.producer.session_id or self.producer.closed
            or self.producer.disabled or not self.producer.review_available()):raise NativeMcpRefused('MCP_STARTUP_REQUIRED')
    def lifecycle_pending(self,invocation_id):
        return self.producer is not None and self.producer.start_action is not None and self.producer.start_action.invocation_id==invocation_id and not self.producer.closed
    def lifecycle_settlement(self,invocation_id):
        if invocation_id in self.closures:return self.closures[invocation_id]
        if self.lifecycle_pending(invocation_id):return LifecycleSettlement(False,None,'MCP_LIFETIME_RUNNING')
        result=self.producer.completions.get(invocation_id) if self.producer is not None else None
        if result is None:return LifecycleSettlement(False,None,'MCP_COMPLETION_UNKNOWN')
        known=result.state=='KNOWN' and result.effect_closed
        actual=ResourceBounds(requests=1 if self.contract.transport=='streamable_http' else 0,tool_calls=1,tokens=0,
            output_bytes=result.output_bytes_floor,wall_seconds=result.wall_seconds_floor) if known else None
        usage=self.producer.core.settle_tool_usage(invocation_id,actual=actual,source='native_mcp_boundary')
        closure=LifecycleSettlement(bool(known and usage is not None and usage.outcome_certainty=='known'),result,
            'MCP_REMOTE_GOAL_UNPROVEN' if known else 'MCP_OUTCOME_UNKNOWN')
        self.closures[invocation_id]=closure;return closure
    def owned_lifetime_attempts(self):
        producer=self.producer
        if (self.closed or not self.enabled() or producer is None or producer.closed or producer.disabled
            or producer.transport is None or producer.start_action is None or not producer.claim_id or not producer.session_id
            or producer.start_action.invocation_id not in getattr(producer.core,'_mcp_running',())):return ()
        admission=producer.admission
        if (admission is None or getattr(producer.core,'owner_epoch',None)!=getattr(admission,'owner_epoch',None)
            or getattr(producer.core,'holder',None)!=getattr(admission,'holder',None)
            or getattr(producer.core,'_run_id',None)!=getattr(admission,'run_id',None)
            or threading.get_ident()!=producer.owner):return ()
        if producer.contract.transport=='stdio':
            tree=producer.transport.tree
            if tree._process is None or tree.reclaimed_known:return ()
        # HTTP has an original local client identity; it is not an OS process or tree receipt.
        elif getattr(producer.transport,'closed',True):return ()
        return tuple(attempt.attempt_id for invocation,(attempt,_,_) in self.attempts.items()
            if invocation==producer.start_action.invocation_id and attempt.state.value=='STARTED' and self.lifecycle_pending(invocation))
    def finalize_lifetime(self):
        producer=self.producer
        if producer is None or producer.start_action is None:return
        invocation=producer.start_action.invocation_id;bound=self.attempts.get(invocation)
        if bound is None or self.lifecycle_pending(invocation):return
        from .action import ActionObservation,LifecycleState,OutcomeVerdict
        from .log import Actor,AttemptRef
        from ..abi import RuntimeEventKind
        attempt,log,epoch=bound
        if attempt.state is not LifecycleState.STARTED:return
        closure=self.lifecycle_settlement(invocation)
        body=json.dumps(dict(session_id=producer.session_id,state=closure.result.state if closure.result else 'UNKNOWN',remote_goal_state='UNPROVEN'))
        exited=getattr(getattr(producer.transport,'tree',None),'_process',None)
        verdict=OutcomeVerdict.FAILED if exited is not None and exited.poll()!=0 else OutcomeVerdict.SUCCEEDED
        observation=ActionObservation(attempt_id=attempt.attempt_id,verdict=verdict,
            payload=body,payload_digest=hashlib.sha256(body.encode()).hexdigest(),effect_receipt='mcp-terminal:'+producer.session_id)
        if closure.known:attempt.settle_known(observation)
        else:attempt.settle_unknown(observation)
        phase=attempt.state.value;attempt.observe()
        if log is not None:log.append(actor=Actor.CORE,kind=RuntimeEventKind.SETTLEMENT_RECORDED,authority_epoch=epoch,wall_time=time.time(),
            detail=body,attempt=AttemptRef(attempt_id=attempt.attempt_id,invocation_id=invocation,tool_id=attempt.proposal.tool_id,
                effect_class=attempt.effect_class.value,args_digest=attempt.proposal.args_digest,phase=phase,
                attempt_number=attempt.attempt_number,payload_digest=observation.payload_digest,effect_receipt=observation.effect_receipt))
    def invoke(self,invocation):
        if self.closed or not self.enabled() or self.producer is None:raise NativeMcpRefused('MCP_DISABLED_OR_UNBOUND')
        action=self.bindings.get(invocation.attempt_id)
        if action is None or action.actual_args!=dict(invocation.args):raise NativeMcpRefused('MCP_ORIGINAL_INVOCATION_REQUIRED')
        if self.tool_id==self.contract.startup_action:
            if 'session_id' not in action.actual_args:
                self.producer.start(action);result=self.producer.initialize()
            else:
                wire={k:v for k,v in action.actual_args.items() if k not in ('extension_id','resource_id')}
                session=wire.pop('session_id')
                if session!=self.producer.session_id:raise NativeMcpRefused('MCP_SESSION_BINDING_CHANGED')
                result=self.producer.exchange(action,**wire)
        else:
            reviewed=next((t for t in self.contract.reviewed_tools if t.action==self.tool_id),None)
            if reviewed is None:raise NativeMcpRefused('MCP_REVIEWED_TOOL_REQUIRED')
            result=self.producer.exchange(action,operation='stdio_rpc' if self.contract.transport=='stdio' else 'post_rpc',
                message_kind='request',method='tools/call',params=dict(name=reviewed.name,arguments=action.actual_args))
        if self.producer.review is not None and self.tool_id==self.contract.startup_action:
            body=dict(state=result.state,protocol_state=result.protocol_state)
        else:
            body=result.rpc_response if result.rpc_response is not None else self.producer.core.mcp_public_receipt(result)
        text=json.dumps(body,ensure_ascii=False,sort_keys=True);encoded=text.encode()
        if len(encoded)>self.contract.limits.max_frame_bytes:text=encoded[:self.contract.limits.max_frame_bytes].decode('utf-8',errors='ignore')
        known=result.state=='KNOWN' and result.effect_closed or self.lifecycle_pending(action.invocation_id)
        return ToolOutcome(attempt_id=invocation.attempt_id,payload=text,payload_digest=hashlib.sha256(text.encode()).hexdigest(),
            failed=isinstance(result.rpc_response,dict) and 'error' in result.rpc_response,
            outcome_unknown=not known,effect_receipt='mcp:'+str(result.completion_nonce or result.exchange_id or result.session_id),
            capture_complete=len(encoded)<=self.contract.limits.max_frame_bytes,output_bytes=result.output_bytes_floor,
            output_digest=hashlib.sha256(text.encode()).hexdigest())
    def operation_in_flight(self):
        """True while THIS adapter's producer has an exchange on the wire.

        A nested operation issued in that window cannot run on the producer's own transport
        without overwriting the connection, `last_transfer` and `request_complete` of the
        exchange that is still blocked -- the `NoneType.close` corruption measured in the
        real-consumer RED. The Host operation surface uses this to DEFER (cancel excepted,
        which has its own transport) instead of racing the outer exchange. Read-only.
        """
        producer=self.producer
        return bool(producer is not None and getattr(producer,'_wire_exchange',None) is not None)

    def cancel(self):
        if self.producer:self.producer.signal_cancel()
    def close(self):
        self.closed=True
        if self.producer:return self.producer.close()


class McpOperationRefused(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)


class NativeMcpOperationDispatcher:
    """One finite Host MCP operation per durable record, through the Broker and Core.

    Lives inside this audited module rather than beside it on purpose: Core's frozen
    `RUNTIME_REQUIRED_SOURCES` list is the set of Runtime modules a peer will accept, and a new
    top-level module is not on it. Adding one there would mean editing a frozen Core ABI list
    to permit a Runtime file, which is a contract change nobody authorized. Keeping the Host
    operation surface inside the already-audited MCP module is the same capability with no
    contract change at all.

    The six operations a caller may ask for are Core's own: `get_events`, `delete_session`,
    `respond`, `cancel`, `enable`, `disable`. Each is an ordinary effect with an ordinary
    budget, authorized and settled by Core like any other action -- never a second executor,
    never a Core call from a thread that is not the owner.

    What this cannot do: it cannot start a session (the reviewed startup action owns that),
    cannot call a tool (a reviewed tool action owns that), and cannot name a URL, header, body,
    argv or environment -- all of that comes from the frozen contract and the Core claim.
    `respond` carries a Core-issued ref and Core derives the reply, so the answer is never
    supplied here.
    """

    MAX_CHECKPOINT_BYTES=1<<20
    #: The closed public surface. Anything else is refused before it can become an action.
    OPERATIONS=('get_events','delete_session','respond','cancel','enable','disable')
    #: Which operation carries which Core-issued ref, keyed by the PUBLIC payload field name.
    #: The public surface is camelCase (`serverRequestRef`/`exchangeRef`, the same names the
    #: desktop contract and the CLI send); the Core wire fields they map onto are snake_case
    #: and are produced later, in `_plan_request`. Keeping the two spellings apart here is the
    #: difference between "the ref is required" and "every ref is a mismatch".
    REF_FIELD={'respond':'serverRequestRef','cancel':'exchangeRef'}

    def __init__(self,session):
        session._require_owner_thread()
        if getattr(session.core,'protocol',None)!='ZR-ABI/0.5':raise McpOperationRefused('MCP_OPERATION_UNAVAILABLE')
        self.session=session
        self.root=Path(session.run_home)/'native-mcp-operations'
        self.root.mkdir(parents=True,exist_ok=True)

    def _path(self,request_id):
        if type(request_id) is not str or not 1<=len(request_id)<=128:raise McpOperationRefused('MCP_REQUEST_INVALID')
        return self.root/(hashlib.sha256(request_id.encode()).hexdigest()+'.json')

    def _persist(self,state):
        data=json.dumps(state,ensure_ascii=False,allow_nan=False,sort_keys=True).encode('utf-8')
        if len(data)>self.MAX_CHECKPOINT_BYTES:raise McpOperationRefused('MCP_CHECKPOINT_LIMIT')
        target=self._path(state['request_id']);temporary=target.with_suffix('.tmp')
        with temporary.open('wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
        temporary.replace(target)

    def _prepare(self,request_id,payload):
        """Validate the public payload, then bind it to this run's identity.

        The record is keyed by request id and carries the run/epoch/generation binding, so a
        replay after a restart either matches exactly or is stale -- it is never silently
        re-driven under a new authority.
        """
        core=self.session.core
        binding=dict(run_id=self.session.run_id,revision=core.authority_revision,
            owner_epoch=core.owner_epoch,generation=core.engine_generation)
        path=self._path(request_id)
        if path.exists():
            if path.stat().st_size>self.MAX_CHECKPOINT_BYTES:raise McpOperationRefused('MCP_CHECKPOINT_LIMIT')
            state=json.loads(path.read_bytes())
            if state['binding']!=binding or state['payload']!=payload:raise McpOperationRefused('MCP_BINDING_STALE')
            return state
        self._validate_payload(payload)
        state=dict(request_id=request_id,payload=payload,binding=binding,state='PREPARED',reason=None)
        self._persist(state)
        return state

    def _validate_payload(self,payload):
        if type(payload) is not dict:raise McpOperationRefused('MCP_PAYLOAD_INVALID')
        if set(payload)-{'taskId','extensionId','resourceId','operation','serverRequestRef','exchangeRef'}:
            raise McpOperationRefused('MCP_FIELD_NOT_REVIEWED')
        for field in ('taskId','extensionId','resourceId'):
            value=payload.get(field)
            if type(value) is not str or not 1<=len(value)<=256 or not value.strip():raise McpOperationRefused('MCP_IDENTITY_REQUIRED')
        operation=payload.get('operation')
        if operation not in self.OPERATIONS:raise McpOperationRefused('MCP_OPERATION_UNSUPPORTED')
        ref_field=self.REF_FIELD.get(operation)
        if ref_field is None:
            if 'serverRequestRef' in payload or 'exchangeRef' in payload:raise McpOperationRefused('MCP_OPERATION_REF_NOT_REQUIRED')
        else:
            supplied='serverRequestRef' if 'serverRequestRef' in payload else 'exchangeRef'
            if supplied!=ref_field:raise McpOperationRefused('MCP_OPERATION_REF_MISMATCH')
            value=payload[ref_field]
            if type(value) is not str or not 1<=len(value)<=256 or not value.strip():raise McpOperationRefused('MCP_OPERATION_REF_REQUIRED')

    def _contract_for(self,payload):
        """The reviewed contract this operation is about, found by extension/resource."""
        contracts=tuple(getattr(self.session.extension_tools,'native_mcp_contracts',()) or ())
        selected=[c for c in contracts
            if c.extension_id==payload['extensionId'] and c.resource_id==payload['resourceId']]
        if len(selected)!=1:raise McpOperationRefused('MCP_RESOURCE_NOT_REVIEWED')
        contract=selected[0]
        if contract.transport!='streamable_http':
            # Only the HTTP transport has these operations; a stdio session's equivalent is
            # its own lifetime, which the startup action already owns.
            raise McpOperationRefused('MCP_TRANSPORT_OPERATION_UNSUPPORTED')
        return contract

    def _adapter_for(self,contract):
        adapters=dict(getattr(self.session.extension_tools,'internal_mcp_adapters',{}) or {})
        adapter=adapters.get(contract.startup_action)
        if adapter is None or getattr(adapter,'producer',None) is None:raise McpOperationRefused('MCP_STARTUP_REQUIRED')
        return adapter

    def _plan_request(self,payload,producer):
        """The exact Core exchange plan this operation maps onto.

        The shapes are Core's, not ours: an empty HTTP operation may not carry a method, a
        response must bind a Core server-request ref and carry exactly one of result/error,
        and a cancel must name the original claimed exchange. Getting this wrong is a Core
        refusal, which is the correct outcome -- the Host does not get to invent a shape.

        Core's `McpExchangePlanRequest` is `extra='forbid'`, and `NativeMcpService.admission`
        re-validates the operation's args against it after stripping the resource keys. So the
        wire fields returned here are exactly that model's fields and nothing else -- the
        public payload's `taskId` is a routing fact, not a wire field, and including it would
        be a Core refusal rather than a warning.

        **The two ref-carrying operations carry content too, and it is Core's content.**
        A `response` is not just a ref: Core requires exactly one of `result`/`error`, and it
        re-derives the answer itself and compares (`MCP_SERVER_RESPONSE_NOT_CORE_DERIVED`).
        A `notifications/cancelled` is not just a ref either: Core requires `params` to be
        exactly `{"requestId": <the original rpc id it put on the wire>}`
        (`MCP_CANCEL_ORIGINAL_EXACT_PLAN_REQUIRED`). Both are therefore copied from what Core
        itself already published or recorded -- never from the caller, and never invented
        here. A caller still cannot express a result, an error or a params object at all: the
        public payload has no field for them, so this is the Host echoing Core, not a wire
        injection surface.
        """
        operation=payload['operation'];session_id=producer.session_id
        if not session_id:raise McpOperationRefused('MCP_SESSION_REQUIRED')
        if operation=='respond':
            ref=payload['serverRequestRef']
            # A ref this Host already answered is refused HERE. Core would refuse it too
            # (`MCP_SERVER_REQUEST_ALREADY_RESPONDED`), but only AFTER a fresh Exact approval
            # was asked for and granted -- and burning a human decision on a question whose
            # answer is already known to be "no" is a cost the caller should not pay. The
            # duplicate cannot disclose anything: it never becomes an action.
            if ref in producer.answered_server_requests:
                raise McpOperationRefused('MCP_SERVER_REQUEST_ALREADY_RESPONDED')
            observed=producer.server_replies.get(ref)
            if not isinstance(observed,dict):raise McpOperationRefused('MCP_SERVER_REQUEST_NOT_OBSERVED')
            derived=observed.get('reply')
            if not isinstance(derived,dict):raise McpOperationRefused('MCP_SERVER_REQUEST_NOT_OBSERVED')
            # Core's own derivation, verbatim: exactly one of result/error, nothing else.
            if ('result' in derived)==('error' in derived):raise McpOperationRefused('MCP_SERVER_REQUEST_NOT_OBSERVED')
            return dict(session_id=session_id,operation='post_rpc',message_kind='response',
                server_request_ref=ref,**{k:derived[k] for k in ('result','error') if k in derived})
        if operation=='cancel':
            ref=payload['exchangeRef']
            # Only a request this Host actually sent and still considers in flight may be
            # cancelled, and the rpc id must be the one Core recorded for it. An unknown,
            # already-settled or foreign exchange ref is refused HERE, before it can become a
            # Core action -- the Host does not get to ask Core to cancel something it never
            # sent, and it cannot name an rpc id by any other route.
            rpc_id=producer.inflight.get(ref)
            if rpc_id is None:raise McpOperationRefused('MCP_CANCEL_NOT_IN_FLIGHT')
            return dict(session_id=session_id,operation='post_rpc',message_kind='notification',
                method='notifications/cancelled',cancel_exchange_ref=ref,
                params=dict(requestId=rpc_id))
        if operation=='get_events':
            return dict(session_id=session_id,operation='get_events',message_kind='none')
        if operation=='delete_session':
            return dict(session_id=session_id,operation='delete_session',message_kind='none')
        raise McpOperationRefused('MCP_OPERATION_UNSUPPORTED')

    def _operation_args(self,payload,contract,producer):
        """The reviewed action's args: the two resource keys plus Core's wire fields.

        Core's admission for a startup-shaped action requires exactly `extension_id` and
        `resource_id` to identify the resource, and everything else to be a valid
        `McpExchangePlanRequest` field. That is the whole shape.
        """
        wire=self._plan_request(payload,producer)
        args=dict(extension_id=contract.extension_id,resource_id=contract.resource_id)
        args.update(wire)
        return args

    def run(self,request_id,payload):
        state=self._prepare(request_id,payload)
        # A terminal state is terminal: re-driving it would fabricate a second attempt. But
        # WAITING_FOR_APPROVAL is NOT terminal -- it is "the grant was asked for and not yet
        # decided", so the same request is re-driven once the decision is in. The retry is
        # bounded by the caller (the Backend's attempt counter), never by this method.
        if state['state'] in {'APPLIED','REFUSED','UNKNOWN'}:return state
        session=self.session;core=session.core
        contract=self._contract_for(payload)
        adapter=self._adapter_for(contract)
        producer=adapter.producer
        operation=payload['operation']
        if operation=='enable':return self._control(request_id,state,contract,producer,enabled=True)
        if operation=='disable':return self._control(request_id,state,contract,producer,enabled=False)
        # **Deferral is decided HERE, before any Core call.** While the producer has an exchange
        # on the wire, a nested GET/DELETE/respond would be sent through a transport whose
        # connection, last_transfer and request_complete belong to the blocked exchange. Rather
        # than corrupt it (or build a second HTTP surface just for this), the operation keeps its
        # durable record, its request id and its approval association, and waits for the owner
        # to return to the ordinary dispatcher. A cancel is exempt: it has its own transport.
        if operation!='cancel' and getattr(adapter,'operation_in_flight',lambda:False)():
            state.update(state='DEFERRED',reason='MCP_EXCHANGE_IN_FLIGHT');self._persist(state);return state
        # A wire operation needs a live session Core has actually initialized. Asking Core for
        # an exchange plan on a session that never completed its handshake is a refusal there,
        # and checking it here first gives the caller the honest reason.
        if not producer.session_id or producer.disabled or producer.closed:
            state.update(state='REFUSED',reason='MCP_SESSION_NOT_LIVE');self._persist(state);return state
        # **An expire may only run once the server-allocated session id is KNOWN.** `session_id`
        # above is Core's claim binding, set by `start()` BEFORE the initialize handshake; an
        # expire that ran on it alone raced the startup exchange (R55): the DELETE left for a
        # session Core never recorded, and the raced initialize died as MCP_INITIALIZE_UNKNOWN
        # with the row stuck STARTING. The owner-thread queue already supplies the wait -- an
        # operation runs only after the run job that owns the handshake has returned -- so the
        # confirmation here is an explicit bounded state check, not a sleep: `protocol_ready`
        # is the same fact every non-startup dispatch already requires
        # (`NativeMcpAdapter.prepare_dispatch`), and Core records the session id at
        # INITIALIZE_REPLIED, strictly before it. If the handshake never completes, the bound
        # is the refusal itself -- no unbounded blocking, no grant asked, nothing sent.
        if operation=='delete_session' and not producer.protocol_ready:
            state.update(state='REFUSED',reason='MCP_SESSION_ID_UNKNOWN');self._persist(state);return state
        try:
            core.verify_owner()
            call=ToolCallArgs(args=self._operation_args(payload,contract,producer))
            proposal=ActionProposal(tool_id=contract.startup_action,args_digest=call.digest,call=call,
                rationale='Host reviewed MCP operation '+operation)
            identifier='mcp-op-'+hashlib.sha256(
                (session.run_id+'\0'+request_id+'\0'+operation).encode()).hexdigest()
            state.update(state='DISPATCHING');self._persist(state)
            # Bind through the adapter exactly as the reviewed tool path does, so Core sees
            # this operation as the reviewed startup action carrying a session id -- which is
            # what an HTTP Host operation IS. Binding directly would leave the operation
            # without the named action Core keys its completion intent by, and the settlement
            # would have nothing authoritative to recover.
            #
            # The order is the Broker's own: the reservation must exist before dispatch, and
            # the named action must be bound before `invoke` can find it.
            reservation=core.prepare_tool_budget(identifier,
                bounds=adapter.dispatch_budget_bounds(self._operation_args(payload,contract,producer)),
                actual_args=self._operation_args(payload,contract,producer))
            attempt=ActionAttempt(proposal=proposal,effect_class=adapter.contract_effect_class(),attempt_id=identifier)
            bound=core.tool_budget_binding(identifier)
            action=McpAction(invocation_id=identifier,reservation_id=bound['reservation_id'],
                action=contract.startup_action,args_digest=call.digest,
                binding_digest=attempt.identity.body_digest(),
                effect_class=adapter.contract_effect_class().value,actual_args=bound['actual_args'])
            adapter.bindings[identifier]=action
            adapter.prepare_dispatch(attempt=attempt,invocation_id=identifier,
                authority_epoch=session.authority_epoch,core=core,log=session.log)
            dispatch=session.broker.dispatch(proposal=proposal,attempt_id=identifier,invocation_id=identifier,
                authority_epoch=session.authority_epoch,log=session.log,wall_time=time.monotonic())
        except Exception as exc:
            state.update(state='UNKNOWN' if state['state']=='DISPATCHING' else 'REFUSED',
                reason=getattr(exc,'code','MCP_OPERATION_UNAVAILABLE'))
            self._persist(state);return state
        if dispatch.refused_before_start:
            approval=core.pending_approval_for(identifier)
            waiting=approval is not None and approval.status in {'PENDING','ALLOWED'}
            state.update(state='WAITING_FOR_APPROVAL' if waiting else 'REFUSED',
                reason='APPROVAL_REQUIRED' if waiting else 'CORE_DISPATCH_REFUSED')
            self._persist(state);return state
        known=self._settle(dispatch,identifier,payload)
        if not known or not dispatch.known or dispatch.observation is None:
            # An unknown effect is not a failure to report as success: the reservation stays
            # held and the reason says exactly that.
            state.update(state='UNKNOWN',reason='CORE_EFFECT_NOT_KNOWN');self._persist(state);return state
        # A respond that Core actually accepted is answered ONCE. Core independently refuses a
        # second answer to the same server request (`MCP_SERVER_REQUEST_ALREADY_RESPONDED`), and
        # remembering it here keeps a replay from even asking.
        if operation=='respond':producer.answered_server_requests.add(payload['serverRequestRef'])
        state.update(state='APPLIED',reason=None);self._persist(state);return state

    def _control(self,request_id,state,contract,producer,*,enabled):
        """Enable/disable travel Core's own control path, not the exchange path.

        Core owns the enabled generation; the Host asks for the transition against the
        generation it observed. A lost acknowledgement leaves the producer signalled and the
        outcome unknown -- it is never re-issued to make the record look decided.

        The wire shape is Core's typed request, not keyword arguments: `host_mcp_control` and
        `host_mcp_revoke` take one `McpControlRequest` / `McpRevokeRequest` and validate it, so
        passing loose kwargs is a `TypeError` at the moment of use rather than a Core refusal.
        `enable` carries `enabled=True` (Core's own model makes it the only legal value); a
        revoke has no enabled field at all, because a revoke is the absence of permission, not
        a permission value.
        """
        core=self.session.core
        try:
            core.verify_owner()
            generation=producer.generation or 1
            if enabled:
                receipt=core.host_mcp_control(McpControlRequest(
                    idempotency_key='mcp-control:'+request_id,
                    extension_id=contract.extension_id,resource_id=contract.resource_id,
                    expected_enabled_generation=generation,enabled=True))
            else:
                receipt=core.host_mcp_revoke(McpRevokeRequest(
                    idempotency_key='mcp-revoke:'+request_id,
                    extension_id=contract.extension_id,resource_id=contract.resource_id,
                    expected_enabled_generation=generation))
        except Exception as exc:
            # A revoke whose ACK is lost still leaves the producer signalled: the extension
            # must not keep sending on a handle nobody has confirmed is still enabled.
            if not enabled:producer.signal_cancel()
            state.update(state='UNKNOWN',reason=getattr(exc,'code','MCP_CONTROL_UNAVAILABLE'))
            self._persist(state);return state
        generation=getattr(receipt,'enabled_generation',None)
        if type(generation) is int:producer.generation=generation
        if not enabled:producer.signal_cancel()
        state.update(state='APPLIED',reason=None,enabled_generation=generation)
        self._persist(state);return state

    def _settle(self,dispatch,identifier,payload):
        """Settle one Host MCP operation through Core's own named completion.

        An MCP effect is settled by Core's named path, not by a generic effect settlement: the
        producer records the completion under the invocation id the adapter bound, and
        `recover_completion` on that named nonce is what closes the effect and releases the
        reservation. Core's own receipt decides the outcome -- the Host never declares it.
        """
        core=self.session.core
        contract=self._contract_for(payload)
        adapter=self._adapter_for(contract)
        producer=adapter.producer
        result=producer.completions.get(identifier) if producer is not None else None
        if result is None or not getattr(result,'completion_nonce',None):
            return False
        try:
            receipt=core.host_mcp_recover_completion(McpRecoverCompletionRequest(
                idempotency_key='mcp-op-recover:'+identifier,invocation_id=identifier,
                completion_nonce=result.completion_nonce))
        except Exception:
            return False
        return (getattr(receipt,'state',None)=='KNOWN'
            and getattr(receipt,'effect_closed',False) is True)

    @classmethod
    def view(cls,state):
        """What a UI or CLI may be shown. Never a verdict, never a Core private field."""
        return dict(requestId=state['request_id'],state=state['state'],reason=state.get('reason'),
            operation=state['payload'].get('operation'),
            extensionId=state['payload'].get('extensionId'),
            resourceId=state['payload'].get('resourceId'))
