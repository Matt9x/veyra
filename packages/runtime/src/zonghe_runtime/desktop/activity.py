"""Versioned, secret-free display journal. Never an execution or Core authority."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import threading
import time

KINDS = frozenset(('user', 'assistant', 'progress', 'reasoning_summary', 'tool', 'agent', 'answer', 'status', 'legacy'))
STATES = frozenset(('pending', 'running', 'waiting_approval', 'completed', 'succeeded', 'failed', 'cancelled', 'interrupted', 'unknown'))
LIVE = frozenset(('pending', 'running', 'waiting_approval'))
TEXT_FIELDS = ('title', 'text', 'toolCallId', 'parentItemId', 'toolName', 'argumentsText', 'outputPreview', 'error', 'artifactId')
PAGE_BYTES = 512 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def public_text(value, limit=32768):
    """Only public caller-provided material; redact common named secret echoes too."""
    text = str(value)
    text = re.sub(r'(?i)\bBearer\s+[^\s"\',;]+', 'Bearer [REDACTED]', text)
    text = re.sub(r'''(?ix)(\b(?:api[_-]?key|access[_-]?token|authorization|password|secret)\b["']?\s*[:=]\s*)["']?[^\s,"'\n}]+''', r'\1[REDACTED]', text)
    if len(text) > limit:
        half = max(1, (limit - 60) // 2)
        return text[:half] + '\n[展示已截断；保留首尾，请按需读取产物]\n' + text[-half:]
    return text


def safe_arguments(value):
    def clean(item):
        if isinstance(item, dict):
            return {str(k): '[REDACTED]' if re.search(r'(?i)token|secret|password|authorization|api.?key', str(k)) else clean(v) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            return [clean(v) for v in item]
        return public_text(item, 8192) if isinstance(item, str) else item
    return public_text(json.dumps(clean(value), ensure_ascii=False, default=str), 8192)


class ActivityJournal:
    """Thread-safe display projection; live writes batch, terminal writes flush."""
    def __init__(self, path: Path, session_id: str, *, clock=time.monotonic):
        self.path, self.session_id, self.clock = Path(path), session_id, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        # A display cache must not spend the execution owner's wait budget.
        self.db = sqlite3.connect(str(self.path), timeout=0, check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, seq INTEGER NOT NULL, payload TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS model_cache_attempts('
                        'run_id TEXT NOT NULL, id TEXT NOT NULL, phase TEXT NOT NULL, payload TEXT NOT NULL, '
                        'PRIMARY KEY(run_id,id))')
        self.db.execute('CREATE INDEX IF NOT EXISTS items_sequence ON items(seq)')
        self.db.commit()
        self.items = {row[0]: json.loads(row[1]) for row in self.db.execute('SELECT id,payload FROM items')}
        self.sequence = self.db.execute('SELECT COALESCE(MAX(seq),0) FROM events').fetchone()[0]
        self.pending = []
        self.changed = {}
        self.last_flush = self.clock()
        self.closed = False
        self._flush_timer = None
        self.persistence_error = None
        self.cache_persistence_error = False
        # Reopening history cannot resume an execution whose terminal was not recorded.
        for item in list(self.items.values()):
            if item['status'] in LIVE:
                self.upsert(dict(itemId=item['itemId'], status='unknown', partial=True))
        self.flush()

    def upsert(self, values):
        with self.lock:
            if self.closed:
                raise ValueError('ACTIVITY_CLOSED')
            if values.get('sessionId', self.session_id) != self.session_id:
                raise ValueError('ACTIVITY_SESSION_MISMATCH')
            item_id = values.get('itemId')
            if not isinstance(item_id, str) or not item_id or len(item_id) > 512:
                raise ValueError('ACTIVITY_ITEM_INVALID')
            old = self.items.get(item_id)
            item = deepcopy(old) if old else dict(schemaVersion=1, itemId=item_id, sessionId=self.session_id,
                runId=None, turnId=values.get('turnId') or 'legacy', kind='legacy', status='unknown',
                title='', text='', startedAt=None, endedAt=None, sequence=self.sequence + 1)
            for key in ('runId', 'turnId', 'kind', 'status', 'startedAt', 'endedAt'):
                if key in values:
                    item[key] = values[key]
            if item['kind'] not in KINDS or item['status'] not in STATES:
                raise ValueError('ACTIVITY_TYPE_INVALID')
            for key in TEXT_FIELDS:
                if key in values:
                    item[key] = public_text(values[key], 8192 if key != 'text' else 32768)
            for key in ('expanded', 'partial', 'turnEnded'):
                if key in values:
                    if type(values[key]) is not bool:
                        raise ValueError('ACTIVITY_BOOLEAN_INVALID')
                    item[key] = values[key]
            if old and all(item.get(key) == old.get(key) for key in set(item) | set(old)):
                return deepcopy(old)
            self.sequence += 1
            item['revision'] = self.sequence
            self.items[item_id] = item
            event = dict(schemaVersion=1, eventId=f'{self.session_id}:{self.sequence}', sessionId=self.session_id,
                         sequence=self.sequence, item=deepcopy(item))
            self.pending.append(event)
            self.changed[item_id] = item
            if item['status'] not in LIVE or self.clock() - self.last_flush >= .25 or len(self.pending) >= 128:
                self.flush()
            elif self._flush_timer is None:
                self._flush_timer = threading.Timer(.25, self._timer_flush)
                self._flush_timer.daemon = True
                self._flush_timer.start()
            return deepcopy(item)

    def _timer_flush(self):
        with self.lock:
            self._flush_timer = None
            try:
                self.flush()
            except sqlite3.Error:
                self.persistence_error = 'ACTIVITY_PERSISTENCE_UNAVAILABLE'

    def preference(self, item_id, expanded):
        with self.lock:
            if type(expanded) is not bool or item_id not in self.items or self.items[item_id]['kind'] != 'reasoning_summary':
                raise ValueError('ACTIVITY_PREFERENCE_INVALID')
            item = self.upsert(dict(itemId=item_id, expanded=expanded))
            self.flush()
            return item

    def flush(self):
        with self.lock:
            if self._flush_timer is not None:
                self._flush_timer.cancel()
                self._flush_timer = None
            if self.closed or not self.pending:
                return
            try:
                with self.db:
                    self.db.executemany('INSERT OR IGNORE INTO events(seq,payload) VALUES(?,?)',
                        [(e['sequence'], json.dumps(e, ensure_ascii=False)) for e in self.pending])
                    self.db.executemany('INSERT OR REPLACE INTO items(id,seq,payload) VALUES(?,?,?)',
                        [(i['itemId'], i['sequence'], json.dumps(i, ensure_ascii=False)) for i in self.changed.values()])
            except sqlite3.Error:
                self.persistence_error = 'ACTIVITY_PERSISTENCE_UNAVAILABLE'
                # Full item upserts permit coalescing transient display revisions.
                if len(self.pending) > 128:
                    latest = {e['item']['itemId']: e for e in self.pending}
                    self.pending = sorted(latest.values(), key=lambda e: e['sequence'])
                if self._flush_timer is None:
                    self._flush_timer = threading.Timer(.25, self._timer_flush)
                    self._flush_timer.daemon = True
                    self._flush_timer.start()
                return
            self.pending.clear()
            self.changed.clear()
            self.persistence_error = None
            self.last_flush = self.clock()

    @staticmethod
    def _page(values, limit):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError('ACTIVITY_LIMIT_INVALID')
        result, size = [], 0
        for value in values:
            encoded_size = len(json.dumps(value, ensure_ascii=False).encode('utf-8'))
            if result and (len(result) >= limit or size + encoded_size > PAGE_BYTES):
                break
            result.append(value)
            size += encoded_size
        return result

    def snapshot(self, *, before_sequence=None, limit=100):
        with self.lock:
            values = sorted((deepcopy(i) for i in self.items.values() if before_sequence is None or i['sequence'] < before_sequence), key=lambda i: i['sequence'], reverse=True)
            page = self._page(values, limit)
            more = len(page) < len(values)
            page.reverse()
            return dict(schemaVersion=1, sessionId=self.session_id, items=page, cursor=self.sequence,
                        nextCursor=page[0]['sequence'] if more and page else None, hasMore=more)

    def events(self, after_sequence, *, limit=100):
        if type(after_sequence) is not int or after_sequence < 0:
            raise ValueError('ACTIVITY_CURSOR_INVALID')
        with self.lock:
            values = [json.loads(row[0]) for row in self.db.execute('SELECT payload FROM events WHERE seq>? ORDER BY seq LIMIT ?', (after_sequence, 501))]
            values.extend(deepcopy(e) for e in self.pending if e['sequence'] > after_sequence)
            page = self._page(values, limit)
            return dict(schemaVersion=1, sessionId=self.session_id, events=page,
                        cursor=page[-1]['sequence'] if page else min(after_sequence, self.sequence),
                        hasMore=len(values) > len(page), resetRequired=after_sequence > self.sequence)

    def finish_live(self, status='interrupted', *, turn_id=None):
        with self.lock:
            for item in list(self.items.values()):
                if item['status'] in LIVE and (turn_id is None or item['turnId'] == turn_id):
                    settled = 'unknown' if status == 'completed' and item['kind'] in ('tool', 'agent') else status
                    self.upsert(dict(itemId=item['itemId'], status=settled, partial=settled != 'completed', endedAt=utc_now(), turnEnded=True))
                elif turn_id is None or item['turnId'] == turn_id:
                    self.upsert(dict(itemId=item['itemId'], turnEnded=True))
            self.flush()

    def close(self):
        with self.lock:
            if not self.closed:
                self.flush()
                self.db.close()
                self.closed = True

    def store_cache_attempts(self, samples, run_id):
        rows = [(run_id, sample["attempt_id"], sample["phase"], json.dumps(sample))
                for sample in samples if sample.get("run_id") == run_id]
        if rows:
            with self.lock:
                try:
                    with self.db:
                        self.db.executemany(
                            "INSERT INTO model_cache_attempts VALUES(?,?,?,?) ON CONFLICT(run_id,id) "
                            "DO UPDATE SET phase=excluded.phase,payload=excluded.payload "
                            "WHERE model_cache_attempts.phase='started' AND excluded.phase='finished'", rows)
                except sqlite3.Error:
                    self.cache_persistence_error = True

    def cache_attempts(self, run_id):
        with self.lock:
            return [json.loads(row[0]) for row in self.db.execute(
                "SELECT payload FROM model_cache_attempts WHERE run_id=? ORDER BY rowid", (run_id,))]


class ActivityProjection:
    """Owner callbacks become display facts scoped to their original session."""
    def __init__(self, journal, run_id=None, turn_id=None):
        self.journal, self.run_id = journal, run_id
        self.turn_id = turn_id or f'turn-{run_id or journal.session_id}'
        self.calls = {}
        self.proposals = {}
        self.typed_model = False
        self.latest_request = None
        self.request_items = {}

    def model(self, event):
        item_id = event.get('itemId')
        if not isinstance(item_id, str) or not item_id:
            return
        request_id = event.get('requestId', 'public')
        self.latest_request = request_id
        ids = self.request_items.setdefault(request_id, [])
        if item_id not in ids:
            ids.append(item_id)
        old = self.journal.items.get(item_id, {})
        operation = event.get('operation')
        text = str(event.get('text', ''))
        if operation == 'delta':
            text = old.get('text', '') + text
        status = event.get('status', 'completed' if operation == 'finish' else 'running')
        self.journal.upsert(dict(itemId=item_id, runId=self.run_id, turnId=self.turn_id,
            kind=event.get('kind', old.get('kind', 'assistant')), status=status, text=text,
            title='思考摘要' if event.get('kind') == 'reasoning_summary' else '',
            startedAt=old.get('startedAt') or utc_now(),
            endedAt=utc_now() if operation == 'finish' else None, partial=status in ('failed', 'interrupted', 'unknown')))

    def response(self, text, artifact_id, *, final):
        """Use the Runtime reply receipt, never prose, to mark an unphased answer."""
        if not self.typed_model or not text:
            return
        parts = [self.journal.items[i] for i in self.request_items.get(self.latest_request, []) if i in self.journal.items]
        answers = [i for i in parts if i['kind'] in ('assistant', 'answer')]
        for item in answers:
            self.journal.upsert(dict(itemId=item['itemId'], kind='answer' if final else item['kind']))
        if answers and artifact_id:
            self.journal.upsert(dict(itemId=answers[-1]['itemId'], artifactId=artifact_id))
        elif not any(i['kind'] in ('assistant', 'progress', 'answer') for i in parts):
            self.journal.upsert(dict(itemId='response:' + self.turn_id + ':' + (artifact_id or 'public'),
                runId=self.run_id, turnId=self.turn_id, kind='answer' if final else 'assistant',
                status='completed', title='', text=text, artifactId=artifact_id or '', endedAt=utc_now()))

    def legacy(self, rows):
        typed_text = self.typed_model or any(i['kind'] in ('assistant', 'progress', 'reasoning_summary', 'answer') and not i['itemId'].startswith('legacy:') for i in self.journal.items.values())
        for row in rows:
            kind = row.get('kind', '')
            if typed_text and kind in ('assistant_stream', 'assistant_response'):
                continue
            item_id = 'legacy:' + str(row.get('eventId', ''))
            if kind == 'USER_INTENT':
                category, status = 'user', 'completed'
            elif kind in ('assistant_stream', 'assistant_response'):
                category, status = ('assistant', 'unknown') if kind == 'assistant_stream' else ('answer', 'completed')
            else:
                category, status = 'legacy', 'completed'
            self.journal.upsert(dict(itemId=item_id, runId=self.run_id, turnId=self.turn_id, kind=category,
                status=status, title='' if category in ('user', 'assistant', 'answer') else str(row.get('summary') or kind),
                text=str(row.get('summary', '')), startedAt=row.get('timestamp'), partial=bool(row.get('truncated', False)),
                **({'artifactId': row['artifactId']} if row.get('artifactId') else {})))

    def log_entry(self, chained):
        from ..runtime.providers import cache_attempt_from_log

        sample = cache_attempt_from_log(chained)
        if sample is not None:
            self.journal.store_cache_attempts((sample,), self.run_id)
            return
        entry = chained.entry
        try:
            detail = json.loads(entry.detail)
        except (ValueError, TypeError):
            detail = {}
        if isinstance(detail, dict) and detail.get('event') == 'MODEL_V2_BATCH':
            document = detail.get('document', {})
            for index, action in enumerate(document.get('actions', [])):
                tool = action.get('tool_id', '')
                if tool in ('request_input', 'propose_finish'):
                    continue
                invocation = f"{self.run_id}:v2:{document.get('turn_id')}:{index}"
                item_id = 'tool:' + invocation
                self.calls[action['call_id']] = item_id
                self.proposals[action.get('arguments_digest', '')] = item_id
                args = action.get('arguments', {})
                title = tool + (' · ' + public_text(str(args.get('path', '')), 180) if tool in ('read_file', 'list_dir', 'grep') else '')
                if tool == 'delegate_subagent':
                    brief = args.get('brief', {})
                    title = '子任务 · ' + public_text(str(brief.get('objective', args.get('objective', '受限子代理'))) if isinstance(brief, dict) else '受限子代理', 180)
                self.journal.upsert(dict(itemId=item_id, runId=self.run_id, turnId=self.turn_id,
                    kind='agent' if tool == 'delegate_subagent' else 'tool', toolName=tool, title=title,
                    toolCallId=action['call_id'], parentItemId=self.turn_id, argumentsText=safe_arguments(args),
                    status='pending', text='', startedAt=None))
        elif isinstance(detail, dict) and detail.get('event') == 'MODEL_V2_TOOL_RESULT':
            item_id = self.calls.get(detail.get('call_id'))
            if item_id:
                values = dict(itemId=item_id, outputPreview=public_text(detail.get('content', ''), 8192))
                try:
                    feedback = json.loads(detail.get('content', ''))
                except (ValueError, TypeError):
                    feedback = None
                if detail.get('feedback_kind') in ('ARGUMENT_SCHEMA', 'REFUSED_NOT_STARTED') and isinstance(feedback, dict) and feedback.get('not_started') is True and feedback.get('status') == 'REFUSED':
                    values.update(status='failed', error=public_text(feedback.get('reason') or feedback.get('feedback_kind') or '操作未启动'), endedAt=utc_now())
                if detail.get('artifact_id'):
                    values['artifactId'] = detail['artifact_id']
                self.journal.upsert(values)
        elif isinstance(detail, dict) and detail.get('event') == 'MODEL_V2_CURSOR':
            state = detail.get('state', {})
            if state.get('status') == 'approval' and state.get('invocation_id'):
                item_id = 'tool:' + state['invocation_id']
                if item_id in self.journal.items:
                    self.journal.upsert(dict(itemId=item_id, status='waiting_approval'))
        attempt = entry.attempt
        if attempt is None:
            return
        item_id = 'tool:' + (attempt.invocation_id or attempt.attempt_id)
        if not attempt.invocation_id and getattr(attempt, 'args_digest', '') in self.proposals:
            item_id = self.proposals[attempt.args_digest]
        old = self.journal.items.get(item_id, {})
        phase = attempt.phase
        fact = attempt.core_settlement
        status = {'STARTED': 'running', 'DENIED': 'failed', 'REFUSED': 'failed', 'SETTLED_UNKNOWN': 'unknown', 'OBSERVED_UNKNOWN': 'unknown'}.get(phase, 'unknown')
        if phase in ('SETTLED_KNOWN', 'OBSERVED_KNOWN'):
            outcome = fact.observation_outcome if fact is not None and fact.observation_known else None
            if fact is None:
                match = re.search(r'\bverdict=(SUCCEEDED|FAILED)\b', entry.detail)
                outcome = match.group(1) if match else None
            status = 'succeeded' if outcome in ('SUCCESS', 'SUCCEEDED', 'PASS', 'APPLIED', 'OK') else 'failed' if outcome in ('FAILED', 'FAIL', 'ERROR', 'DENIED', 'REFUSED') else 'unknown'
        self.journal.upsert(dict(itemId=item_id, runId=self.run_id, turnId=self.turn_id,
            kind='agent' if attempt.tool_id == 'delegate_subagent' else 'tool', toolName=attempt.tool_id,
            toolCallId=old.get('toolCallId') or attempt.invocation_id or attempt.attempt_id, title=old.get('title') or attempt.tool_id,
            status=status, text='', startedAt=utc_now() if phase == 'STARTED' else old.get('startedAt'),
            endedAt=None if phase == 'STARTED' else utc_now()))
