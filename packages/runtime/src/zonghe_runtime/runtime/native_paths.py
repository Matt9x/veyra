"""Native-only deny guards and bounded file readers. Core remains sole authority."""
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
import os,json,hashlib,re,stat,fnmatch
import tempfile
from contextlib import contextmanager
from .tools import ToolOutcome

class NativePathRefused(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)

def _native_source_id_v1(relative,state,sha256_hex):
    """Public source precondition, never permission or proof that a read occurred."""
    identity=tuple(str(getattr(state,key)) for key in ("st_dev","st_ino","st_size","st_mtime_ns"))
    binding=(relative,identity,sha256_hex)
    return "native-source-v1:"+hashlib.sha256(json.dumps(binding,separators=(",",":")).encode()).hexdigest()

_SECRET_NAMES={".git",".ssh",".codex","profiles","profile.json","credentials","credentials.json","secrets","secrets.json"}
# G04 S-a (owner ruling 2026-11-14): credentials, private continuation, approval and
# recovery material never enter a rewind snapshot library either. Exact-name list kept
# separate from the tool-admission secrets so the two can evolve independently.
_SECRET_MATERIAL_NAMES={".netrc",".git-credentials",".npmrc",".pypirc",".aws",".gnupg",".docker",
    ".htpasswd",".pgpass","authorized_keys","id_dsa","id_ecdsa",".gpg",
    "inheritance-checkpoint.json","session-rewind-anchors.json","session-rewind-content"}
def sensitive_path(path):
    for part in Path(path).parts:
        name=part.lower()
        if name in _SECRET_NAMES or name in _SECRET_MATERIAL_NAMES or name.startswith(".env") or name.startswith("id_rsa") or name.startswith("id_ed25519") or name.endswith((".pem",".key",".pfx",".p12",".jks",".kdbx",".keystore","-profile.json","_profile.json")):
            return True
    return False

def reject_reparse_segments(path):
    selected=Path(os.path.abspath(path));current=Path(selected.anchor)
    for part in selected.parts[1:]:
        current=current/part
        try:state=current.lstat()
        except FileNotFoundError:continue
        except OSError:raise NativePathRefused("PATH_UNREADABLE") from None
        if current.is_symlink() or getattr(state,"st_file_attributes",0)&1024:raise NativePathRefused("REPARSE_PATH")
        if stat.S_ISREG(state.st_mode) and state.st_nlink>1:raise NativePathRefused("HARDLINK_PATH")
    return selected

@contextmanager
def verified_read(path,check,*,buffering=-1):
    """Recheck both pathname and actual opened handle before reading any body bytes."""
    selected=Path(path);check(selected)
    with selected.open("rb",buffering=buffering) as source:
        check(selected)
        opened=os.fstat(source.fileno());current=selected.stat(follow_symlinks=False)
        if (opened.st_ino,opened.st_dev)!=(current.st_ino,current.st_dev):raise NativePathRefused("OPENED_FILE_CHANGED")
        if opened.st_nlink>1:raise NativePathRefused("HARDLINK_PATH")
        if os.name=="nt":
            import ctypes,msvcrt
            from ctypes import wintypes
            api=ctypes.WinDLL("kernel32",use_last_error=True).GetFinalPathNameByHandleW
            api.argtypes=[wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD];api.restype=wintypes.DWORD
            buffer=ctypes.create_unicode_buffer(32768)
            size=api(msvcrt.get_osfhandle(source.fileno()),buffer,len(buffer),0)
            if not size or size>=len(buffer):raise NativePathRefused("OPENED_PATH_UNAVAILABLE")
            actual=buffer.value
            prefix=chr(92)*2+"?"+chr(92)
            if actual.startswith(prefix+"UNC"+chr(92)):actual=chr(92)*2+actual[len(prefix)+4:]
            elif actual.startswith(prefix):actual=actual[len(prefix):]
            check(Path(actual))
            if os.path.normcase(os.path.abspath(actual))!=os.path.normcase(os.path.abspath(selected)):raise NativePathRefused("OPENED_PATH_CHANGED")
        yield source



class AdvisorySnapshotRefused(ValueError):
    """A fixed reason at the read-only database boundary."""


@contextmanager
def _snapshot_lease(path):
    if os.name != "nt":
        # The registration directory is Host-owned and the file must be sealed.
        if path.stat(follow_symlinks=False).st_mode & 0o222:
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")
        yield
        return

    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                          wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    open_file.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT.
    handle = open_file(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise AdvisorySnapshotRefused("SOURCE_REFUSED")
    try:
        yield
    finally:
        close(handle)


@contextmanager
def _open_pinned_advisory_source(registration, forbidden_roots, *, maximum, sqlite_snapshot):
    root = Path(registration.root)
    path = Path(registration.path)

    def check(candidate):
        checked_root = reject_reparse_segments(root)
        checked = reject_reparse_segments(candidate)
        if (not root.is_absolute() or not path.is_absolute() or
                any(":" in part for value in (root, path) for part in value.parts[1:]) or
                str(checked).startswith(("\\\\", "//")) or
                checked == checked_root or not checked.is_relative_to(checked_root) or
                sensitive_path(checked) or any(
                    checked_root.is_relative_to(Path(base).resolve()) or
                    Path(base).resolve().is_relative_to(checked_root) for base in forbidden_roots)):
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")
        state = checked.lstat()
        if not stat.S_ISREG(state.st_mode) or state.st_nlink != 1 or not 1 <= state.st_size <= maximum:
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")
        for suffix in (("-wal", "-shm", "-journal") if sqlite_snapshot else ()):
            try:
                Path(str(checked) + suffix).lstat()
            except FileNotFoundError:
                continue
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")

    def fingerprint(stream):
        stream.seek(0)
        if sqlite_snapshot:
            header = stream.read(100)
            if len(header) != 100 or not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
                raise AdvisorySnapshotRefused("SOURCE_REFUSED")
            stream.seek(0)
        digest = hashlib.sha256()
        left = maximum
        while chunk := stream.read(min(1 << 20, left + 1)):
            left -= len(chunk)
            if left < 0:
                raise AdvisorySnapshotRefused("SOURCE_REFUSED")
            digest.update(chunk)
        if digest.hexdigest() != registration.sha256:
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")

    check(path)
    with _snapshot_lease(path), verified_read(path, check) as stream:
        before = os.fstat(stream.fileno())
        fingerprint(stream)
        stream.seek(0)
        yield path, stream
        fingerprint(stream)
        check(path)
        after = path.stat(follow_symlinks=False)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise AdvisorySnapshotRefused("SOURCE_REFUSED")


def read_advisory_reviewed_input(registration, forbidden_roots):
    with _open_pinned_advisory_source(registration, forbidden_roots, maximum=64 << 10, sqlite_snapshot=False) as (_, stream):
        return stream.read((64 << 10) + 1)


@contextmanager
def open_advisory_snapshot(registration, *, forbidden_roots=(), tables=(), fts=False):
    """Open a pinned, sealed database without exposing a writable constructor."""
    import sqlite3
    import time

    with _open_pinned_advisory_source(registration, forbidden_roots, maximum=32 << 20, sqlite_snapshot=True) as (path, _):
        db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=0.2)
        try:
            db.row_factory = sqlite3.Row
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 256 << 10)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if hasattr(db, "enable_load_extension"):
                db.enable_load_extension(False)
            deadline = time.monotonic() + 0.2
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 250)
            allowed = set(tables)
            expected_fts = "createvirtualtableclaims_ftsusingfts5(content,content='claims',content_rowid=rowid,tokenize='unicode61')"
            definitions = {row["name"]: row for row in db.execute(
                "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view') LIMIT 128"
            )}
            for table in allowed:
                row = definitions.get(table)
                if not row or row["type"] != "table" or not row["sql"].lower().startswith("create table "):
                    raise AdvisorySnapshotRefused("SOURCE_REFUSED")
                # SQLite's table metadata verifies real columns, including schema drift.
                columns = db.execute(f'PRAGMA table_xinfo("{table}")').fetchall()
                if any(column["hidden"] for column in columns) or tuple(column["name"] for column in columns) != tables[table]:
                    raise AdvisorySnapshotRefused("SOURCE_REFUSED")
            if fts:
                row = definitions.get("claims_fts")
                if not row or row["type"] != "table" or "".join(row["sql"].lower().split()) != expected_fts:
                    raise AdvisorySnapshotRefused("SOURCE_REFUSED")
                shadows = ("claims_fts_data", "claims_fts_idx", "claims_fts_docsize", "claims_fts_config")
                if any(name not in definitions or definitions[name]["type"] != "table"
                       or not definitions[name]["sql"].lower().startswith("create table ") for name in shadows):
                    raise AdvisorySnapshotRefused("SOURCE_REFUSED")
                allowed.update(("claims_fts", *shadows))
                # Initialize the verified built-in virtual table before locking down SQLite.
                db.execute("SELECT rowid FROM claims_fts WHERE claims_fts MATCH ? LIMIT 0", ("probe",)).fetchall()

            def authorize(action, arg1, arg2, database, source):
                if source is None and (action == sqlite3.SQLITE_SELECT or
                        action == sqlite3.SQLITE_READ and database == "main" and arg1 in allowed or
                        action == sqlite3.SQLITE_FUNCTION and arg2 in ("bm25", "match", "length") or
                        fts and action == sqlite3.SQLITE_PRAGMA and
                        arg1 == "data_version" and arg2 is None and database == "main"):
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY

            db.set_authorizer(authorize)
            yield db
            if time.monotonic() >= deadline:
                raise AdvisorySnapshotRefused("QUERY_REFUSED")
        finally:
            db.close()




# G17 local sources. These bounds apply to input and to the normalized upload.
IMAGE_BYTES = 512 << 10
IMAGE_BATCH_BYTES = 1 << 20
IMAGE_PIXELS = 8_000_000
IMAGE_FORMATS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}
IMAGE_MIME = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}
_IMAGE_DEVICES = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])")


class ImageRefused(ValueError):
    pass


def _image_require(condition, code="IMAGE_CONTAINER_INVALID"):
    if not condition:
        raise ImageRefused(code)


def _image_size(width, height):
    _image_require(0 < width <= 4096 and 0 < height <= 4096 and width * height <= IMAGE_PIXELS,
                   "IMAGE_DIMENSION_LIMIT")
    return width, height


def _png_dimensions(data):
    import zlib

    _image_require(data.startswith(b"\x89PNG\r\n\x1a\n"))
    offset = 8
    chunks = []
    seen = set()
    joined_idat = []
    info = None
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset:offset + 4], "big")
        kind = data[offset + 4:offset + 8]
        end = offset + 12 + length
        _image_require(end <= len(data) and len(chunks) < 4096)
        contents = data[offset + 8:end - 4]
        _image_require(zlib.crc32(kind + contents) == int.from_bytes(data[end - 4:end], "big"))
        if kind == b"IHDR":
            _image_require(not chunks and length == 13)
            width = int.from_bytes(contents[:4], "big")
            height = int.from_bytes(contents[4:8], "big")
            _image_size(width, height)
            depth, color, compression, filter_method, interlace = contents[8:]
            depths = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
            _image_require(depth in depths.get(color, ()) and compression == filter_method == 0 and interlace in (0, 1))
            info = width, height, depth, color, interlace
        else:
            _image_require(info is not None)
            if kind == b"IDAT":
                _image_require(not joined_idat or chunks[-1] == b"IDAT")
                joined_idat.append(contents)
            elif kind == b"IEND":
                _image_require(length == 0 and bool(joined_idat) and end == len(data))
                break
            else:
                _image_require(not joined_idat and kind not in seen)
                fixed = {b"gAMA": (4,), b"sRGB": (1,), b"cHRM": (32,), b"pHYs": (9,),
                         b"bKGD": ({0: 2, 2: 6, 3: 1, 4: 2, 6: 6}[info[3]],),
                         b"sBIT": ({0: 1, 2: 3, 3: 3, 4: 2, 6: 4}[info[3]],)}
                if kind == b"PLTE":
                    _image_require(0 < length <= 768 and length % 3 == 0 and info[3] in (2, 3, 6)
                                   and (info[3] != 3 or length // 3 <= (1 << info[2])))
                    palette_size = length // 3
                elif kind == b"tRNS":
                    color = info[3]
                    _image_require((color == 3 and b"PLTE" in seen and 0 < length <= palette_size)
                                   or (color, length) in ((0, 2), (2, 6)))
                else:
                    _image_require(length in fixed.get(kind, ()))
        chunks.append(kind)
        seen.add(kind)
        offset = end
    else:
        raise ImageRefused("IMAGE_CONTAINER_INVALID")
    width, height, depth, color, interlace = info
    _image_require(color != 3 or b"PLTE" in seen)
    bits = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color] * depth
    passes = ((0, 0, 1, 1),) if not interlace else (
        (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
        (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
    expected = sum(((bits * ((width - x + dx - 1) // dx) + 7) // 8 + 1) *
                   ((height - y + dy - 1) // dy) for x, y, dx, dy in passes if x < width and y < height)
    stream = zlib.decompressobj()
    try:
        pixels = stream.decompress(b"".join(joined_idat), expected + 1)
    except zlib.error:
        raise ImageRefused("IMAGE_CONTAINER_INVALID") from None
    _image_require(len(pixels) == expected and stream.eof and not stream.unused_data and not stream.unconsumed_tail)
    return width, height


def _jpeg_dimensions(data):
    _image_require(data.startswith(b"\xff\xd8"))
    offset = 2
    dimensions = None
    scanned = False
    entropy = False
    markers = 0
    while offset < len(data):
        if entropy:
            offset = data.find(b"\xff", offset)
        _image_require(0 <= offset < len(data) and data[offset] == 255)
        while offset < len(data) and data[offset] == 255:
            offset += 1
        _image_require(offset < len(data))
        mark = data[offset]
        offset += 1
        if entropy and (mark == 0 or 0xd0 <= mark <= 0xd7):
            continue
        entropy = False
        markers += 1
        _image_require(markers <= 1024)
        if mark == 0xd9:
            _image_require(scanned and offset == len(data))
            return dimensions
        _image_require(offset + 2 <= len(data) and mark in (0xc0, 0xc1, 0xc2, 0xc4, 0xda, 0xdb, 0xdd, 0xe0, 0xee))
        length = int.from_bytes(data[offset:offset + 2], "big")
        _image_require(length >= 2 and offset + length <= len(data))
        content = data[offset + 2:offset + length]
        offset += length
        if mark in (0xc0, 0xc1, 0xc2):
            _image_require(dimensions is None and len(content) >= 6 and content[0] == 8 and content[5] in (1, 3, 4)
                           and len(content) == 6 + 3 * content[5])
            dimensions = _image_size(int.from_bytes(content[3:5], "big"), int.from_bytes(content[1:3], "big"))
        elif mark == 0xe0:
            _image_require(len(content) == 14 and content.startswith(b"JFIF\x00") and content[-2:] == b"\x00\x00")
        elif mark == 0xee:
            _image_require(len(content) == 12 and content.startswith(b"Adobe"))
        elif mark == 0xdd:
            _image_require(len(content) == 2)
        elif mark == 0xda:
            _image_require(dimensions is not None and len(content) >= 6 and len(content) == 4 + 2 * content[0])
            scanned = entropy = True
    raise ImageRefused("IMAGE_CONTAINER_INVALID")


def _webp_dimensions(data):
    _image_require(data[:4] == b"RIFF" and data[8:12] == b"WEBP"
                   and int.from_bytes(data[4:8], "little") == len(data) - 8)
    offset = 12
    expected = None
    dimensions = None
    alpha = False
    extended_alpha = False
    while offset + 8 <= len(data):
        kind = data[offset:offset + 4]
        length = int.from_bytes(data[offset + 4:offset + 8], "little")
        end = offset + 8 + length
        _image_require(end + (length & 1) <= len(data) and (not length & 1 or data[end] == 0)
                       and dimensions is None)
        body = data[offset + 8:end]
        if kind == b"VP8X":
            _image_require(offset == 12 and length == 10 and body[0] in (0, 16) and body[1:4] == b"\0\0\0")
            expected = _image_size(1 + int.from_bytes(body[4:7], "little"), 1 + int.from_bytes(body[7:10], "little"))
            extended_alpha = body[0] == 16
        elif kind == b"ALPH":
            _image_require(expected is not None and extended_alpha and not alpha and length > 1)
            alpha = True
        elif kind == b"VP8 ":
            _image_require(length >= 10 and body[0] & 1 == 0 and body[3:6] == b"\x9d\x01\x2a"
                           and (not extended_alpha or alpha))
            dimensions = _image_size(int.from_bytes(body[6:8], "little") & 0x3fff,
                                     int.from_bytes(body[8:10], "little") & 0x3fff)
        elif kind == b"VP8L":
            _image_require(length >= 5 and body[0] == 0x2f and not alpha)
            packed = int.from_bytes(body[1:5], "little")
            _image_require(packed >> 29 == 0)
            dimensions = _image_size((packed & 0x3fff) + 1, ((packed >> 14) & 0x3fff) + 1)
        else:
            raise ImageRefused("IMAGE_CONTAINER_INVALID")
        offset = end + (length & 1)
    _image_require(offset == len(data) and dimensions is not None and (expected is None or dimensions == expected))
    return dimensions


@dataclass(frozen=True)
class StagedImage:
    metadata: dict
    data: bytes = field(repr=False)


def _image_file_path(workspace, raw):
    # Check spelling before abspath can erase traversal or device syntax.
    spelling = raw.replace("\\", "/")
    windows = PureWindowsPath(raw)
    _image_require(not spelling.startswith("//") and "\x00" not in spelling, "IMAGE_PATH_REFUSED")
    for part in spelling.split("/")[1 if spelling.startswith("/") or windows.drive else 0:]:
        _image_require(part not in ("..", "") and not part.endswith((" ", ".")) and ":" not in part
                       and not _IMAGE_DEVICES.fullmatch(part.split(".")[0]), "IMAGE_PATH_REFUSED")
    candidate = Path(raw)
    _image_require(not windows.drive or candidate.is_absolute(), "IMAGE_PATH_REFUSED")
    return candidate if candidate.is_absolute() else workspace / candidate


def stage_local_images(workspace, paths, source_kind, *, thumbnail=False):
    import io
    from uuid import uuid4

    def check(path):
        absolute = Path(os.path.abspath(path))
        _image_require(absolute != workspace and absolute.is_relative_to(workspace) and not sensitive_path(absolute),
                       "IMAGE_PATH_REFUSED")
        resolved = reject_reparse_segments(absolute)
        info = resolved.lstat()
        _image_require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "IMAGE_PATH_REFUSED")
        _image_require(0 < info.st_size <= IMAGE_BYTES, "IMAGE_BYTE_LIMIT")
        return info

    _image_require(1 <= len(paths) <= 4, "IMAGE_COUNT_LIMIT")
    source_total = output_total = 0
    batch = []
    for raw in paths:
        candidate = _image_file_path(workspace, raw)
        fmt = IMAGE_FORMATS.get(candidate.suffix.lower())
        _image_require(fmt is not None, "IMAGE_FORMAT_UNSUPPORTED")
        try:
            path_before = check(candidate)
            with verified_read(candidate, check) as handle:
                before = os.fstat(handle.fileno())
                contents = handle.read(IMAGE_BYTES + 1)
                after = os.fstat(handle.fileno())
                path_state = candidate.stat(follow_symlinks=False)
                identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
                check(candidate)
                _image_require(identity(before) == identity(after) and identity(path_before) == identity(path_state)
                               and identity(before)[:3] == identity(path_state)[:3]
                               and len(contents) == before.st_size, "IMAGE_PATH_REFUSED")
        except (OSError, NativePathRefused):
            raise ImageRefused("IMAGE_PATH_REFUSED") from None
        source_total += len(contents)
        _image_require(len(contents) <= IMAGE_BYTES and source_total <= IMAGE_BATCH_BYTES, "IMAGE_BYTE_LIMIT")
        dimensions = {"PNG": _png_dimensions, "JPEG": _jpeg_dimensions, "WEBP": _webp_dimensions}[fmt](contents)
        try:
            from PIL import Image
        except ImportError:
            raise ImageRefused("IMAGE_DECODER_UNAVAILABLE") from None
        try:
            with Image.open(io.BytesIO(contents), formats=[fmt]) as image:
                _image_require(image.format == fmt and image.size == dimensions and getattr(image, "n_frames", 1) == 1)
                image.load()
                converted = image.convert("RGBA" if fmt != "JPEG" and
                                          ("A" in image.getbands() or "transparency" in image.info) else "RGB")
                converted.info.clear()
                normalized = io.BytesIO()
                options = {"lossless": True} if fmt == "WEBP" else {}
                converted.save(normalized, format=fmt, **options)
                data = normalized.getvalue()
                output_total += len(data)
                _image_require(len(data) <= IMAGE_BYTES and output_total <= IMAGE_BATCH_BYTES, "IMAGE_BYTE_LIMIT")
                preview = None
                if thumbnail:
                    converted.thumbnail((160, 160))
                    while True:
                        buffer = io.BytesIO()
                        converted.save(buffer, format="PNG")
                        preview = buffer.getvalue()
                        if len(preview) <= 48 << 10:
                            break
                        converted.thumbnail(tuple(max(1, dim // 2) for dim in converted.size))
        except ImageRefused:
            raise
        except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
            raise ImageRefused("IMAGE_CONTAINER_INVALID") from None
        metadata = dict(attachmentId="img-" + uuid4().hex, sha256=hashlib.sha256(data).hexdigest(), mimeType=IMAGE_MIME[fmt],
                        width=dimensions[0], height=dimensions[1], byteSize=len(data), sourceKind=source_kind)
        batch.append((StagedImage(metadata, data), preview))
    return batch


DEFAULT_NATIVE_FILE_BYTES = 256 * 1024
MAX_NATIVE_FILE_BYTES = 4 * 1024 * 1024
# Page and splice both admit two independent reads, including EOF sentinels.
MAX_NATIVE_INPUT_BYTES = 2 * (MAX_NATIVE_FILE_BYTES + 1)


def validate_native_file_limit(value: int | None) -> None:
    if value is not None and (type(value) is not int or not 1 <= value <= MAX_NATIVE_FILE_BYTES):
        raise ValueError("invalid Native file byte limit")


@dataclass(frozen=True)
class NativePathPolicy:
    workspace_root:Path
    read_scopes:tuple[str,...]
    write_scopes:tuple[str,...]
    must_not_modify:tuple[str,...]=()
    max_entries:int=2048
    max_files:int=128
    max_file_bytes:int=DEFAULT_NATIVE_FILE_BYTES
    max_input_bytes:int=2*1024*1024
    max_output_bytes:int=65536
    authority_revision:str=""
    host_private_paths:tuple[str,...]=()
    def __post_init__(self):
        root=reject_reparse_segments(self.workspace_root)
        if not root.is_dir():raise NativePathRefused("WORKSPACE_INVALID")
        object.__setattr__(self,"workspace_root",root)
        for values in (self.read_scopes,self.write_scopes,self.must_not_modify,self.host_private_paths):
            if type(values) is not tuple or any(type(v) is not str or not v or v!=v.strip() or any(c in v for c in "*?[]") for v in values):raise NativePathRefused("EXPLICIT_SCOPE_REQUIRED")
            for value in values:self._candidate(value)
        for value,maximum in ((self.max_entries,10000),(self.max_files,512),(self.max_file_bytes,MAX_NATIVE_FILE_BYTES),(self.max_input_bytes,MAX_NATIVE_INPUT_BYTES),(self.max_output_bytes,1<<20)):
            if type(value) is not int or not 1<=value<=maximum:raise NativePathRefused("FINITE_READ_LIMIT_REQUIRED")
    @classmethod
    def from_projection(cls,workspace_root,projection):
        from ..abi.authority import TaskAuthorityProjection
        if not isinstance(projection,TaskAuthorityProjection):raise NativePathRefused("CORE_SCOPE_REQUIRED")
        if not {"allowed_paths","must_not_modify","criteria"}<=projection.model_fields_set:raise NativePathRefused("CORE_SCOPE_FIELDS_REQUIRED")
        edits=tuple(projection.allowed_paths)
        proof=tuple(path for criterion in projection.criteria for path in criterion.evidence_paths)
        return cls(Path(workspace_root),tuple(dict.fromkeys((*edits,*proof))),edits,tuple(projection.must_not_modify),authority_revision=projection.authority_revision)
    def _candidate(self,raw):
        if type(raw) is not str or not raw or "\x00" in raw:raise NativePathRefused("PATH_INVALID")
        candidate=Path(raw)
        if ".." in candidate.parts or any(":" in part for part in candidate.parts if part!=candidate.anchor):raise NativePathRefused("PATH_INVALID")
        selected=Path(os.path.abspath(candidate if candidate.is_absolute() else self.workspace_root/candidate))
        if selected!=self.workspace_root and self.workspace_root not in selected.parents:raise NativePathRefused("WORKSPACE_ESCAPE")
        return selected
    def check(self,raw,*,write=False,navigate=False):
        selected=self._candidate(raw)
        if sensitive_path(selected):raise NativePathRefused("SENSITIVE_PATH")
        for private in self.host_private_paths:
            boundary=self._candidate(private)
            if selected==boundary or boundary in selected.parents:raise NativePathRefused("PRIVATE_HOST_PATH")
        reject_reparse_segments(selected)
        resolved=selected.resolve(strict=False)
        if resolved!=selected or sensitive_path(resolved):raise NativePathRefused("PHYSICAL_PATH_CHANGED")
        scopes=self.write_scopes if write else self.read_scopes
        allowed=False
        for scope in scopes:
            boundary=self._candidate(scope)
            if selected==boundary or boundary in selected.parents or (navigate and selected in boundary.parents):allowed=True
        if not allowed:raise NativePathRefused("WRITE_SCOPE" if write else "READ_SCOPE")
        if write:
            for scope in self.must_not_modify:
                protected=self._candidate(scope)
                if selected==protected or protected in selected.parents:raise NativePathRefused("MUST_NOT_MODIFY")
        return selected

class _NativeAdapter:
    def __init__(self,*,workspace_root,policy):self.workspace_root=Path(workspace_root);self.policy=policy;self.invocations=[]
    def _policy(self):
        policy=self.policy() if callable(self.policy) else self.policy
        if not isinstance(policy,NativePathPolicy):raise NativePathRefused("CORE_SCOPE_REQUIRED")
        return policy
    def _outcome(self,invocation,payload,*,failed=False,complete=True,raw=None):
        encoded=payload.encode("utf-8") if raw is None else raw
        return ToolOutcome(attempt_id=invocation.attempt_id,payload=payload,payload_digest=hashlib.sha256(payload.encode()).hexdigest(),
            failed=failed,effect_receipt="native_read:"+invocation.attempt_id,capture_complete=complete,
            output_bytes=len(encoded),output_digest=hashlib.sha256(encoded).hexdigest())
    def _refused(self,invocation,reason):return self._outcome(invocation,"NATIVE_PATH_REFUSED:"+reason,failed=True,complete=False)
    def _document(self,invocation,policy,values,omissions,input_bytes=0):
        # Never hide missing scope/data to squeeze a preview into the output limit.
        data=dict(**values,partial=bool(omissions),omissions=omissions,input_bytes=input_bytes)
        def encoded():return json.dumps(data,ensure_ascii=False,sort_keys=True).encode("utf-8")
        content=encoded()
        key="hits" if "hits" in data else "entries"
        removed=0
        if len(content)>policy.max_output_bytes:
            marker=dict(path="<output>",reason="OUTPUT_BYTE_LIMIT",omitted_items=0)
            data["omissions"].append(marker);data["partial"]=True;content=encoded()
            while len(content)>policy.max_output_bytes and data.get(key):
                data[key].pop();removed+=1;marker["omitted_items"]=removed;content=encoded()
        if len(content)>policy.max_output_bytes:
            data={key:[],"partial":True,"omissions":[dict(path="<scan>",reason="OUTPUT_BYTE_LIMIT",omitted_records=len(omissions))],"input_bytes":input_bytes}
            content=json.dumps(data,sort_keys=True).encode()
        if len(content)>policy.max_output_bytes:return self._refused(invocation,"OUTPUT_LIMIT_TOO_SMALL")
        return self._outcome(invocation,content.decode(),complete=not data["partial"],raw=content)

@dataclass(frozen=True)
class NativeFileCapture:
    attempt_id:str
    path:str
    data:bytes
    capture_complete:bool

class NativeReadFileAdapter(_NativeAdapter):
    def _page(self,invocation,policy,path):
        args=invocation.args;offset=args.get("offset",0);limit=args.get("limit_bytes",min(1024,policy.max_file_bytes))
        if type(offset) is not int or offset<0:raise NativePathRefused("OFFSET_INVALID")
        if type(limit) is not int or not 1<=limit<=policy.max_file_bytes:raise NativePathRefused("PAGE_LIMIT_INVALID")
        for name,pattern in (("expected_sha256",r"[0-9a-f]{64}"),("expected_source_id",r"native-source-v1:[0-9a-f]{64}")):
            if name in args and (type(args[name]) is not str or re.fullmatch(pattern,args[name]) is None):
                raise NativePathRefused("SOURCE_EXPECTATION_INVALID")
        # A whole bounded source is captured twice through the existing verified handle.
        # Pages never populate the legacy full-file preimage/artifact capture seam.
        with verified_read(path,lambda actual:policy.check(actual.as_posix()),buffering=0) as source:
            opened=os.fstat(source.fileno())
            identity=lambda value:tuple(str(getattr(value,key)) for key in
                ("st_dev","st_ino","st_size","st_mtime_ns"))
            def revalidate():
                policy.check(path.as_posix());current=path.stat(follow_symlinks=False);actual=os.fstat(source.fileno())
                if actual.st_nlink>1:raise NativePathRefused("HARDLINK_PATH")
                if (not stat.S_ISREG(actual.st_mode) or identity(opened)!=identity(actual)
                        or identity(actual)!=identity(current)):raise NativePathRefused("OPENED_FILE_CHANGED")
            size=opened.st_size
            if size>policy.max_file_bytes:raise NativePathRefused("FILE_BYTE_LIMIT")
            if 2*(size+1)>policy.max_input_bytes:raise NativePathRefused("INPUT_BYTE_LIMIT")
            if offset>size:raise NativePathRefused("OFFSET_OUT_OF_RANGE")
            input_bytes=0
            def snapshot():
                nonlocal input_bytes
                parts=[];remaining=size+1
                while remaining:
                    requested=min(8192,remaining)
                    block=source.read(requested);input_bytes+=len(block)
                    if not block:break
                    parts.append(block);remaining-=len(block)
                    if len(block)<requested:break
                body=b"".join(parts);revalidate()
                if len(body)!=size:raise NativePathRefused("FILE_CAPTURE_SIZE_CHANGED")
                return body
            raw=snapshot();source.seek(0)
            if snapshot()!=raw:raise NativePathRefused("FILE_BYTES_CHANGED")
            revalidate()
        try:raw.decode("utf-8",errors="strict")
        except UnicodeDecodeError:raise NativePathRefused("INVALID_UTF8_NATIVE_READ") from None
        digest=hashlib.sha256(raw).hexdigest()
        # Stat integers are hashed as decimal strings, never exposed as lossy JSON numbers.
        source_id=_native_source_id_v1(path.relative_to(policy.workspace_root).as_posix(),opened,digest)
        if "expected_sha256" in args and args["expected_sha256"]!=digest:raise NativePathRefused("SOURCE_SHA256_MISMATCH")
        if "expected_source_id" in args and args["expected_source_id"]!=source_id:raise NativePathRefused("SOURCE_ID_MISMATCH")
        if offset<size and raw[offset]&0xc0==0x80:raise NativePathRefused("OFFSET_UTF8_BOUNDARY")
        end=min(size,offset+limit)
        while end>offset and end<size and raw[end]&0xc0==0x80:end-=1
        if offset<size and end==offset:raise NativePathRefused("PAGE_LIMIT_TOO_SMALL")
        text=raw[offset:end].decode("utf-8")
        # LF ends a line; CRLF is preserved verbatim. Lines are 1-based and inclusive
        # over returned bytes; an empty page has a cursor line but no line_end.
        data=dict(schema="native.read_file.page_v1",version=1,source_id=source_id,source_sha256=digest,
            source_bytes=size,byte_start=offset,line_start=raw[:offset].count(b"\n")+1,
            integrity="double_read_sha256",input_bytes=input_bytes)
        def document(count):
            body=text[:count];stop=offset+len(body.encode("utf-8"))
            values=dict(data,text=body,byte_end=stop,line_end=raw[:stop-1].count(b"\n")+1 if stop>offset else None,
                eof=stop==size,next_offset=None if stop==size else stop)
            # ASCII escaping makes wire characters and actual UTF-8 bytes identical.
            return json.dumps(values,ensure_ascii=True,separators=(",",":"),sort_keys=True)
        budget=min(1900,policy.max_output_bytes)
        payload=document(len(text))
        if len(payload)>budget:
            if not text or len(document(1))>budget:raise NativePathRefused("OUTPUT_LIMIT_TOO_SMALL")
            low=1;high=len(text)
            while low<high:
                middle=(low+high+1)//2
                if len(document(middle))<=budget:low=middle
                else:high=middle-1
            if not low and offset<size:raise NativePathRefused("OUTPUT_LIMIT_TOO_SMALL")
            payload=document(low)
        return self._outcome(invocation,payload)

    def invoke(self,invocation):
        self.last_capture=None
        self.last_file_identity=None
        self.invocations.append(invocation)
        policy=None
        try:
            policy=self._policy();path=policy.check(invocation.args.get("path"))
            if not path.is_file():raise NativePathRefused("NOT_A_FILE")
            mode=invocation.args.get("mode","plain")
            if mode not in ("plain","page_v1"):raise NativePathRefused("READ_MODE_INVALID")
            fields={"path","mode","offset","limit_bytes","expected_sha256","expected_source_id"} if mode=="page_v1" else {"path","mode","max_lines"}
            if set(invocation.args)-fields:raise NativePathRefused("READ_ARGUMENT_INVALID")
            if mode=="page_v1":return self._page(invocation,policy,path)
            max_lines=invocation.args.get("max_lines")
            if "max_lines" in invocation.args and (type(max_lines) is not int or max_lines<1):raise NativePathRefused("MAX_LINES_INVALID")
            if policy.max_input_bytes<2:raise NativePathRefused("INPUT_BYTE_LIMIT")
            # Both physical reads, including their EOF sentinels, share the original
            # input limit. A complete result must fit the independent reread too.
            cap=min(policy.max_file_bytes,DEFAULT_NATIVE_FILE_BYTES,
                    max(0,policy.max_input_bytes//2-1),max(1,policy.max_output_bytes-160))
            # Repeated captures must reach the OS instead of replaying a read buffer.
            with verified_read(path,lambda actual:policy.check(actual.as_posix()),buffering=0) as source:
                opened = os.fstat(source.fileno())
                identity = lambda value:dict(device=str(value.st_dev),fileId=str(value.st_ino),size=value.st_size,mtimeNs=value.st_mtime_ns)
                def revalidate():
                    policy.check(path.as_posix())
                    current=path.stat(follow_symlinks=False)
                    actual=os.fstat(source.fileno())
                    if actual.st_nlink>1:raise NativePathRefused("HARDLINK_PATH")
                    if (not stat.S_ISREG(actual.st_mode) or identity(opened)!=identity(actual)
                            or identity(actual)!=identity(current)):
                        raise NativePathRefused("OPENED_FILE_CHANGED")
                    return actual
                captured=source.read(cap+1)
                revalidate()
                if len(captured)<=cap:
                    if len(captured)!=opened.st_size:raise NativePathRefused("FILE_CAPTURE_SIZE_CHANGED")
                    source.seek(0)
                    if source.read(cap+1)!=captured:raise NativePathRefused("FILE_BYTES_CHANGED")
                after=revalidate()
            complete=len(captured)<=cap;raw=captured[:cap]
            # The EOF sentinel is already observed input: it can prove a byte sequence
            # invalid even when the advertised byte prefix ends inside that sequence.
            try:captured.decode("utf-8",errors="strict")
            except UnicodeDecodeError as exc:
                if complete or exc.reason!="unexpected end of data":
                    return self._outcome(invocation,"INVALID_UTF8_NATIVE_READ",failed=True,complete=False,raw=raw)
            try:text=raw.decode("utf-8",errors="strict")
            except UnicodeDecodeError as exc:
                if not complete and exc.reason=="unexpected end of data":
                    raw=raw[:exc.start];text=raw.decode("utf-8",errors="strict")
                else:return self._outcome(invocation,"INVALID_UTF8_NATIVE_READ",failed=True,complete=False,raw=raw)
            if max_lines is not None:
                stop=0
                for _ in range(min(max_lines,len(raw))):
                    found=raw.find(b"\n",stop)
                    if found<0:break
                    stop=found+1
                else:
                    if stop<len(raw):raw=raw[:stop];text=raw.decode("utf-8");complete=False
            self.last_file_identity=identity(after)
            self.last_capture=NativeFileCapture(invocation.attempt_id,path.relative_to(policy.workspace_root).as_posix(),raw,complete)
            if not complete:text="[TRUNCATED_OUTPUT: FILE_OR_OUTPUT_BYTE_LIMIT; remainder not captured]\n"+text
            return self._outcome(invocation,text,complete=complete,raw=raw)
        except (NativePathRefused,OSError) as exc:
            reason=getattr(exc,"code","PATH_UNREADABLE")
            if isinstance(exc,NativePathRefused) and reason=="OUTPUT_BUDGET_ZERO":
                from dataclasses import replace
                return replace(self._outcome(invocation,"",failed=True,complete=False),
                    effect_receipt="native_read:"+invocation.attempt_id+":OUTPUT_BUDGET_ZERO")
            if (invocation.args.get("mode")=="page_v1" and policy is not None
                    and len(("NATIVE_PATH_REFUSED:"+reason).encode())>min(1900,policy.max_output_bytes)):
                # Stable failure code when even refusal details cannot fit; never a clipped page.
                return self._outcome(invocation,"E",failed=True,complete=False)
            return self._refused(invocation,reason)

class NativeTreeAdapter(_NativeAdapter):
    def _walk(self,policy,root,depth,omissions,*,report_depth_limit=True):
        stack=[(root,0)];visited=0
        while stack:
            directory,level=stack.pop()
            try:policy.check(directory.as_posix(),navigate=True)
            except NativePathRefused as exc:omissions.append(dict(path="<scope-filtered>",reason=exc.code));continue
            batch=[]
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        visited+=1
                        if visited>policy.max_entries:
                            omissions.append(dict(path=str(directory.relative_to(policy.workspace_root)),reason="ENTRY_LIMIT"));return
                        batch.append(entry.name)
            except OSError:omissions.append(dict(path=str(directory.relative_to(policy.workspace_root)),reason="DIRECTORY_UNREADABLE"));continue
            for name in sorted(batch):
                target=directory/name;relative=target.relative_to(policy.workspace_root).as_posix()
                try:policy.check(relative,navigate=True)
                except NativePathRefused as exc:omissions.append(dict(path="<scope-filtered>",reason=exc.code));continue
                is_dir=target.is_dir()
                if not is_dir:
                    try:policy.check(relative)
                    except NativePathRefused as exc:omissions.append(dict(path="<scope-filtered>",reason=exc.code));continue
                yield target,is_dir,relative
                if is_dir and level<depth:stack.append((target,level+1))
                elif is_dir and report_depth_limit:omissions.append(dict(path=relative,reason="DEPTH_LIMIT"))
    def invoke(self,invocation):
        self.invocations.append(invocation)
        try:
            policy=self._policy();root=policy.check(invocation.args.get("path","."),navigate=True)
            if root.is_file():
                policy.check(root.as_posix())
                return self._document(invocation,policy,dict(entries=[root.relative_to(policy.workspace_root).as_posix()]),[])
            if not root.is_dir():raise NativePathRefused("NOT_A_DIRECTORY")
            depth=invocation.args.get("depth",4)
            if type(depth) is not int or not 0<=depth<=16:raise NativePathRefused("DEPTH_INVALID")
            omissions=[];entries=[]
            for _,directory,relative in self._walk(policy,root,depth,omissions,report_depth_limit=invocation.tool_id!="list_dir"):entries.append(relative+("/" if directory else ""))
            return self._document(invocation,policy,dict(entries=entries),omissions)
        except (NativePathRefused,OSError) as exc:return self._refused(invocation,getattr(exc,"code","PATH_UNREADABLE"))

class NativeListDirAdapter(NativeTreeAdapter):
    def invoke(self,invocation):
        # The inherited traversal remains bounded and checks each physical entry.
        from dataclasses import replace
        return super().invoke(replace(invocation,args={**invocation.args,"depth":0}))

class NativeGrepAdapter(NativeTreeAdapter):
    def invoke(self,invocation):
        self.invocations.append(invocation)
        try:
            policy=self._policy();root=policy.check(invocation.args.get("path","."),navigate=True)
            pattern=invocation.args.get("pattern")
            if type(pattern) is not str or not pattern or len(pattern.encode())>1024:raise NativePathRefused("PATTERN_INVALID")
            glob=invocation.args.get("glob","*")
            if type(glob) is not str or not glob or len(glob.encode())>256:raise NativePathRefused("GLOB_INVALID")
            regex=re.compile(pattern);omissions=[];hits=[];total=0;files=0
            targets=((root,False,root.relative_to(policy.workspace_root).as_posix()),) if root.is_file() else self._walk(policy,root,16,omissions)
            for target,directory,relative in targets:
                if directory:continue
                if not (fnmatch.fnmatch(relative,glob) or fnmatch.fnmatch(target.name,glob)):continue
                files+=1
                if files>policy.max_files:omissions.append(dict(path=relative,reason="FILE_COUNT_LIMIT"));break
                if total>=policy.max_input_bytes:omissions.append(dict(path=relative,reason="INPUT_BYTE_LIMIT"));break
                policy.check(relative)
                cap=min(policy.max_file_bytes,max(0,policy.max_input_bytes-total-1))
                try:
                    with verified_read(target,lambda actual:policy.check(actual.as_posix())) as source:
                        captured=source.read(cap+1)
                except OSError:omissions.append(dict(path=relative,reason="FILE_UNREADABLE"));continue
                total+=len(captured)
                raw=captured[:cap]
                if len(captured)>cap:omissions.append(dict(path=relative,reason="FILE_BYTE_LIMIT" if cap==policy.max_file_bytes else "INPUT_BYTE_LIMIT"))
                try:text=raw.decode("utf-8",errors="strict")
                except UnicodeDecodeError:omissions.append(dict(path=relative,reason="INVALID_UTF8"));continue
                for number,line in enumerate(text.splitlines(),1):
                    if regex.search(line):hits.append(dict(path=relative,line=number,preview=line[:200]))
                    if len(hits)>=500:omissions.append(dict(path=relative,reason="HIT_LIMIT"));break
                if len(hits)>=500:break
            return self._document(invocation,policy,dict(hits=hits),omissions,total)
        except (NativePathRefused,OSError,re.error) as exc:return self._refused(invocation,getattr(exc,"code","PATTERN_OR_PATH_INVALID"))

class NativeWriteAdapter(_NativeAdapter):
    def __init__(self,*,workspace_root,policy,wrapped,journal=None):
        super().__init__(workspace_root=workspace_root,policy=policy)
        self.wrapped=wrapped
        self.journal=journal
        self.preimage_check=None
    def _witness(self,target):
        # G10-B2: a hardlink witness pins the verified preimage inode across the
        # recheck-to-publish window; the surviving link stays readable after os.replace.
        descriptor,name=tempfile.mkstemp(prefix=".zonghe-witness-",dir=target.parent)
        os.close(descriptor);os.unlink(name)
        os.link(target,name)
        return name
    @staticmethod
    def _witness_sha(name,policy):
        with open(name,"rb") as survived:return hashlib.sha256(survived.read(policy.max_file_bytes+1)).hexdigest()
    @staticmethod
    def _discard_witness(name):
        try:
            # Do not follow a changed parent to clean up an unrelated file.
            reject_reparse_segments(Path(name))
            if os.path.lexists(name):os.unlink(name)
        except (OSError,NativePathRefused):pass
    def invoke(self,invocation):
        self.invocations.append(invocation)
        try:
            policy=self._policy()
            paths=[]
            for name in ("path","new_path"):
                if name=="new_path" and invocation.tool_id!="move_path":continue
                target=policy.check(invocation.args.get(name),write=True)
                if target.is_file() and target.stat().st_size>policy.max_file_bytes:raise NativePathRefused("WRITE_PREIMAGE_BYTE_LIMIT")
                paths.append(target.relative_to(policy.workspace_root).as_posix())
            journal=self.journal() if callable(self.journal) else self.journal
            if journal is not None and not journal.preimages_unchanged(self.workspace_root,paths):
                raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
            if self.preimage_check is not None and not self.preimage_check():
                raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
            if invocation.tool_id=="apply_patch":return self._patch(invocation,policy,target)
            return self.wrapped.invoke(invocation)
        except (NativePathRefused,OSError) as exc:return self._refused(invocation,getattr(exc,"code","PATH_UNREADABLE"))

    def _patch(self,invocation,policy,target):
        args=dict(invocation.args);op=args.get("op")
        if op=="splice":return self._splice(invocation,policy,target)
        if op not in {"create","replace","delete"} or set(args)!=(
                {"op","path"} if op=="delete" else {"op","path","content"}):
            raise NativePathRefused("PATCH_SCHEMA_INVALID")
        if op!="delete" and type(args["content"]) is not str:
            raise NativePathRefused("PATCH_SCHEMA_INVALID")
        content=None if op=="delete" else args["content"].encode("utf-8")
        if content is not None and len(content)>policy.max_file_bytes:
            raise NativePathRefused("PATCH_BYTE_LIMIT")
        if target.exists() and not target.is_file():raise NativePathRefused("NOT_A_FILE")
        exists=target.exists()
        if op=="create" and exists:raise NativePathRefused("CREATE_TARGET_EXISTS")
        if op in {"replace","delete"} and not exists:raise NativePathRefused("PATCH_TARGET_MISSING")
        before=None
        if exists:
            with verified_read(target,lambda actual:policy.check(actual.as_posix(),write=True)) as source:
                before=source.read(policy.max_file_bytes+1)
            if len(before)>policy.max_file_bytes:raise NativePathRefused("WRITE_PREIMAGE_BYTE_LIMIT")
        before_sha=None if before is None else hashlib.sha256(before).hexdigest()

        def recheck():
            policy.check(target.as_posix(),write=True)
            if target.exists()!=exists:raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
            if exists:
                with verified_read(target,lambda actual:policy.check(actual.as_posix(),write=True)) as source:
                    current=source.read(policy.max_file_bytes+1)
                if hashlib.sha256(current).hexdigest()!=before_sha:raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
            journal=self.journal() if callable(self.journal) else self.journal
            relative=target.relative_to(policy.workspace_root).as_posix()
            if journal is not None and not journal.preimages_unchanged(self.workspace_root,[relative]):
                raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
            if self.preimage_check is not None and not self.preimage_check():
                raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
        relative=target.relative_to(policy.workspace_root).as_posix()
        after_sha=None if content is None else hashlib.sha256(content).hexdigest()
        payload=json.dumps(dict(path=relative,op=op,before_sha256=before_sha,after_sha256=after_sha),sort_keys=True)
        mutation_started=False
        witness=None
        try:
            if op=="delete":
                recheck()
                # G10-B2 publication CAS: pin the verified preimage inode before the
                # unlink, so an external in-place write inside this window mismatches
                # the surviving witness bytes (NATIVE_PATCH_PREIMAGE_RACED) instead of
                # being destroyed. Residual: a swap between the inode check and the
                # unlink is a sub-microsecond window needing renameat2/oplocks
                # (non-portable); out of scope for B2, same class as the replace branch.
                mutation_started=True
                witness=self._witness(target)
                pinned=os.stat(target,follow_symlinks=False);held=os.stat(witness,follow_symlinks=False)
                if (pinned.st_dev,pinned.st_ino)!=(held.st_dev,held.st_ino):
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                target.unlink()
                if self._witness_sha(witness,policy)!=before_sha:
                    raise NativePathRefused("NATIVE_PATCH_PREIMAGE_RACED")
            else:
                if not target.parent.exists():mutation_started=True
                target.parent.mkdir(parents=True,exist_ok=True)
                policy.check(target.as_posix(),write=True)
                descriptor,temporary=tempfile.mkstemp(prefix=".zonghe-patch-",dir=target.parent)
                mutation_started=True
                try:
                    with os.fdopen(descriptor,"wb") as output:
                        output.write(content);output.flush();os.fsync(output.fileno())
                    recheck()
                    if op=="create":
                        # A create may not overwrite a file that appeared since admission.
                        with target.open("xb") as output:
                            output.write(content);output.flush();os.fsync(output.fileno())
                    else:
                        # G10-B2 publication CAS (as in the delete branch). Residual: a swap
                        # between the inode check and os.replace is a sub-microsecond window
                        # needing renameat2/oplocks (non-portable); out of scope for B2.
                        witness=self._witness(target)
                        pinned=os.stat(target,follow_symlinks=False);held=os.stat(witness,follow_symlinks=False)
                        if (pinned.st_dev,pinned.st_ino)!=(held.st_dev,held.st_ino):
                            raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                        os.replace(temporary,target)
                        if self._witness_sha(witness,policy)!=before_sha:
                            raise NativePathRefused("NATIVE_PATCH_PREIMAGE_RACED")
                finally:
                    # Do not follow a changed parent to clean up an unrelated file.
                    reject_reparse_segments(Path(temporary))
                    if os.path.exists(temporary):os.unlink(temporary)
        except (OSError,NativePathRefused) as exc:
            if not mutation_started:raise
            reason=getattr(exc,"code","PATCH_IO_OUTCOME_UNKNOWN")
            diagnostic="NATIVE_PATCH_UNKNOWN:"+reason
            return ToolOutcome(attempt_id=invocation.attempt_id,payload=diagnostic,
                payload_digest=hashlib.sha256(diagnostic.encode()).hexdigest(),failed=True,
                outcome_unknown=True,effect_receipt="native_patch_uncertain:"+invocation.attempt_id,
                affected_paths=(relative,),capture_complete=False)
        finally:
            if witness is not None:self._discard_witness(witness)
        return ToolOutcome(attempt_id=invocation.attempt_id,payload=payload,
            payload_digest=hashlib.sha256(payload.encode()).hexdigest(),
            effect_receipt="native_patch:"+invocation.attempt_id,affected_paths=(relative,))

    def _splice(self,invocation,policy,target):
        args=invocation.args
        if set(args)!={"op","path","expected_sha256","expected_source_id","start_byte","delete_bytes","content"}:
            raise NativePathRefused("PATCH_SCHEMA_INVALID")
        raw_path=args["path"]
        if (type(raw_path) is not str or not raw_path or Path(raw_path).is_absolute()
                or PureWindowsPath(raw_path).anchor or ":" in raw_path or ".." in Path(raw_path).parts):
            raise NativePathRefused("PATCH_RELATIVE_PATH_REQUIRED")
        for name,pattern in (("expected_sha256",r"[0-9a-f]{64}"),
                             ("expected_source_id",r"native-source-v1:[0-9a-f]{64}")):
            if type(args[name]) is not str or re.fullmatch(pattern,args[name]) is None:
                raise NativePathRefused("SOURCE_EXPECTATION_INVALID")
        start,deleted=args["start_byte"],args["delete_bytes"]
        if type(start) is not int or type(deleted) is not int or start<0 or deleted<0:
            raise NativePathRefused("PATCH_RANGE_INVALID")
        if type(args["content"]) is not str:raise NativePathRefused("PATCH_SCHEMA_INVALID")
        try:replacement=args["content"].encode("utf-8",errors="strict")
        except UnicodeEncodeError:raise NativePathRefused("PATCH_UTF8_INVALID") from None
        if not deleted and not replacement:raise NativePathRefused("PATCH_EMPTY_EDIT")
        initial=target.stat(follow_symlinks=False)
        if not stat.S_ISREG(initial.st_mode):raise NativePathRefused("NOT_A_FILE")
        size=initial.st_size
        if size>policy.max_file_bytes:raise NativePathRefused("WRITE_PREIMAGE_BYTE_LIMIT")
        # Two own reads, each with a sentinel; journal IO has separate existing bounds.
        if 2*(size+1)>policy.max_input_bytes:raise NativePathRefused("INPUT_BYTE_LIMIT")
        if len(replacement)>policy.max_file_bytes:raise NativePathRefused("PATCH_BYTE_LIMIT")
        relative=target.relative_to(policy.workspace_root).as_posix()
        identity=lambda value:tuple(str(getattr(value,key)) for key in ("st_dev","st_ino","st_size","st_mtime_ns"))
        def snapshot():
            with verified_read(target,lambda actual:policy.check(actual.as_posix(),write=True),buffering=0) as source:
                opened=os.fstat(source.fileno())
                if not stat.S_ISREG(opened.st_mode) or identity(opened)!=identity(initial):
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                body=source.read(size+1)
                after=os.fstat(source.fileno());current=target.stat(follow_symlinks=False)
                if len(body)!=size or identity(opened)!=identity(after) or identity(after)!=identity(current):
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                return body,opened
        before,opened=snapshot();before_sha=hashlib.sha256(before).hexdigest()
        if before_sha!=args["expected_sha256"]:raise NativePathRefused("SOURCE_SHA256_MISMATCH")
        if _native_source_id_v1(relative,opened,before_sha)!=args["expected_source_id"]:
            raise NativePathRefused("SOURCE_ID_MISMATCH")
        try:before.decode("utf-8",errors="strict")
        except UnicodeDecodeError:raise NativePathRefused("PATCH_UTF8_INVALID") from None
        end=start+deleted
        if end>size:raise NativePathRefused("PATCH_RANGE_INVALID")
        if any(point<size and before[point]&0xc0==0x80 for point in (start,end)):
            raise NativePathRefused("PATCH_UTF8_BOUNDARY")
        content=before[:start]+replacement+before[end:]
        if len(content)>policy.max_file_bytes:raise NativePathRefused("PATCH_BYTE_LIMIT")
        payload=json.dumps(dict(path=relative,op="splice",before_sha256=before_sha,
                               after_sha256=hashlib.sha256(content).hexdigest()),sort_keys=True)
        mutation_started=False
        witness=None
        try:
            descriptor,temporary=tempfile.mkstemp(prefix=".zonghe-patch-",dir=target.parent)
            mutation_started=True
            try:
                with os.fdopen(descriptor,"wb") as output:
                    output.write(content);output.flush();os.fsync(output.fileno())
                # Admission checks run before the final recheck so that, after the recheck,
                # only the witness publication CAS below observes the target.
                journal=self.journal() if callable(self.journal) else self.journal
                if journal is not None and not journal.preimages_unchanged(self.workspace_root,[relative]):
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                if self.preimage_check is not None and not self.preimage_check():
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                current,state=snapshot()
                current_sha=hashlib.sha256(current).hexdigest()
                if current_sha!=before_sha or _native_source_id_v1(relative,state,current_sha)!=args["expected_source_id"]:
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                # G10-B2 publication CAS: os.link pins the verified preimage inode. A link
                # failure (target gone, filesystem without hardlinks) refuses fail-closed,
                # and a target swapped after the recheck mismatches the witness inode.
                witness=self._witness(target)
                pinned=os.stat(target,follow_symlinks=False);held=os.stat(witness,follow_symlinks=False)
                if (pinned.st_dev,pinned.st_ino)!=(held.st_dev,held.st_ino):
                    raise NativePathRefused("WRITE_PREIMAGE_CHANGED")
                # Residual: a swap between this stat and os.replace is a sub-microsecond
                # window needing renameat2/oplocks (non-portable); out of scope for B2.
                os.replace(temporary,target)
                # The witness still holds the verified old inode's bytes: a mismatch proves
                # an in-place external write raced the window, so never claim applied.
                if self._witness_sha(witness,policy)!=before_sha:
                    raise NativePathRefused("NATIVE_PATCH_PREIMAGE_RACED")
            finally:
                reject_reparse_segments(Path(temporary))
                if os.path.exists(temporary):os.unlink(temporary)
        except (OSError,NativePathRefused) as exc:
            if not mutation_started:raise
            diagnostic="NATIVE_PATCH_UNKNOWN:"+getattr(exc,"code","PATCH_IO_OUTCOME_UNKNOWN")
            return ToolOutcome(attempt_id=invocation.attempt_id,payload=diagnostic,
                payload_digest=hashlib.sha256(diagnostic.encode()).hexdigest(),failed=True,
                outcome_unknown=True,effect_receipt="native_patch_uncertain:"+invocation.attempt_id,
                affected_paths=(relative,),capture_complete=False)
        finally:
            if witness is not None:self._discard_witness(witness)
        return ToolOutcome(attempt_id=invocation.attempt_id,payload=payload,
            payload_digest=hashlib.sha256(payload.encode()).hexdigest(),
            effect_receipt="native_patch:"+invocation.attempt_id,affected_paths=(relative,))


class NativeFixedWriteAdapter(_NativeAdapter):
    def __init__(self,*,workspace_root,policy,wrapped):super().__init__(workspace_root=workspace_root,policy=policy);self.wrapped=wrapped
    def invoke(self,invocation):
        self.invocations.append(invocation)
        try:
            policy=self._policy();target=policy.check(str(self.wrapped.path),write=True)
            if target.is_file() and target.stat().st_size>policy.max_file_bytes:raise NativePathRefused("WRITE_PREIMAGE_BYTE_LIMIT")
            return self.wrapped.invoke(invocation)
        except (NativePathRefused,OSError) as exc:return self._refused(invocation,getattr(exc,"code","PATH_UNREADABLE"))
