#!/usr/bin/env python3
"""Read-only mirror of a WordPress site's CODE over FTP, FTPS or SFTP.

It never uploads, deletes, renames or changes permissions. It only lists
folders and downloads files.

What it does:
  1. Walks the remote tree and writes manifest.json: every file with size,
     mtime and unix permissions (when the server reports them). This includes
     media and backups that are NOT downloaded, so local_scan.py can still
     flag .php files in uploads, public backups, world-writable files, etc.
  2. Downloads code and config files (php, js, htaccess, ini, json, txt,
     svg, ...) and skips media, archives and anything above --max-size.
  3. Resumes: files already present with the same size are skipped.

Credentials are read from an INI file (recommended) or environment
variables, never from the command line (it would end up in shell history):

  # C:/Users/you/.wp-audit/mysite.ini   (keep it OUTSIDE the project)
  [server]
  protocol = ftps          ; ftps (explicit TLS), ftp (plain), sftp
  host = ftp.example.com
  port = 21
  user = audit@example.com
  password = ...
  remote_root = /public_html

  python ftp_pull.py --creds C:/Users/you/.wp-audit/mysite.ini --dest ./audit/mirror

Env alternative: WPA_PROTOCOL, WPA_HOST, WPA_PORT, WPA_USER, WPA_PASS, WPA_ROOT.

SFTP needs `pip install paramiko`. Plain FTP sends the password unencrypted:
the script refuses it unless --allow-plain is given, and records a finding.
"""

from __future__ import annotations

import argparse
import configparser
import ftplib
import json
import os
import posixpath
import queue
import re
import socket
import ssl
import stat as statmod
import sys
import threading
import time
import datetime as dt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Findings  # noqa: E402

CODE_EXT = {
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar", ".pht", ".phps", ".inc", ".module",
    ".js", ".mjs", ".cjs", ".json", ".htaccess", ".htpasswd", ".ini", ".user.ini", ".txt", ".md", ".xml", ".css",
    ".html", ".htm", ".shtml", ".svg", ".twig", ".tpl", ".sh", ".py", ".pl", ".cgi", ".asp", ".aspx", ".jsp",
    ".env", ".log", ".yml", ".yaml", ".conf", ".lock", ".sql", ".bak", ".old", ".orig", ".save", ".swp", ".dist", ".ico",
}
# .ico is included on purpose: a classic backdoor hides PHP in fake favicon .ico files.
MEDIA_EXT = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".bmp", ".tif", ".tiff", ".heic", ".mp4", ".mov", ".avi", ".webm",
    ".mkv", ".mp3", ".wav", ".ogg", ".m4a", ".flac", ".pdf", ".psd", ".ai", ".eps", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".zip", ".gz", ".tgz", ".bz2", ".7z", ".rar", ".tar", ".wpress", ".daf", ".jpa", ".docx", ".xlsx", ".pptx", ".doc", ".xls",
}
SKIP_DIRS_DEFAULT = {"cache", "node_modules", ".git", ".svn", "wflogs-old", "ai1wm-backups", "updraft", "backups-dup-lite",
                     "et-cache", "litespeed", "w3tc-config"}
# Folders where every file must be listed but large media never downloaded.
LIST_ONLY_ROOTS = ("wp-content/uploads",)


def ext_of(name):
    low = name.lower()
    if low in (".htaccess", ".user.ini", ".env", ".htpasswd"):
        return low
    if low.endswith(".user.ini"):
        return ".user.ini"
    return os.path.splitext(low)[1]


def should_download(relpath, size, max_size, uploads_code_only=True):
    name = posixpath.basename(relpath)
    ext = ext_of(name)
    if size is not None and size > max_size:
        return False
    if ext in MEDIA_EXT:
        # Media/archives stay on the server but are still in the manifest, so
        # backups and odd files are reported without downloading them.
        return False
    if ext in CODE_EXT or name.startswith(".") or ext == "":
        return True
    return False


# --------------------------------------------------------------------------- #
# Credentials
# --------------------------------------------------------------------------- #

def load_creds(path):
    c = {}
    if path:
        cp = configparser.ConfigParser(interpolation=None)
        if not cp.read(path, encoding="utf-8"):
            raise SystemExit("Cannot read credentials file: {}".format(path))
        sec = cp[cp.sections()[0]] if cp.sections() else {}
        c = {k.lower(): v.strip() for k, v in sec.items()}
    env = {"protocol": "WPA_PROTOCOL", "host": "WPA_HOST", "port": "WPA_PORT", "user": "WPA_USER",
           "password": "WPA_PASS", "remote_root": "WPA_ROOT"}
    for k, e in env.items():
        if not c.get(k) and os.environ.get(e):
            c[k] = os.environ[e]
    if not c.get("host") or not c.get("user"):
        raise SystemExit("Missing host/user. Use --creds <file.ini> or WPA_* environment variables.")
    c.setdefault("protocol", "ftps")
    c["protocol"] = c["protocol"].lower()
    c.setdefault("remote_root", "/")
    if not c.get("port"):
        c["port"] = "22" if c["protocol"] == "sftp" else "21"
    return c


# --------------------------------------------------------------------------- #
# Clients
# --------------------------------------------------------------------------- #

class FtpClient:
    def __init__(self, creds, tls, timeout=60, insecure_tls=False):
        self.creds = creds
        self.tls = tls
        self.timeout = timeout
        self.insecure_tls = insecure_tls
        self.ftp = None
        self.has_mlsd = None
        self.connect()

    def connect(self):
        c = self.creds
        if self.tls:
            ctx = ssl.create_default_context()
            if self.insecure_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ftp = ftplib.FTP_TLS(context=ctx, timeout=self.timeout)
        else:
            ftp = ftplib.FTP(timeout=self.timeout)
        ftp.connect(c["host"], int(c["port"]))
        ftp.login(c["user"], c.get("password", ""))
        if self.tls:
            ftp.prot_p()
        ftp.set_pasv(True)
        try:
            ftp.sendcmd("TYPE I")
        except Exception:
            pass
        self.ftp = ftp

    def close(self):
        try:
            self.ftp.quit()
        except Exception:
            try:
                self.ftp.close()
            except Exception:
                pass

    def listdir(self, path):
        """Yield (name, is_dir, size, mtime_iso, mode_str)."""
        if self.has_mlsd is not False:
            try:
                out = []
                for name, facts in self.ftp.mlsd(path, facts=["type", "size", "modify", "unix.mode", "perm"]):
                    t = facts.get("type", "")
                    if name in (".", "..") or t in ("cdir", "pdir"):
                        continue
                    is_dir = t == "dir"
                    is_link = t.startswith("OS.unix=slink")
                    size = int(facts["size"]) if facts.get("size", "").isdigit() else None
                    mod = facts.get("modify")
                    mtime = None
                    if mod and len(mod) >= 14:
                        mtime = "{}-{}-{}T{}:{}:{}".format(mod[0:4], mod[4:6], mod[6:8], mod[8:10], mod[10:12], mod[12:14])
                    mode = facts.get("unix.mode")
                    out.append((name, is_dir and not is_link, size, mtime, mode))
                self.has_mlsd = True
                return out
            except ftplib.error_perm:
                if self.has_mlsd is None:
                    self.has_mlsd = False  # server has no MLSD: use LIST from now on
                else:
                    raise
        lines = []
        self.ftp.retrlines("LIST -a " + path if path else "LIST -a", lines.append)
        out = []
        for ln in lines:
            m = re.match(r"^([\-dlcbps])([rwxsStT\-]{9})\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\w{3}\s+\d{1,2}\s+[\d:]{4,5})\s+(.+)$", ln)
            if not m:
                continue
            kind, perms, size, date, name = m.groups()
            if name in (".", ".."):
                continue
            if kind == "l":
                name = name.split(" -> ")[0]
            out.append((name, kind == "d", int(size), date, perms_to_octal(perms)))
        return out

    def get(self, rpath, lpath):
        tmp = lpath + ".part"
        with open(tmp, "wb") as fh:
            self.ftp.retrbinary("RETR " + rpath, fh.write, blocksize=65536)
        os.replace(tmp, lpath)


class SftpClient:
    def __init__(self, creds, timeout=60, **_):
        try:
            import paramiko  # noqa: F401
        except ImportError:
            raise SystemExit("SFTP needs paramiko. Install it with: python -m pip install paramiko  (ask the user first)")
        import paramiko
        self.paramiko = paramiko
        self.creds = creds
        self.timeout = timeout
        self.connect()

    def connect(self):
        c = self.creds
        self.transport = self.paramiko.Transport((c["host"], int(c["port"])))
        self.transport.banner_timeout = self.timeout
        key = c.get("key_file")
        if key:
            pkey = self.paramiko.RSAKey.from_private_key_file(key, password=c.get("key_passphrase") or None)
            self.transport.connect(username=c["user"], pkey=pkey)
        else:
            self.transport.connect(username=c["user"], password=c.get("password", ""))
        self.sftp = self.paramiko.SFTPClient.from_transport(self.transport)

    def close(self):
        try:
            self.sftp.close()
            self.transport.close()
        except Exception:
            pass

    def listdir(self, path):
        out = []
        for a in self.sftp.listdir_attr(path or "."):
            mode = a.st_mode or 0
            is_dir = statmod.S_ISDIR(mode)
            mtime = dt.datetime.utcfromtimestamp(a.st_mtime).isoformat() if a.st_mtime else None
            out.append((a.filename, is_dir and not statmod.S_ISLNK(mode), a.st_size, mtime, oct(mode & 0o7777)[2:].zfill(4)))
        return out

    def get(self, rpath, lpath):
        tmp = lpath + ".part"
        self.sftp.get(rpath, tmp)
        os.replace(tmp, lpath)


def perms_to_octal(p):
    if not p or len(p) < 9:
        return None
    val = 0
    for i, ch in enumerate(p[:9]):
        if ch not in "-ST":
            val |= 1 << (8 - i)
    return oct(val)[2:].zfill(4)


def make_client(creds, args):
    proto = creds["protocol"]
    if proto == "sftp":
        return SftpClient(creds, timeout=args.timeout), "sftp"
    if proto in ("ftps", "auto"):
        try:
            return FtpClient(creds, tls=True, timeout=args.timeout, insecure_tls=args.insecure_tls), "ftps"
        except (ftplib.error_perm, ssl.SSLError, ftplib.error_reply, OSError) as e:
            if proto == "ftps" and not args.allow_plain:
                raise SystemExit("FTPS failed ({}). If the host has no TLS, re-run with --allow-plain (password travels unencrypted), "
                                 "or use --insecure-tls if the certificate is self-signed / for another hostname.".format(e))
            print("FTPS failed ({}); falling back to plain FTP.".format(e), file=sys.stderr)
    if proto in ("ftp", "auto", "ftps"):
        if not args.allow_plain:
            raise SystemExit("Plain FTP refused: the password would be sent unencrypted. Prefer SFTP/FTPS, or pass --allow-plain.")
        return FtpClient(creds, tls=False, timeout=args.timeout), "ftp"
    raise SystemExit("Unknown protocol {}".format(proto))


# --------------------------------------------------------------------------- #
# Walk + download
# --------------------------------------------------------------------------- #

def walk(client, root, skip_dirs, max_files, only):
    """Breadth-first listing. Returns list of entries."""
    entries = []
    dirs = [""]
    seen = set()
    while dirs:
        relp = dirs.pop(0)
        rpath = posixpath.join(root, relp) if relp else root
        if rpath in seen:
            continue
        seen.add(rpath)
        try:
            items = client.listdir(rpath)
        except Exception as e:
            entries.append({"path": relp + "/", "type": "dir", "error": str(e)[:200]})
            continue
        for name, is_dir, size, mtime, mode in items:
            childrel = posixpath.join(relp, name) if relp else name
            if only and not any(childrel == o or childrel.startswith(o.rstrip("/") + "/") or o.startswith(childrel + "/") for o in only):
                continue
            if is_dir:
                entries.append({"path": childrel + "/", "type": "dir", "mtime": mtime, "mode": mode})
                if name in skip_dirs and not childrel.startswith("wp-content/uploads"):
                    entries[-1]["skipped"] = True
                    continue
                dirs.append(childrel)
            else:
                entries.append({"path": childrel, "type": "file", "size": size, "mtime": mtime, "mode": mode})
        if len(entries) > max_files:
            print("Stopping listing at {} entries (--max-files).".format(max_files), file=sys.stderr)
            break
        if len(seen) % 200 == 0:
            print("  listed {} folders, {} entries...".format(len(seen), len(entries)), file=sys.stderr)
    return entries


def download_all(creds, args, root, todo, dest, proto):
    q = queue.Queue()
    for e in todo:
        q.put(e)
    done = {"ok": 0, "fail": 0}
    lock = threading.Lock()
    errors = []

    def worker():
        try:
            client, _ = make_client(creds, args)
        except SystemExit as e:
            with lock:
                errors.append(str(e))
            return
        while True:
            try:
                e = q.get_nowait()
            except queue.Empty:
                break
            rpath = posixpath.join(root, e["path"])
            lpath = os.path.join(dest, *e["path"].split("/"))
            os.makedirs(os.path.dirname(lpath), exist_ok=True)
            for attempt in range(3):
                try:
                    client.get(rpath, lpath)
                    with lock:
                        done["ok"] += 1
                        if (done["ok"] + done["fail"]) % 250 == 0:
                            print("  downloaded {}/{}".format(done["ok"] + done["fail"], len(todo)), file=sys.stderr)
                    break
                except Exception as ex:
                    if attempt == 2:
                        with lock:
                            done["fail"] += 1
                            errors.append("{}: {}".format(e["path"], ex))
                    else:
                        time.sleep(1.5)
                        try:
                            client.close()
                            client, _ = make_client(creds, args)
                        except Exception:
                            pass
        client.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, args.workers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return done, errors


def main():
    ap = argparse.ArgumentParser(description="Read-only FTP/FTPS/SFTP mirror of WordPress code + full file manifest.")
    ap.add_argument("--creds", help="INI file with protocol/host/port/user/password/remote_root")
    ap.add_argument("--dest", required=True, help="Local folder for the mirror (outside any git repo)")
    ap.add_argument("--remote-root", help="Override remote_root (e.g. /public_html or /domains/x.com/public_html)")
    ap.add_argument("--list-only", action="store_true", help="Only write the manifest, download nothing")
    ap.add_argument("--only", action="append", default=[], help="Limit to these relative paths (repeatable), e.g. --only wp-content/plugins")
    ap.add_argument("--max-size", type=int, default=3_000_000, help="Skip files larger than this many bytes (default 3 MB)")
    ap.add_argument("--max-files", type=int, default=400_000)
    ap.add_argument("--workers", type=int, default=4, help="Parallel connections (default 4; many hosts allow 4-8)")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--allow-plain", action="store_true", help="Allow unencrypted FTP")
    ap.add_argument("--insecure-tls", action="store_true", help="Accept self-signed/mismatched FTPS certificate")
    ap.add_argument("--include-skipped-dirs", action="store_true", help="Also descend into cache/backup folders")
    ap.add_argument("--out", help="Findings JSON (transport findings, e.g. plain FTP accepted)")
    args = ap.parse_args()

    creds = load_creds(args.creds)
    root = args.remote_root or creds.get("remote_root") or "/"
    os.makedirs(args.dest, exist_ok=True)
    f = Findings("ftp_pull", "{}://{}{}".format(creds["protocol"], creds["host"], root))

    print("Connecting to {} ({})...".format(creds["host"], creds["protocol"]), file=sys.stderr)
    client, proto = make_client(creds, args)
    if proto == "ftp":
        f.add("transport-plain-ftp", "15", "high", "Server accepted plain FTP (password sent unencrypted)",
              "Connected with protocol=ftp to {}".format(creds["host"]),
              "Use SFTP or FTPS; disable plain FTP in the hosting panel if possible; rotate the FTP password after the audit.")
    f.inventory["protocol_used"] = proto

    # auto-detect WordPress root if remote_root has no wp-config.php
    top = [n for n, *_ in client.listdir(root)]
    if "wp-config.php" not in top and "wp-includes" not in top:
        for cand in ("public_html", "www", "htdocs", "httpdocs", "html", "web"):
            if cand in top:
                sub = [n for n, *_ in client.listdir(posixpath.join(root, cand))]
                if "wp-includes" in sub or "wp-config.php" in sub:
                    print("WordPress found in {}/{}".format(root.rstrip("/"), cand), file=sys.stderr)
                    root = posixpath.join(root, cand)
                    break
    # wp-config.php one level above the web root is a supported WP layout
    try:
        parent = posixpath.dirname(root.rstrip("/")) or "/"
        if parent != root:
            above = [n for n, *_ in client.listdir(parent)]
            if "wp-config.php" in above:
                f.inventory["wp_config_above_root"] = True
    except Exception:
        pass

    skip = set() if args.include_skipped_dirs else SKIP_DIRS_DEFAULT
    print("Listing {} (this can take a while on big sites)...".format(root), file=sys.stderr)
    t0 = time.time()
    entries = walk(client, root, skip, args.max_files, args.only)
    client.close()
    files = [e for e in entries if e["type"] == "file"]
    manifest = {
        "host": creds["host"], "protocol": proto, "remote_root": root,
        "generated": dt.datetime.now().isoformat(timespec="seconds"),
        "listing_seconds": round(time.time() - t0, 1), "entries": entries,
    }
    manifest_path = os.path.join(os.path.dirname(os.path.abspath(args.dest)), "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1)
    print("Manifest: {} files, {} folders".format(len(files), len(entries) - len(files)), file=sys.stderr)

    if not args.list_only:
        todo = []
        for e in files:
            if not should_download(e["path"], e.get("size"), args.max_size):
                continue
            lpath = os.path.join(args.dest, *e["path"].split("/"))
            if os.path.exists(lpath) and e.get("size") is not None and os.path.getsize(lpath) == e["size"]:
                continue
            todo.append(e)
        total = sum((e.get("size") or 0) for e in todo)
        print("Downloading {} files ({:.1f} MB) with {} workers...".format(len(todo), total / 1e6, args.workers), file=sys.stderr)
        done, errors = download_all(creds, args, root, todo, args.dest, proto)
        print("Downloaded ok={} failed={}".format(done["ok"], done["fail"]), file=sys.stderr)
        if errors:
            f.note("{} download errors, first: {}".format(len(errors), errors[0][:200]))
        f.inventory["downloaded"] = done

    f.inventory["files_listed"] = len(files)
    f.inventory["manifest"] = manifest_path
    f.write(args.out)
    print("Mirror: {}\nManifest: {}".format(os.path.abspath(args.dest), f.inventory["manifest"]))


if __name__ == "__main__":
    main()
