#!/usr/bin/env python3
# meta_dump2json.py

import argparse
import json
import os
import stat
import sys
import time
import platform
import hashlib
from pathlib import Path
from datetime import datetime, timezone, timedelta

# ===== Constants =====
SCHEMA_VERSION = "dm-meta-sync/v1"

# ===== UID/GID helpers =====
# Optional name lookups for readability in the dump
try:
  import pwd, grp  # POSIX only
except Exception:
  pwd = None
  grp = None

def _user_name(uid):
  if pwd is None:
    return None
  try:
    return pwd.getpwuid(uid).pw_name
  except KeyError:
    return None

def _group_name(gid):
  if grp is None:
    return None
  try:
    return grp.getgrgid(gid).gr_name
  except KeyError:
    return None


# ===== File type mapping =====
FILE_TYPE_MAP = {
  stat.S_IFDIR: "dir",
  stat.S_IFREG: "file",
  stat.S_IFLNK: "symlink",
  # You can add more if you want to handle them explicitly:
  # stat.S_IFSOCK: "socket",
  # stat.S_IFBLK: "blockdev",
  # stat.S_IFCHR: "chardev",
  # stat.S_IFIFO: "fifo",
}

def _entry_type_from_mode(st_mode: int) -> str:
  """
  Return a human-readable file type string based on st_mode.
  Falls back to 'other' if type is not in FILE_TYPE_MAP.
  """
  ftype_bits = stat.S_IFMT(st_mode)  # mask out permission bits
  return FILE_TYPE_MAP.get(ftype_bits, "other")

# =======================================
def _file_hash(path, algo="sha256", chunk_size=1024*1024):
  """Return hex digest of file contents."""
  h = hashlib.new(algo)
  with open(path, "rb") as f:
    for chunk in iter(lambda: f.read(chunk_size), b""):
      h.update(chunk)
  return h.hexdigest()
  

#def _ns_to_iso(ns: int) -> str | None: # introduced in Python 3.10.
def _ns_to_iso(ns: int):
  """Convert nanoseconds since epoch to ISO‑8601 UTC string."""
  if ns is None:
    return None
  return datetime.fromtimestamp(ns / 1_000_000_000, tz=timezone.utc).isoformat()


# ===== Directory walker =====
def _walk_entries(root: Path, follow_symlinks=False, hash_algo=None, noatime=False):
  """Yield metadata dicts for all entries under root."""
  # Depth‑first search using scandir for speed; do not follow symlinks by default.
  stack = [root]
  root = root.resolve()
  while stack:
    current = stack.pop()
    try:
      with os.scandir(current) as it:
        for entry in it:
          try:
            #st = entry.lstat() if not follow_symlinks else entry.stat(follow_symlinks=True) # `os.DirEntry.lstat()` is added in Python 3.10
            st = entry.stat(follow_symlinks=follow_symlinks)
          except FileNotFoundError:
            continue # Entry vanished during scan <-- Add `print(..., stderr)` here 
            
          etype = _entry_type_from_mode(st.st_mode)
          rel = Path(entry.path).resolve().relative_to(root)
            
          # Nanosecond values
          #atime_ns = getattr(st, "st_atime_ns", int(st.st_atime * 1_000_000_000)) # python pre-3.3 ver. safe
          mtime_ns = getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))
          # macOS exposes st_birthtime; Linux usually doesn't.
          btime_ns = None
          if hasattr(st, "st_birthtime_ns"):
            btime_ns = st.st_birthtime_ns
          elif hasattr(st, "st_birthtime"):
            btime_ns = int(st.st_birthtime * 1_000_000_000)
            
          info = {
            "path": rel.as_posix(),
            "type": etype,
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "user": _user_name(st.st_uid),
            "group": _group_name(st.st_gid),
              
            # Precise nanoseconds
            #"atime_ns": atime_ns,
            "mtime_ns": mtime_ns,
            "btime_ns": btime_ns,
              
            # Human‑readable ISO‑8601 UTC
            #"atime_iso": _ns_to_iso(atime_ns),
            "mtime_iso": _ns_to_iso(mtime_ns),
            "btime_iso": _ns_to_iso(btime_ns),
          }
          if not noatime:
            atime_ns = getattr(st, "st_atime_ns", int(st.st_atime * 1_000_000_000))
            info["atime_ns"] = atime_ns
            info["atime_iso"] = _ns_to_iso(atime_ns)
          if etype == "symlink":
            try:
              info["link_target"] = os.readlink(entry.path)
            except OSError:
              info["link_target"] = None
          if etype == "file":
            info["size"] = st.st_size
            if hash_algo:
              try:
                info["hash"] = _file_hash(entry.path, algo=hash_algo)
                info["hash_algo"] = hash_algo
              except (OSError, PermissionError):
                info["hash"] = None
          yield info
          if etype == "dir" and (follow_symlinks or not entry.is_symlink()):
            stack.append(Path(entry.path))
    except PermissionError:
      print(f"Warning: permission denied: {current}", file=sys.stderr)


# ===== Path helpers =====
def _resolve_root(path_str):
  """
  Resolve a path string to an absolute Path, canonical form.
  Only expand ~ or ~user if it appears at the very start.
  """
  p = Path(path_str)
  if path_str.startswith("~"):
    p = p.expanduser()
  return p.resolve()

# ===== JSON helpers =====
def _write_json_stream_header(f, root_path):
  """ Prepare the header part of the JSON object """
  # Capture local time once, with tzinfo
  # Ensure true rounding (e.g., 22:51:15.8 → 22:51:16): add a small delta before truncating
  dt = datetime.now() + timedelta(microseconds=500_000)
  dt_local = dt.astimezone().replace(microsecond=0)
  dt_utc = dt_local.astimezone(timezone.utc)
  
  header = {
    "schema": SCHEMA_VERSION,
    "root": str(root_path),
        
    # Human-readable timestamps
    "generated_at_utc": dt_utc.isoformat(), #datetime.now(timezone.utc).isoformat(), #int(time.time()),
    "generated_at_local": dt_local.isoformat(), #datetime.now().isoformat(),
    
    # Platform info
    "platform": platform.system(),
    
    # Python version info
    "python_version": sys.version.split()[0],
    "python_version_info": {
      "major": sys.version_info.major,
      "minor": sys.version_info.minor,
      "micro": sys.version_info.micro,
      "releaselevel": sys.version_info.releaselevel,
      "serial": sys.version_info.serial
    },
  }
  
  # Write header keys except "entries"
  f.write("{")
  first = True
  for k, v in header.items():
    if not first:
      f.write(",")
    else:
      first = False
    json.dump(k, f)
    f.write(":")
    json.dump(v, f)
  f.write(',"entries":[\n')

def _write_json_stream_footer(f):
  f.write("\n]}\n")


# ===== Input arguments' parser =====
def build_parser():
  p = argparse.ArgumentParser(prog="meta_dump2json", description="Collect metadata recursively from a directory tree and dump it to JSON")
  p.add_argument("root", nargs="?", default=".", help="Root directory to scan (default: current directory)")
  p.add_argument("-o", "--output", default="-", help="Output file or '-' for stdout")
  p.add_argument("--follow-symlinks", action="store_true", help="Follow symlinks during scan")
  p.add_argument("--hash", choices=["sha256", "sha1", "md5"], help="Include file hash for integrity check")
  p.add_argument("--noatime", action="store_true", help="Do not dump the atime attribute")
  return p

# ===== MAIN =====
def main():
  args = build_parser().parse_args()
  root_path = _resolve_root(args.root)
  out_stream = open(args.output, "w", encoding="utf-8") if args.output != "-" else sys.stdout
  try:
    _write_json_stream_header(out_stream, root_path)
        
    # Now start writing the entries
    first = True
    for info in _walk_entries(root_path, follow_symlinks=args.follow_symlinks, hash_algo=args.hash, noatime=args.noatime):
      if not first:
        out_stream.write(",\n")
      else:
        first = False
      json.dump(info, out_stream, ensure_ascii=False)
         
    # Close the entries array and the outer object
    _write_json_stream_footer(out_stream)
    out_stream.flush()
  finally:
        if out_stream is not sys.stdout:
            out_stream.close()

if __name__ == "__main__":
  main()
