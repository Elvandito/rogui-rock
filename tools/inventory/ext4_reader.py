"""Pure-Python read-only ext4 filesystem inspector for Android partition images.
Preserves POSIX mode, UID/GID, symlink targets, and security.selinux xattrs on Windows.
"""

from __future__ import annotations

import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

EXT4_SUPER_MAGIC = 0xEF53
EXT4_EXT_MAGIC = 0xF30A
EXT4_XATTR_MAGIC = 0xEA020000
EXT4_EXTENTS_FL = 0x00080000
INCOMPAT_64BIT = 0x0080

XATTR_PREFIXES = {
    1: "user.",
    2: "system.posix_acl_access",
    3: "system.posix_acl_default",
    4: "trusted.",
    6: "security.",
    7: "system.",
    8: "system.richacl",
}


@dataclass
class InodeMeta:
    ino: int
    mode: int
    uid: int
    gid: int
    size: int
    flags: int
    block_bytes: bytes
    file_acl: int
    extra_bytes: bytes

    @property
    def is_dir(self) -> bool:
        return stat.S_ISDIR(self.mode)

    @property
    def is_reg(self) -> bool:
        return stat.S_ISREG(self.mode)

    @property
    def is_lnk(self) -> bool:
        return stat.S_ISLNK(self.mode)


class Ext4Reader:
    def __init__(self, img_path: Path) -> None:
        self.img_path = img_path
        self.f: BinaryIO = img_path.open("rb")
        self.f.seek(1024)
        sb = self.f.read(1024)
        magic = struct.unpack_from("<H", sb, 0x38)[0]
        if magic != EXT4_SUPER_MAGIC:
            raise ValueError(f"{img_path}: invalid ext4 magic 0x{magic:04x}")

        self.inodes_count = struct.unpack_from("<I", sb, 0x00)[0]
        self.first_data_block = struct.unpack_from("<I", sb, 0x14)[0]
        log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
        self.block_size = 1024 << log_block_size
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 0x60)[0]
        self.is_64bit = bool(self.feature_incompat & INCOMPAT_64BIT)
        self.desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if self.is_64bit else 32
        if self.desc_size < 32:
            self.desc_size = 32
        self.volume_name = sb[0x78 : 0x78 + 16].split(b"\x00", 1)[0].decode("utf-8", "replace")
        self.last_mounted = sb[0x88 : 0x88 + 64].split(b"\x00", 1)[0].decode("utf-8", "replace")

        num_groups = (self.inodes_count + self.inodes_per_group - 1) // self.inodes_per_group
        gdt_block = self.first_data_block + 1
        self.f.seek(gdt_block * self.block_size)
        gdt_raw = self.f.read(num_groups * self.desc_size)
        self.inode_tables: list[int] = []
        for g in range(num_groups):
            off = g * self.desc_size
            lo = struct.unpack_from("<I", gdt_raw, off + 0x08)[0]
            hi = struct.unpack_from("<I", gdt_raw, off + 0x28)[0] if (self.is_64bit and self.desc_size >= 64) else 0
            self.inode_tables.append((hi << 32) | lo)

    def close(self) -> None:
        self.f.close()

    def __enter__(self) -> "Ext4Reader":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def read_inode(self, ino: int) -> InodeMeta:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        off = self.inode_tables[group] * self.block_size + idx * self.inode_size
        self.f.seek(off)
        raw = self.f.read(self.inode_size)
        mode, uid_lo, size_lo = struct.unpack_from("<HHI", raw, 0x00)
        gid_lo = struct.unpack_from("<H", raw, 0x18)[0]
        flags = struct.unpack_from("<I", raw, 0x20)[0]
        block_bytes = raw[0x28:0x64]
        acl_lo, size_hi = struct.unpack_from("<II", raw, 0x68)
        acl_hi, uid_hi, gid_hi = struct.unpack_from("<HHH", raw, 0x76)
        uid = (uid_hi << 16) | uid_lo
        gid = (gid_hi << 16) | gid_lo
        size = ((size_hi << 32) | size_lo) if not stat.S_ISDIR(mode) else size_lo
        file_acl = (acl_hi << 32) | acl_lo
        extra = b""
        if self.inode_size > 128:
            extra_isize = struct.unpack_from("<H", raw, 0x80)[0]
            if 128 + extra_isize < self.inode_size:
                extra = raw[128 + extra_isize :]
        return InodeMeta(ino, mode, uid, gid, size, flags, block_bytes, file_acl, extra)

    def _parse_xattr_entries(self, entry_buf: bytes, value_base_buf: bytes) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        pos = 0
        while pos + 16 <= len(entry_buf):
            name_len, name_idx, val_offs, val_inum, val_size = struct.unpack_from("<BBHII", entry_buf, pos)
            if name_len == 0 and name_idx == 0 and val_offs == 0 and val_inum == 0:
                break
            name = entry_buf[pos + 16 : pos + 16 + name_len].decode("utf-8", "replace")
            prefix = XATTR_PREFIXES.get(name_idx, f"idx{name_idx}.")
            full_name = prefix + name if prefix.endswith(".") else prefix
            if val_inum == 0 and val_offs + val_size <= len(value_base_buf):
                out[full_name] = value_base_buf[val_offs : val_offs + val_size]
            pos += (16 + name_len + 3) & ~3
        return out

    def read_xattrs(self, meta: InodeMeta) -> dict[str, bytes]:
        xattrs: dict[str, bytes] = {}
        if len(meta.extra_bytes) >= 4:
            magic = struct.unpack_from("<I", meta.extra_bytes, 0)[0]
            if magic == EXT4_XATTR_MAGIC:
                body = meta.extra_bytes[4:]
                xattrs.update(self._parse_xattr_entries(body, body))
        if meta.file_acl:
            self.f.seek(meta.file_acl * self.block_size)
            blk = self.f.read(self.block_size)
            if len(blk) >= 32 and struct.unpack_from("<I", blk, 0)[0] == EXT4_XATTR_MAGIC:
                xattrs.update(self._parse_xattr_entries(blk[32:], blk))
        return xattrs

    def _collect_extents(self, node: bytes) -> list[tuple[int, int, int, bool]]:
        magic, entries, _max, depth = struct.unpack_from("<4H", node, 0)
        if magic != EXT4_EXT_MAGIC:
            raise ValueError(f"Invalid extent magic 0x{magic:04x}")
        res: list[tuple[int, int, int, bool]] = []
        if depth == 0:
            for i in range(entries):
                ee_block, ee_len, ee_hi, ee_lo = struct.unpack_from("<IHHI", node, 12 + i * 12)
                uninit = ee_len > 32768
                real_len = ee_len - 32768 if uninit else ee_len
                phys = (ee_hi << 32) | ee_lo
                res.append((ee_block, real_len, phys, uninit))
        else:
            for i in range(entries):
                _ei_blk, lo, hi = struct.unpack_from("<IIH", node, 12 + i * 12)
                leaf_blk = (hi << 32) | lo
                self.f.seek(leaf_blk * self.block_size)
                child = self.f.read(self.block_size)
                res.extend(self._collect_extents(child))
        return res

    def read_data(self, meta: InodeMeta, max_bytes: int | None = None) -> bytes:
        target_len = meta.size if max_bytes is None else min(meta.size, max_bytes)
        if meta.is_lnk and meta.size <= 60 and not (meta.flags & EXT4_EXTENTS_FL):
            return meta.block_bytes[:target_len]
        if target_len == 0:
            return b""
        if not (meta.flags & EXT4_EXTENTS_FL):
            raise NotImplementedError(f"Inode {meta.ino} does not use extents")

        extents = sorted(self._collect_extents(meta.block_bytes), key=lambda x: x[0])
        out = bytearray()
        cur_block = 0
        for ee_block, count, phys, uninit in extents:
            if len(out) >= target_len:
                break
            if ee_block > cur_block:
                gap = min(target_len - len(out), (ee_block - cur_block) * self.block_size)
                out.extend(b"\x00" * gap)
                cur_block = ee_block
            if len(out) >= target_len:
                break
            take = min(target_len - len(out), count * self.block_size)
            if uninit:
                out.extend(b"\x00" * take)
            else:
                self.f.seek(phys * self.block_size)
                out.extend(self.f.read(take))
            cur_block = ee_block + count
        if len(out) < target_len:
            out.extend(b"\x00" * (target_len - len(out)))
        return bytes(out[:target_len])

    def list_dir(self, meta: InodeMeta) -> list[tuple[str, int, int]]:
        raw = self.read_data(meta)
        entries: list[tuple[str, int, int]] = []
        pos = 0
        while pos + 8 <= len(raw):
            ino, rec_len, name_len, file_type = struct.unpack_from("<IHBB", raw, pos)
            if rec_len == 0:
                break
            if ino != 0:
                name = raw[pos + 8 : pos + 8 + name_len].decode("utf-8", "replace")
                if name not in (".", ".."):
                    entries.append((name, ino, file_type))
            pos += rec_len
        return entries

    def walk(self, prefix: str = "") -> Iterator[tuple[str, InodeMeta, str | None, str | None]]:
        root = self.read_inode(2)
        stack: list[tuple[str, InodeMeta]] = [(prefix or "/", root)]
        while stack:
            cur_path, dir_meta = stack.pop()
            children = sorted(self.list_dir(dir_meta), key=lambda x: x[0], reverse=True)
            for name, child_ino, _ft in children:
                full = f"{cur_path.rstrip('/')}/{name}"
                cmeta = self.read_inode(child_ino)
                xattrs = self.read_xattrs(cmeta)
                selinux = xattrs.get("security.selinux", b"").rstrip(b"\x00").decode("utf-8", "replace") or None
                link_target = None
                if cmeta.is_lnk:
                    link_target = self.read_data(cmeta).decode("utf-8", "replace")
                yield full, cmeta, selinux, link_target
                if cmeta.is_dir and name != "lost+found":
                    stack.append((full, cmeta))
