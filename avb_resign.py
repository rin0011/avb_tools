#!/usr/bin/env python3
"""
AVB 2.0 一体化自动重签脚本（内置双密钥: RSA2048 + RSA4096，绿色便携版，兼容 Linux / Termux）
特性:
  1. 单一脚本，零第三方 Python 依赖，无需安装到 /bin 或 ~/.local/bin
  2. avbtool.py 自动检测脚本同级目录，不存在时直接下载到脚本同级目录 (avbtool.py)
  3. 内置两把 AOSP testkey（2048-bit 与 4096-bit），私钥与派生的 .avbpubkey 均保存在脚本同级 keys/ 目录
  4. 支持在任意目录直接运行（默认扫描当前工作目录），通配 _a / _b / 无后缀的 5 个 AVB 分区，严格排除 abl
  5. 自动按原镜像签名算法匹配对应密钥，自动识别链式（boot/recovery/vbmeta_system）与非链式（init_boot）分区
  6. 无损保留 dtbo/vendor_boot/odm/vendor/system_dlkm 等未改动分区及全部 Properties
  7. 兼容 KernelSU/Magisk 修补后无页脚且零填充占满分区大小的镜像；离线验签自动映射无槽位后缀别名，修复 _a/_b 验签报错
"""

import argparse
import base64
import datetime
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

# 内置两把 RSA 私钥（AOSP testkey_rsa2048 / testkey_rsa4096）
EMBEDDED_KEY_2048_PEM = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAxlVR3TIkouAOvH79vaJTgFhpfvVKQIeVkFRZPVXK/zY0Gvrh
4JAqGjJoW/PfrQv5sdD36qtHH3a+G5hLZ6Ni+t/mtfjucxZfuLGC3kmJ1T3XqEKZ
gXXI2IR7vVSoImREvDQGEDyJwtHzLANlkbGg0cghVhWZSCAndO8BenalC2v94/rt
DfkPekH6dgU3Sf40T0sBSeSY94mOzTaqOR2pfV1rWlLRdWmo33zeHBv52Rlbt0dM
uXAureXWiHztkm5GCBC1dgM+CaxNtizNEgC91KcD0xuRCCM2WxH+r1lpszyIJDct
YbrFmVEYl/kjQpafhy7Nsk1fqSTyRdriZSYmTQIDAQABAoIBAQC+kJgaCuX8wYAn
SXWQ0fmdZlXnMNRpcF0a0pD0SAzGb1RdYBXMaXiqtyhiwc53PPxsCDdNecjayIMd
jJVXPTwLhTruOgMS/bp3gcgWwV34UHV4LJXGOGAE+jbS0hbDBMiudOYmj6RmVshp
z9G1zZCSQNMXHaWsEYkX59XpzzoB384nRul2QgEtwzUNR9XlpzgtJBLk3SACkvsN
mQ/DW8IWHXLg8vLn1LzVJ2e3B16H4MoE2TCHxqfMgr03IDRRJogkenQuQsFhevYT
o/mJyHSWavVgzMHG9I5m+eepF4Wyhj1Y4WyKAuMI+9dHAX/h7Lt8XFCQCh5DbkVG
zGr34sWBAoGBAOs7n7YZqNaaguovfIdRRsxxZr1yJAyDsr6w3yGImDZYju4c4WY9
5esO2kP3FA4p0c7FhQF5oOb1rBuHEPp36cpL4aGeK87caqTfq63WZAujoTZpr9Lp
BRbkL7w/xG7jpQ/clpA8sHzHGQs/nelxoOtC7E118FiRgvD/jdhlMyL9AoGBANfX
vyoN1pplfT2xR8QOjSZ+Q35S/+SAtMuBnHx3l0qH2bbBjcvM1MNDWjnRDyaYhiRu
i+KA7tqfib09+XpB3g5D6Ov7ls/Ldx0S/VcmVWtia2HK8y8iLGtokoBZKQ5AaFX2
iQU8+tC4h69GnJYQKqNwgCUzh8+gHX5Y46oDiTmRAoGAYpOx8lX+czB8/Da6MNrW
mIZNT8atZLEsDs2ANEVRxDSIcTCZJId7+m1W+nRoaycLTWNowZ1+2ErLvR10+AGY
b7Ys79Wg9idYaY9yGn9lnZsMzAiuLeyIvXcSqgjvAKlVWrhOQFOughvNWvFl85Yy
oWSCMlPiTLtt7CCsCKsgKuECgYBgdIp6GZsIfkgclKe0hqgvRoeU4TR3gcjJlM9A
lBTo+pKhaBectplx9RxR8AnsPobbqwcaHnIfAuKDzjk5mEvKZjClnFXF4HAHbyAF
nRzZEy9XkWFhc80T5rRpZO7C7qdxmu2aiKixM3V3L3/0U58qULEDbubHMw9bEhAT
PudI8QKBgHEEiMm/hr9T41hbQi/LYanWnlFw1ue+osKuF8bXQuxnnHNuFT/c+9/A
vWhgqG6bOEHu+p/IPrYm4tBMYlwsyh4nXCyGgDJLbLIfzKwKAWCtH9LwnyDVhOow
GH9shdR+sW3Ew97xef02KAH4VlNANEmBV4sQNqWWvsYrcFm2rOdL
-----END RSA PRIVATE KEY-----
"""

EMBEDDED_KEY_4096_PEM = """-----BEGIN RSA PRIVATE KEY-----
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
-----END RSA PRIVATE KEY-----
"""

EXPECTED_SHA1_BY_BITS = {
    2048: "cdbb77177f731920bbe0a0f94f84d9038ae0617d",
    4096: "2597c218aae470a130f61162feaae70afd97f011",
}
LENOVO_OEM_KEY_SHA1 = "8fcb864f11f53ed11284615fb67685522085d3a2"

ALGO_BY_BITS = {
    2048: "SHA256_RSA2048",
    4096: "SHA256_RSA4096",
}

ALGO_MAP = {
    0: "NONE",
    1: "SHA256_RSA2048",
    2: "SHA256_RSA4096",
    3: "SHA256_RSA8192",
    4: "SHA512_RSA2048",
    5: "SHA512_RSA4096",
    6: "SHA512_RSA8192",
}

DEFAULT_CHAINED = {"boot", "recovery", "vbmeta_system"}
DEFAULT_PART_SIZES = {
    "init_boot": 8 * 1024 * 1024,       # 8 MiB (8388608)
    "boot": 96 * 1024 * 1024,           # 96 MiB (100663296)
    "recovery": 100 * 1024 * 1024,      # 100 MiB (104857600)
    "vbmeta": 64 * 1024,                # 64 KiB (65536)
    "vbmeta_system": 64 * 1024,         # 64 KiB (65536)
}

# 通配 5 个目标分区（不分 _a / _b / 无后缀，严格排除 abl）
TARGET_REGEX = re.compile(
    r"^(vbmeta_system|vbmeta|init_boot|boot|recovery)(?:_([ab]))?\.img$",
    re.IGNORECASE,
)
ABL_REGEX = re.compile(r"^abl(?:_[ab])?\.(img|elf|mbn|bin)$", re.IGNORECASE)

AVBTOOL_SOURCES = [
    ("https://android.googlesource.com/platform/external/avb/+/refs/heads/main/avbtool.py?format=TEXT", True),
    ("https://raw.githubusercontent.com/GrapheneOS/platform_external_avb/HEAD/avbtool.py", False),
    ("https://raw.githubusercontent.com/LineageOS/android_external_avb/HEAD/avbtool.py", False),
]


def safe_chmod(path: Path, mode: int):
    """兼容 Android /sdcard 等不支持 POSIX chmod 的文件系统"""
    try:
        path.chmod(mode)
    except OSError:
        pass


def make_verify_alias(src: Path, alias: Path):
    """为 avbtool verify_image 创建不带 _a/_b 槽位后缀的临时别名，避免 FileNotFoundError"""
    try:
        os.symlink(src, alias)
        return
    except OSError:
        pass
    try:
        os.link(src, alias)
        return
    except OSError:
        pass
    shutil.copy2(src, alias)


def run_cmd(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        print(f"\n[错误] 命令执行失败: {' '.join(cmd)}")
        if proc.stdout.strip():
            print(f"STDOUT:\n{proc.stdout.strip()}")
        if proc.stderr.strip():
            print(f"STDERR:\n{proc.stderr.strip()}")
        sys.exit(proc.returncode)
    return proc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_avbtool(dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_err = None
    for url, is_b64 in AVBTOOL_SOURCES:
        print(f"  正在下载 avbtool.py: {url}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "avb-resign/2.2"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read()
            data = base64.b64decode(raw) if is_b64 else raw
            if b"class Avb" not in data or b"add_hash_footer" not in data:
                raise ValueError("下载内容不是有效的 avbtool.py")
            tmp = dest.with_suffix(".py.tmp")
            tmp.write_bytes(data)
            tmp.replace(dest)
            safe_chmod(dest, 0o755)
            print(f"  [OK] 已下载到同级目录 -> {dest}")
            return
        except Exception as exc:
            last_err = exc
            print(f"  [警告] 下载失败 ({exc})，尝试下一个源...")
    sys.exit(f"[错误] 无法下载 avbtool.py，最后一次错误: {last_err}")


def ensure_dependencies(custom_avbtool: Path | None, target_dir: Path) -> tuple[list[str], dict[int, dict]]:
    """
    自动在脚本同级目录检测/下载 avbtool.py，并在脚本同级 keys/ 目录准备双密钥。
    不写入 /bin、~/.local/bin 或 ~/.local/share。
    """
    if shutil.which("openssl") is None:
        sys.exit("[错误] 缺少 openssl，请先安装 (Fedora: sudo dnf install -y openssl | Termux: pkg install -y openssl-tool)")

    sibling_avb = SCRIPT_DIR / "avbtool.py"
    target_avb = target_dir / "avbtool.py"

    if custom_avbtool:
        p = custom_avbtool.expanduser().resolve()
        if not p.is_file():
            sys.exit(f"[错误] 指定的 avbtool 不存在: {p}")
        avbtool_cmd = [sys.executable, str(p)] if p.suffix == ".py" else [str(p)]
        print(f"  [指定] avbtool: {p}")
    elif sibling_avb.is_file():
        avbtool_cmd = [sys.executable, str(sibling_avb)]
        print(f"  [复用] 同级目录 avbtool.py: {sibling_avb}")
    elif target_avb.is_file():
        avbtool_cmd = [sys.executable, str(target_avb)]
        print(f"  [复用] 目标目录 avbtool.py: {target_avb}")
    else:
        download_avbtool(sibling_avb)
        avbtool_cmd = [sys.executable, str(sibling_avb)]

    key_dir = SCRIPT_DIR / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)

    keys_info: dict[int, dict] = {}
    for bits, pem_text in ((2048, EMBEDDED_KEY_2048_PEM), (4096, EMBEDDED_KEY_4096_PEM)):
        pem_path = key_dir / f"testkey_rsa{bits}.pem"
        pub_path = key_dir / f"testkey_rsa{bits}.avbpubkey"

        expected_pem = pem_text.strip() + "\n"
        if (not pem_path.is_file()) or (pem_path.read_text(encoding="utf-8") != expected_pem):
            pem_path.write_text(expected_pem, encoding="utf-8")
            safe_chmod(pem_path, 0o600)

        need_extract = (not pub_path.is_file()) or (pub_path.stat().st_mtime < pem_path.stat().st_mtime)
        if need_extract:
            run_cmd(avbtool_cmd + ["extract_public_key", "--key", str(pem_path), "--output", str(pub_path)])

        sha1 = hashlib.sha1(pub_path.read_bytes()).hexdigest()
        if sha1 != EXPECTED_SHA1_BY_BITS[bits]:
            sys.exit(
                f"[错误] 内置 RSA{bits} 密钥公钥指纹异常: got {sha1}, expected {EXPECTED_SHA1_BY_BITS[bits]}"
            )
        keys_info[bits] = {
            "bits": bits,
            "algo": ALGO_BY_BITS[bits],
            "pem": pem_path,
            "pub": pub_path,
            "sha1": sha1,
        }
        print(f"  [就绪] RSA{bits} ({key_dir.name}/{pem_path.name}) | {ALGO_BY_BITS[bits]} | SHA1={sha1}")

    return avbtool_cmd, keys_info


def parse_avb_descriptors(desc_bytes: bytes) -> dict:
    out = {"chain": {}, "hash": {}, "hashtree": {}, "props": [], "raw_items": []}
    pos = 0
    total = len(desc_bytes)
    while pos + 16 <= total:
        tag, n_follow = struct.unpack_from(">QQ", desc_bytes, pos)
        end = pos + 16 + n_follow
        if end > total:
            break
        raw_chunk = desc_bytes[pos:end]
        body = desc_bytes[pos + 16 : end]
        pos = end

        pname = None
        if tag == 0 and len(body) >= 16:  # Property
            k_len, v_len = struct.unpack_from(">QQ", body, 0)
            k = body[16 : 16 + k_len].decode("utf-8", errors="replace")
            v = body[16 + k_len + 1 : 16 + k_len + 1 + v_len].decode("utf-8", errors="replace")
            out["props"].append((k, v))
        elif tag == 1 and len(body) >= 164:  # Hashtree
            (
                _dm, img_sz, _to, _ts, _db, _hb, _fr, _fo, _fs, halgo_raw,
                name_len, salt_len, dig_len, d_flags
            ) = struct.unpack_from(">IQQQIIIQQ32sIIII", body, 0)
            pname = body[164 : 164 + name_len].decode("utf-8", errors="replace")
            dig_off = 164 + name_len + salt_len
            out["hashtree"][pname] = {
                "image_size": img_sz,
                "hash_algo": halgo_raw.rstrip(b"\x00").decode("utf-8", errors="replace"),
                "root_digest": body[dig_off : dig_off + dig_len].hex(),
                "flags": d_flags,
            }
        elif tag == 2 and len(body) >= 116:  # Hash
            img_sz, halgo_raw, name_len, salt_len, dig_len, d_flags = struct.unpack_from(
                ">Q32sIIII", body, 0
            )
            pname = body[116 : 116 + name_len].decode("utf-8", errors="replace")
            dig_off = 116 + name_len + salt_len
            out["hash"][pname] = {
                "image_size": img_sz,
                "hash_algo": halgo_raw.rstrip(b"\x00").decode("utf-8", errors="replace"),
                "digest": body[dig_off : dig_off + dig_len].hex(),
                "flags": d_flags,
            }
        elif tag == 4 and len(body) >= 76:  # Chain
            loc, name_len, pk_len, d_flags = struct.unpack_from(">IIII", body, 0)
            pname = body[76 : 76 + name_len].decode("utf-8", errors="replace")
            pk_bytes = body[76 + name_len : 76 + name_len + pk_len]
            out["chain"][pname] = {
                "loc": loc,
                "pubkey_sha1": hashlib.sha1(pk_bytes).hexdigest() if pk_bytes else None,
                "flags": d_flags,
            }

        out["raw_items"].append((tag, pname, raw_chunk))
    return out


def read_avb_meta(path: Path) -> dict | None:
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(4)
        if head == b"\x7fELF":
            return {"kind": "elf_mbn", "size": size}
        if head == b"AVB0":
            f.seek(0)
            blob = f.read(min(size, 2 * 1024 * 1024))
            kind = "vbmeta"
        else:
            if size < 64:
                return None
            f.seek(size - 64)
            footer = f.read(64)
            if footer[:4] != b"AVBf":
                return None
            _m, _maj, _min, _orig, vb_off, vb_sz = struct.unpack_from(">4sIIQQQ28x", footer, 0)
            if vb_off + vb_sz > size:
                return None
            f.seek(vb_off)
            blob = f.read(vb_sz)
            kind = "footer"

    if len(blob) < 256 or blob[:4] != b"AVB0":
        return None

    (
        _magic, maj, min_, auth_sz, aux_sz, algo_type,
        _ho, _hs, _so, _ss, pk_off, pk_sz, _pmo, _pms,
        desc_off, desc_sz, rb_idx, flags, rb_loc, rel_raw
    ) = struct.unpack_from(">4sIIQQIQQQQQQQQQQQII48s80x", blob, 0)

    aux = blob[256 + auth_sz : 256 + auth_sz + aux_sz]
    pk = aux[pk_off : pk_off + pk_sz] if pk_sz > 0 else b""
    desc_bytes = aux[desc_off : desc_off + desc_sz] if desc_sz > 0 else b""
    return {
        "kind": kind,
        "size": size,
        "maj": maj,
        "min": min_,
        "algo": ALGO_MAP.get(algo_type, f"UNKNOWN({algo_type})"),
        "algo_type": algo_type,
        "rollback_index": rb_idx,
        "flags": flags,
        "rollback_loc": rb_loc,
        "release": rel_raw.rstrip(b"\x00").decode("utf-8", errors="replace"),
        "pubkey_sha1": hashlib.sha1(pk).hexdigest() if pk else None,
        "descriptors": parse_avb_descriptors(desc_bytes),
    }


def build_preserved_vbmeta_blob(vbmeta_meta: dict, drop_chains: set[str], drop_hashes: set[str]) -> bytes:
    """原样保留未更新分区的全部描述符与 Properties，打包成临时无签名 AVB0"""
    kept_chunks = []
    for tag, pname, raw_chunk in vbmeta_meta["descriptors"]["raw_items"]:
        if tag == 4 and pname in drop_chains:
            continue
        if tag == 2 and pname in drop_hashes:
            continue
        kept_chunks.append(raw_chunk)

    desc_blob = b"".join(kept_chunks)
    pad_len = (-len(desc_blob)) % 64
    aux_blob = desc_blob + (b"\x00" * pad_len)

    header = struct.pack(
        ">4sIIQQIQQQQQQQQQQQII48s80x",
        b"AVB0",
        vbmeta_meta["maj"],
        vbmeta_meta["min"],
        0,
        len(aux_blob),
        0,
        0, 0,
        0, 0,
        0, 0,
        0, 0,
        0, len(desc_blob),
        0,
        0,
        0,
        b"avbtool 1.3.0",
    )
    return header + aux_blob


def trim_trailing_zeros_if_needed(img_path: Path, part_size: int):
    footer_reserve = 69632
    max_payload = part_size - footer_reserve
    cur_size = img_path.stat().st_size
    if cur_size <= max_payload:
        return

    with img_path.open("r+b") as f:
        f.seek(max_payload)
        tail = f.read(cur_size - max_payload)
        if any(b != 0 for b in tail):
            sys.exit(
                f"[错误] {img_path.name} 有效数据超过分区可用空间 "
                f"(当前 {cur_size} > 上限 {max_payload})，无法写入 AVB 页脚！"
            )
        f.seek(0)
        data = f.read(max_payload)
        last_nz = len(data) - 1
        while last_nz >= 0 and data[last_nz] == 0:
            last_nz -= 1
        new_size = ((last_nz + 1) + 4095) // 4096 * 4096
        new_size = max(4096, min(new_size, max_payload))
        f.truncate(new_size)
        print(f"  [自动对齐] {img_path.name} 去除末尾零填充: {cur_size} -> {new_size} bytes")


def scan_directory(target_dir: Path) -> tuple[list[dict], list[Path], list[Path]]:
    matched = []
    skipped_abl = []
    skipped_other = []

    for p in sorted(target_dir.iterdir()):
        if not p.is_file():
            continue
        if ABL_REGEX.match(p.name):
            skipped_abl.append(p)
            continue
        m = TARGET_REGEX.match(p.name)
        if not m:
            if p.suffix.lower() in (".img", ".bin", ".elf", ".mbn"):
                skipped_other.append(p)
            continue

        base = m.group(1).lower()
        slot = (m.group(2) or "").lower()
        meta = read_avb_meta(p)
        if meta and meta.get("kind") == "elf_mbn":
            skipped_abl.append(p)
            continue

        matched.append({
            "path": p,
            "name": p.name,
            "base": base,
            "slot": slot,
            "meta": meta,
            "size": p.stat().st_size,
        })

    return matched, skipped_abl, skipped_other


def pick_slot_match(items_by_base_slot: dict, base: str, slot: str) -> dict | None:
    if (base, slot) in items_by_base_slot:
        return items_by_base_slot[(base, slot)]
    if slot != "" and (base, "") in items_by_base_slot:
        return items_by_base_slot[(base, "")]
    if slot == "":
        for fallback_slot in ("a", "b"):
            if (base, fallback_slot) in items_by_base_slot:
                return items_by_base_slot[(base, fallback_slot)]
    return None


def determine_is_chained(item: dict, root_vbmetas: list[dict]) -> bool:
    base = item["base"]
    slot = item["slot"]
    if base == "vbmeta":
        return False
    if base == "vbmeta_system":
        return True

    candidates = [r for r in root_vbmetas if r["slot"] == slot] or root_vbmetas
    for r in candidates:
        rm = r["meta"]
        if not rm:
            continue
        if base in rm["descriptors"]["chain"]:
            return True
        if base in rm["descriptors"]["hash"]:
            return False

    if item["meta"]:
        return item["meta"]["algo_type"] != 0

    return base in DEFAULT_CHAINED


def choose_key_bits(item: dict, chained: bool, vbmeta_mode: str, chain_mode: str) -> int | None:
    base = item["base"]
    if base != "vbmeta" and not chained:
        return None

    mode = vbmeta_mode if base == "vbmeta" else chain_mode
    if mode in ("2048", "4096"):
        return int(mode)

    meta = item["meta"]
    if meta:
        if meta["algo_type"] in (1, 4):
            return 2048
        if meta["algo_type"] in (2, 5):
            return 4096

    return 4096


def resign_content_partition(
    avbtool_cmd: list[str],
    item: dict,
    dst_path: Path,
    chained: bool,
    key_cfg: dict | None,
):
    src_path = item["path"]
    base = item["base"]
    meta = item["meta"]

    shutil.copy2(src_path, dst_path)

    if meta and meta["kind"] == "footer":
        run_cmd(avbtool_cmd + ["erase_footer", "--image", str(dst_path)])
        part_size = meta["size"]
        h_desc = meta["descriptors"]["hash"].get(base)
        hash_algo = h_desc["hash_algo"] if h_desc else "sha256"
        rb_idx = meta["rollback_index"]
        props = meta["descriptors"]["props"]
    else:
        part_size = max(item["size"], DEFAULT_PART_SIZES[base])
        trim_trailing_zeros_if_needed(dst_path, part_size)
        hash_algo = "sha256"
        rb_idx = 0
        props = []

    cmd = avbtool_cmd + [
        "add_hash_footer",
        "--image", str(dst_path),
        "--partition_name", base,
        "--partition_size", str(part_size),
        "--hash_algorithm", hash_algo,
    ]
    if chained:
        assert key_cfg is not None
        cmd += [
            "--key", str(key_cfg["pem"]),
            "--algorithm", key_cfg["algo"],
            "--rollback_index", str(rb_idx),
        ]
        for k, v in props:
            cmd += ["--prop", f"{k}:{v}"]

    run_cmd(cmd)


def resign_vbmeta_system(avbtool_cmd: list[str], item: dict, dst_path: Path, key_cfg: dict):
    meta = item["meta"]
    if not meta or meta["kind"] != "vbmeta":
        sys.exit(f"[错误] {item['name']} 不是有效的 AVB0 VBMeta 镜像，无法重签。")

    run_cmd(avbtool_cmd + [
        "make_vbmeta_image",
        "--output", str(dst_path),
        "--key", str(key_cfg["pem"]),
        "--algorithm", key_cfg["algo"],
        "--rollback_index", str(meta["rollback_index"]),
        "--flags", str(meta["flags"]),
        "--include_descriptors_from_image", str(item["path"]),
        "--padding_size", str(meta["size"]),
    ])


def resign_root_vbmeta(
    avbtool_cmd: list[str],
    item: dict,
    dst_path: Path,
    key_cfg: dict,
    signed_outputs: dict,
    tmp_dir: Path,
) -> tuple[list[str], list[str]]:
    meta = item["meta"]
    if not meta or meta["kind"] != "vbmeta":
        sys.exit(f"[错误] {item['name']} 不是有效的 AVB0 根 VBMeta 镜像，无法重签。")

    slot = item["slot"]
    desc = meta["descriptors"]
    drop_chains: set[str] = set()
    drop_hashes: set[str] = set()
    chain_entries: list[tuple[str, int, Path, int]] = []
    updated_chains: list[str] = []
    updated_hashes: list[str] = []
    include_hash_imgs: list[Path] = []

    for cname in ("boot", "recovery", "vbmeta_system"):
        if cname in desc["chain"]:
            matched_child = pick_slot_match(signed_outputs, cname, slot)
            if matched_child:
                loc = desc["chain"][cname]["loc"]
                child_key = matched_child["key_cfg"]
                drop_chains.add(cname)
                chain_entries.append((cname, loc, child_key["pub"], child_key["bits"]))
                updated_chains.append(f"{cname}(loc={loc},RSA{child_key['bits']})")

    for hname in ("init_boot", "boot", "recovery"):
        if hname in desc["hash"]:
            matched_child = pick_slot_match(signed_outputs, hname, slot)
            if matched_child:
                drop_hashes.add(hname)
                include_hash_imgs.append(matched_child["dst"])
                updated_hashes.append(hname)

    preserved_base = tmp_dir / f"preserved_{item['name']}"
    preserved_base.write_bytes(build_preserved_vbmeta_blob(meta, drop_chains, drop_hashes))

    cmd = avbtool_cmd + [
        "make_vbmeta_image",
        "--output", str(dst_path),
        "--key", str(key_cfg["pem"]),
        "--algorithm", key_cfg["algo"],
        "--rollback_index", str(meta["rollback_index"]),
        "--flags", str(meta["flags"]),
        "--include_descriptors_from_image", str(preserved_base),
        "--padding_size", str(meta["size"]),
    ]
    for himg in include_hash_imgs:
        cmd += ["--include_descriptors_from_image", str(himg)]
    for cname, loc, pub_path, _bits in sorted(chain_entries, key=lambda x: x[0]):
        cmd += ["--chain_partition", f"{cname}:{loc}:{pub_path}"]

    run_cmd(cmd)
    return updated_chains, updated_hashes


def verify_signed_outputs(avbtool_cmd: list[str], processed: list[dict], tmp_dir: Path):
    """
    离线密码学验签：
    由于 avbtool verify_image 校验 Hash Descriptor 时会按内部 partition_name（不含 _a/_b）
    在同目录查找 <partition_name>.img，因此为每个待验签文件建立独立临时软链接别名，
    既兼容 _a/_b 槽位命名，又避免 _a 与 _b 互相覆盖。
    """
    print("\n[4/4] 执行离线密码学验签与完整性审计...")
    verify_root = tmp_dir / "verify_work"
    verify_root.mkdir(exist_ok=True)

    for idx, rec in enumerate(processed):
        dst: Path = rec["dst"]
        base: str = rec["base"]
        chained: bool = rec["chained"]
        orig_meta = rec["orig_meta"]
        key_cfg = rec["key_cfg"]
        new_meta = read_avb_meta(dst)
        if not new_meta:
            sys.exit(f"[FAIL] {dst.name} 无法解析 AVB 结构！")

        vdir = verify_root / f"v_{idx}_{base}"
        vdir.mkdir(exist_ok=True)
        verify_img = vdir / f"{base}.img"
        make_verify_alias(dst, verify_img)

        if base in ("vbmeta", "vbmeta_system"):
            proc = run_cmd(
                avbtool_cmd + ["verify_image", "--image", str(verify_img), "--key", str(key_cfg["pem"])],
                check=False,
            )
            combined = proc.stdout + "\n" + proc.stderr
            if f"Successfully verified {key_cfg['algo']} vbmeta struct" not in combined:
                sys.exit(f"[FAIL] {dst.name} {key_cfg['algo']} 验签失败:\n{combined}")
            assert new_meta["pubkey_sha1"] == key_cfg["sha1"], f"{dst.name} 公钥指纹不符"
            assert new_meta["size"] == orig_meta["size"], f"{dst.name} 文件大小异常变化"
            assert new_meta["descriptors"]["hashtree"] == orig_meta["descriptors"]["hashtree"], \
                f"{dst.name} 未改动分区的 Hashtree 描述符发生意外变化！"
            assert new_meta["descriptors"]["props"] == orig_meta["descriptors"]["props"], \
                f"{dst.name} Properties 发生意外变化！"
            print(
                f"  [PASS] {dst.name:<22} | {key_cfg['algo']:<14} 验签通过 | "
                f"大小={new_meta['size']} | 公钥={key_cfg['sha1'][:12]}..."
            )

        elif chained:
            run_cmd(avbtool_cmd + ["verify_image", "--image", str(verify_img), "--key", str(key_cfg["pem"])])
            assert new_meta["pubkey_sha1"] == key_cfg["sha1"], f"{dst.name} 公钥指纹不符"
            print(
                f"  [PASS] {dst.name:<22} | 链式 {key_cfg['algo']:<14} 验签通过 | "
                f"大小={new_meta['size']} | 公钥={key_cfg['sha1'][:12]}..."
            )

        else:
            run_cmd(avbtool_cmd + ["verify_image", "--image", str(verify_img)])
            assert new_meta["algo_type"] == 0, f"{dst.name} 非链式分区不应带签名算法"
            print(f"  [PASS] {dst.name:<22} | 非链式 Hash 页脚+载荷验签通过 | 大小={new_meta['size']}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="绿色便携 AVB 2.0 重签脚本（兼容 Linux / Termux）：avbtool.py 与双密钥存放在脚本同级目录，通配重签 5 个 AVB 分区（排除 abl）。"
    )
    parser.add_argument(
        "target_dir",
        nargs="?",
        default=".",
        help="要扫描的镜像目录（默认当前工作目录 '.'）",
    )
    parser.add_argument(
        "--bits",
        choices=("auto", "2048", "4096"),
        default="auto",
        help="统一指定所有需签名分区的密钥位宽（默认 auto: 按各原镜像算法自动匹配）",
    )
    parser.add_argument(
        "--vbmeta-bits",
        choices=("auto", "2048", "4096"),
        default=None,
        help="单独指定根 vbmeta 使用的密钥位宽（覆盖 --bits）",
    )
    parser.add_argument(
        "--chain-bits",
        choices=("auto", "2048", "4096"),
        default=None,
        help="单独指定链式分区 (boot/recovery/vbmeta_system) 使用的密钥位宽（覆盖 --bits）",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="原地覆盖重签（覆盖前自动备份原文件到 backup_<时间戳>/）",
    )
    parser.add_argument("--out-dir", type=Path, help="自定义输出目录（默认 <target_dir>/signed）")
    parser.add_argument("--avbtool", type=Path, help="手动指定 avbtool.py 路径（默认检测/下载到脚本同级目录）")
    parser.add_argument("-y", "--yes", action="store_true", help="跳过交互确认直接执行")
    return parser.parse_args()


def main():
    args = parse_args()
    target_dir = Path(args.target_dir).expanduser().resolve()
    if not target_dir.is_dir():
        sys.exit(f"[错误] 目标目录不存在: {target_dir}")

    vbmeta_mode = args.vbmeta_bits or args.bits
    chain_mode = args.chain_bits or args.bits

    print("=== AVB 2.0 双密钥自动重签工具（同级便携版）===")
    print(f"脚本目录: {SCRIPT_DIR}")
    print(f"目标目录: {target_dir}\n")

    print("[1/4] 检查同级目录 avbtool.py 与内置双密钥 (RSA2048 + RSA4096)...")
    avbtool_cmd, keys_info = ensure_dependencies(args.avbtool, target_dir)

    print("\n[2/4] 扫描目标目录中的镜像文件...")
    matched, skipped_abl, skipped_other = scan_directory(target_dir)

    for p in skipped_abl:
        print(f"  [排除] {p.name:<24} (高通 MBN / ABL，严格跳过)")
    for p in skipped_other:
        print(f"  [忽略] {p.name:<24} (非目标 5 分区)")

    if not matched:
        sys.exit(
            "\n[提示] 目标目录未找到可重签的 5 类 AVB 镜像 "
            "(匹配模式: vbmeta / vbmeta_system / boot / init_boot / recovery + 可选 _a/_b + .img)。"
        )

    if (
        sys.stdin.isatty()
        and not args.yes
        and args.bits == "auto"
        and args.vbmeta_bits is None
        and args.chain_bits is None
    ):
        print("\n请选择双密钥分配策略:")
        print("  [1] 自动匹配各镜像原算法 (默认推荐: 原版 RSA4096 用 4096，原版 RSA2048 用 2048)")
        print("  [2] 全部统一使用 RSA4096 (SHA256_RSA4096 | 公钥 2597c218...)")
        print("  [3] 全部统一使用 RSA2048 (SHA256_RSA2048 | 公钥 cdbb7717...)")
        print("  [4] 根 vbmeta 用 RSA4096，链式分区用 RSA2048")
        print("  [5] 根 vbmeta 用 RSA2048，链式分区用 RSA4096")
        sel = input("请选择 [1-5，直接回车选 1]: ").strip()
        if sel == "2":
            vbmeta_mode = chain_mode = "4096"
        elif sel == "3":
            vbmeta_mode = chain_mode = "2048"
        elif sel == "4":
            vbmeta_mode, chain_mode = "4096", "2048"
        elif sel == "5":
            vbmeta_mode, chain_mode = "2048", "4096"

    root_vbmetas = [m for m in matched if m["base"] == "vbmeta"]
    plan = []
    print("\n重签计划:")
    for item in matched:
        chained = determine_is_chained(item, root_vbmetas)
        bits = choose_key_bits(item, chained, vbmeta_mode, chain_mode)
        key_cfg = keys_info[bits] if bits else None
        item["chained"] = chained
        item["key_cfg"] = key_cfg
        plan.append(item)

        if item["base"] == "vbmeta":
            target_desc = f"根 VBMeta -> {key_cfg['algo']}"
        elif chained:
            target_desc = f"链式分区 -> {key_cfg['algo']}"
        else:
            target_desc = "非链式分区 -> NONE (仅更新 Hash 页脚并同步至 vbmeta)"

        cur_pk = item["meta"]["pubkey_sha1"] if item["meta"] else None
        cur_algo = item["meta"]["algo"] if item["meta"] else "无页脚"
        if cur_pk == LENOVO_OEM_KEY_SHA1:
            src_tag = f"原: Lenovo OEM ({cur_algo})"
        elif cur_pk == EXPECTED_SHA1_BY_BITS[2048]:
            src_tag = f"原: testkey_2048 ({cur_algo})"
        elif cur_pk == EXPECTED_SHA1_BY_BITS[4096]:
            src_tag = f"原: testkey_4096 ({cur_algo})"
        elif cur_pk:
            src_tag = f"原: {cur_pk[:10]}... ({cur_algo})"
        else:
            src_tag = f"原: {cur_algo}"

        print(f"  [命中] {item['name']:<24} | {src_tag:<32} | {target_desc}")

    has_non_chain = any((not x["chained"]) and x["base"] != "vbmeta" for x in plan)
    if has_non_chain and not root_vbmetas:
        print("\n  [注意] 检测到非链式分区 (init_boot)，但当前目录缺少 vbmeta*.img；"
              "刷入修改过的 init_boot 时必须同步刷入重新打包的对应槽位 vbmeta！")

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.in_place:
        out_dir = target_dir
        backup_dir = target_dir / f"backup_{ts}"
        mode_desc = f"原地覆盖重签（原文件先备份至 {backup_dir.name}/）"
    else:
        out_dir = (args.out_dir or (target_dir / "signed")).expanduser().resolve()
        backup_dir = None
        mode_desc = f"安全输出至 {out_dir}（原文件保持只读不动）"

    print(f"\n执行模式: {mode_desc}")
    if not args.yes and sys.stdin.isatty():
        ans = input(f"确认对以上 {len(plan)} 个镜像执行自动重签？[Y/n]: ").strip().lower()
        if ans not in ("", "y", "yes"):
            print("已取消。")
            return

    print("\n[3/4] 开始执行自动重签...")
    with tempfile.TemporaryDirectory(prefix="avb_resign_") as tmp:
        tmp_dir = Path(tmp)
        stage_dir = tmp_dir / "stage"
        stage_dir.mkdir()

        signed_outputs: dict[tuple[str, str], dict] = {}
        processed: list[dict] = []

        # 阶段 A: 非链式内容分区 (init_boot*)
        for item in plan:
            if item["base"] in ("init_boot", "boot", "recovery") and not item["chained"]:
                dst = stage_dir / item["name"]
                resign_content_partition(avbtool_cmd, item, dst, chained=False, key_cfg=None)
                rec = {"base": item["base"], "slot": item["slot"], "chained": False,
                       "key_cfg": None, "dst": dst, "orig_meta": item["meta"], "src": item["path"]}
                signed_outputs[(item["base"], item["slot"])] = rec
                processed.append(rec)
                print(f"  [完成] {item['name']} (非链式 Hash 页脚)")

        # 阶段 B: 链式内容分区 (boot*, recovery*)
        for item in plan:
            if item["base"] in ("init_boot", "boot", "recovery") and item["chained"]:
                dst = stage_dir / item["name"]
                resign_content_partition(avbtool_cmd, item, dst, chained=True, key_cfg=item["key_cfg"])
                rec = {"base": item["base"], "slot": item["slot"], "chained": True,
                       "key_cfg": item["key_cfg"], "dst": dst, "orig_meta": item["meta"], "src": item["path"]}
                signed_outputs[(item["base"], item["slot"])] = rec
                processed.append(rec)
                print(f"  [完成] {item['name']} (链式 {item['key_cfg']['algo']})")

        # 阶段 C: 链式元数据分区 (vbmeta_system*)
        for item in plan:
            if item["base"] == "vbmeta_system":
                dst = stage_dir / item["name"]
                resign_vbmeta_system(avbtool_cmd, item, dst, item["key_cfg"])
                rec = {"base": item["base"], "slot": item["slot"], "chained": True,
                       "key_cfg": item["key_cfg"], "dst": dst, "orig_meta": item["meta"], "src": item["path"]}
                signed_outputs[(item["base"], item["slot"])] = rec
                processed.append(rec)
                print(f"  [完成] {item['name']} (链式 VBMeta {item['key_cfg']['algo']})")

        # 阶段 D: 顶级根分区 (vbmeta*)
        for item in plan:
            if item["base"] == "vbmeta":
                dst = stage_dir / item["name"]
                up_c, up_h = resign_root_vbmeta(
                    avbtool_cmd, item, dst, item["key_cfg"], signed_outputs, tmp_dir
                )
                rec = {"base": item["base"], "slot": item["slot"], "chained": False,
                       "key_cfg": item["key_cfg"], "dst": dst, "orig_meta": item["meta"], "src": item["path"]}
                processed.append(rec)
                print(
                    f"  [完成] {item['name']} (根 VBMeta {item['key_cfg']['algo']} | "
                    f"更新链式={','.join(up_c) or '无'} | 更新非链式={','.join(up_h) or '无'})"
                )

        # 阶段 E: 全部在临时区验签通过后再落盘
        verify_signed_outputs(avbtool_cmd, processed, tmp_dir)

        if args.in_place:
            backup_dir.mkdir(parents=True, exist_ok=True)
            for rec in processed:
                shutil.copy2(rec["src"], backup_dir / rec["src"].name)
                shutil.copy2(rec["dst"], rec["src"])
                rec["final"] = rec["src"]
            print(f"\n  [已备份] 原始文件已保存至: {backup_dir}")
        else:
            if out_dir.exists() and any(out_dir.iterdir()):
                old_bk = out_dir.with_name(f"{out_dir.name}_backup_{ts}")
                out_dir.rename(old_bk)
                print(f"\n  [已备份] 旧输出目录已重命名为: {old_bk}")
            out_dir.mkdir(parents=True, exist_ok=True)
            for rec in processed:
                final_dst = out_dir / rec["dst"].name
                shutil.copy2(rec["dst"], final_dst)
                rec["final"] = final_dst

    manifest = out_dir / "SHA256SUMS.txt"
    lines = []
    print("\n=== 全部重签并验签通过！最终产物 ===")
    for rec in sorted(processed, key=lambda r: r["final"].name):
        p = rec["final"]
        digest = sha256_file(p)
        lines.append(f"{digest}  {p.name}")
        print(f"  {p.name:<24} {p.stat().st_size:>10} bytes  SHA256: {digest[:16]}...")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n输出目录: {out_dir}")
    print(f"校验清单: {manifest}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n已中断。")
