#!/system/bin/sh
# ==============================================================================
# Android A/B 分区 Root 只读提取脚本
# 默认提取 6 个分区: vbmeta / vbmeta_system / boot / init_boot / recovery / abl
# 兼容: Termux (KernelSU / Magisk) 与 adb shell
# 特性:
#   1. 严格只读提取，绝不写入任何 /dev/block 设备
#   2. 默认顺带只读备份 abl 分区（如需跳过可传 --no-abl）
#   3. 优先直接从目标槽位的 vbmeta 分区读取真实系统版本号命名目录（例如 -s other 提取 OTA 新槽位时
#      直接读出新版号 ZUXOS_1.5.10.358_b，而非当前旧系统的 getprop 版本号）
#   4. 自动提权 (su)，并在提取完成后自动将文件归属权还原给原 Termux 用户，方便直接用 avb_resign.py 重签
#   5. 自动做剩余空间预检、逐分区核对提取字节数是否与块设备完全一致，并生成 SHA256SUMS.txt
# ==============================================================================

set -eu

BASE_PARTITIONS="vbmeta vbmeta_system boot init_boot recovery"
SLOT_MODE="current"   # current | other | a | b | both
OUT_DIR=""
NO_SUFFIX=0
INCLUDE_ABL=1         # 默认提取 abl
ORIG_UID="${DUMP_ORIG_UID:-}"
ORIG_GID="${DUMP_ORIG_GID:-}"
ORIG_PWD="${DUMP_ORIG_PWD:-}"

usage() {
  cat <<'EOF'
用法:
  sh dump_avb_parts.sh [选项]

选项:
  -s, --slot <mode>   指定提取槽位:
                        current  当前正在运行的槽位 (默认)
                        other    非活动槽位 (适合 OTA 刚装完未重启时提取新版镜像，自动从新槽位 vbmeta 读新版号)
                        a        强制提取 _a 槽位
                        b        强制提取 _b 槽位
                        both     同时提取 _a 和 _b 两个槽位
      --no-abl        跳过 abl 分区，仅提取 5 个 AVB 分区 (默认会提取 abl)
  -o, --out <dir>     自定义输出目录 (默认自动按目标槽位 vbmeta 版本号命名，如 ./ZUXOS_1.5.10.358_b)
      --no-suffix     输出文件名不带 _a/_b 后缀 (例如 boot.img；--slot both 时无效)
  -h, --help          显示本帮助

示例:
  sh dump_avb_parts.sh                       # 提取当前槽位 6 分区，目录如 ./ZUXOS_1.5.10.259_a
  sh dump_avb_parts.sh -s other              # OTA 未重启前提取新槽位，自动读新槽位 vbmeta 命名为 ./ZUXOS_1.5.10.358_b
  sh dump_avb_parts.sh -s both               # 提取双槽位，若版本不同自动命名为 ./ZUXOS_1.5.10.259_a-ZUXOS_1.5.10.358_b
  sh dump_avb_parts.sh --no-abl              # 仅提取 5 个 AVB 分区，不备份 abl
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -s|--slot)
      [ $# -ge 2 ] || { echo "[错误] $1 需要参数"; exit 1; }
      SLOT_MODE="$2"
      shift 2
      ;;
    -a|--include-abl)
      INCLUDE_ABL=1
      shift
      ;;
    --no-abl)
      INCLUDE_ABL=0
      shift
      ;;
    -o|--out)
      [ $# -ge 2 ] || { echo "[错误] $1 需要参数"; exit 1; }
      OUT_DIR="$2"
      shift 2
      ;;
    --no-suffix)
      NO_SUFFIX=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[错误] 未知参数: $1"
      usage
      exit 1
      ;;
  esac
done

case "$SLOT_MODE" in
  current|other|a|b|both) ;;
  *)
    echo "[错误] 无效的槽位模式: $SLOT_MODE (仅支持 current / other / a / b / both)"
    exit 1
    ;;
esac

PARTITIONS="$BASE_PARTITIONS"
if [ "$INCLUDE_ABL" -eq 1 ]; then
  PARTITIONS="${PARTITIONS} abl"
fi

# 若当前非 root，记录原始 UID/GID 和工作目录，通过 su 重新执行自身
if [ "$(id -u)" -ne 0 ]; then
  if ! command -v su >/dev/null 2>&1; then
    echo "[错误] 未找到 su 命令，请确认设备已获取 Root 权限并在 KernelSU/Magisk 中对当前终端授权。"
    exit 1
  fi
  SELF_DIR=$(cd "$(dirname "$0")" && pwd)
  SELF_PATH="${SELF_DIR}/$(basename "$0")"
  CALLER_UID=$(id -u)
  CALLER_GID=$(id -g)
  CALLER_PWD=$(pwd)

  sq() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
  }
  CMD="DUMP_ORIG_UID=${CALLER_UID} DUMP_ORIG_GID=${CALLER_GID} DUMP_ORIG_PWD=$(sq "$CALLER_PWD") sh $(sq "$SELF_PATH") --slot $(sq "$SLOT_MODE")"
  [ -n "$OUT_DIR" ] && CMD="$CMD --out $(sq "$OUT_DIR")"
  [ "$NO_SUFFIX" -eq 1 ] && CMD="$CMD --no-suffix"
  [ "$INCLUDE_ABL" -eq 0 ] && CMD="$CMD --no-abl"

  echo "[提权] 正在请求 Root 权限执行分区提取..."
  exec su -c "$CMD"
fi

# 切回调用时的工作目录（防止 su 默认切到 /）
if [ -n "$ORIG_PWD" ] && [ -d "$ORIG_PWD" ]; then
  cd "$ORIG_PWD"
fi

# 1. 查找块设备 by-name 目录
BY_NAME_DIR=""
for cand in \
  /dev/block/by-name \
  /dev/block/bootdevice/by-name \
  /dev/block/platform/soc/*.ufshc/by-name \
  /dev/block/platform/soc/*.sdhci/by-name
do
  if [ -d "$cand" ]; then
    BY_NAME_DIR="$cand"
    break
  fi
done

if [ -z "$BY_NAME_DIR" ]; then
  echo "[错误] 未找到 /dev/block/by-name 目录，无法定位分区。"
  exit 1
fi

# 2. 解析当前槽位与目标槽位列表
ACTIVE_SUFFIX=$(getprop ro.boot.slot_suffix 2>/dev/null || true)
case "$ACTIVE_SUFFIX" in
  _a|_b) ;;
  *)
    ACTIVE_SUFFIX=""
    ;;
esac

SLOTS=""
SLOT_TAG=""
case "$SLOT_MODE" in
  current)
    SLOTS="${ACTIVE_SUFFIX:-none}"
    SLOT_TAG="${ACTIVE_SUFFIX}"
    ;;
  other)
    if [ "$ACTIVE_SUFFIX" = "_a" ]; then
      SLOTS="_b"
      SLOT_TAG="_b"
    elif [ "$ACTIVE_SUFFIX" = "_b" ]; then
      SLOTS="_a"
      SLOT_TAG="_a"
    else
      echo "[错误] 无法确定当前 A/B 槽位 (ro.boot.slot_suffix='$ACTIVE_SUFFIX')，无法使用 --slot other。"
      exit 1
    fi
    ;;
  a)
    SLOTS="_a"
    SLOT_TAG="_a"
    ;;
  b)
    SLOTS="_b"
    SLOT_TAG="_b"
    ;;
  both)
    SLOTS="_a _b"
    SLOT_TAG="_ab"
    if [ "$NO_SUFFIX" -eq 1 ]; then
      echo "[提示] --slot both 模式下自动忽略 --no-suffix，以防双槽位文件互相覆盖。"
      NO_SUFFIX=0
    fi
    ;;
esac

# 3. 版本号解析函数：直接从指定槽位的 vbmeta 块设备读取真实系统版本号
parse_version_from_text() {
  raw_text="$1"
  [ -n "$raw_text" ] || return 1

  # 优先精确提取 ZUXOS_x.y.z(.w) 或 ZUI_x.y.z(.w)
  ver=$(printf '%s\n' "$raw_text" | LC_ALL=C sed -n 's/.*\(ZUXOS_[0-9][0-9.]*\).*/\1/p' | head -n 1 | LC_ALL=C sed 's/\.$//')
  if [ -n "$ver" ]; then
    printf '%s\n' "$ver"
    return 0
  fi
  ver=$(printf '%s\n' "$raw_text" | LC_ALL=C sed -n 's/.*\(ZUI_[0-9][0-9.]*\).*/\1/p' | head -n 1 | LC_ALL=C sed 's/\.$//')
  if [ -n "$ver" ]; then
    printf '%s\n' "$ver"
    return 0
  fi

  # 通用 Android fingerprint 兜底: brand/product/device:ver/build/INCREMENTAL:type/tags
  inc=$(printf '%s\n' "$raw_text" | LC_ALL=C sed -n 's|.*:[0-9A-Za-z._-]*/[^/]*/\([^:]*\):[a-zA-Z0-9_-]*/.*|\1|p' | head -n 1)
  if [ -n "$inc" ]; then
    clean=$(printf '%s' "$inc" | LC_ALL=C tr -cs 'A-Za-z0-9._-' '_' | LC_ALL=C sed 's/^_*//; s/_*$//')
    if [ -n "$clean" ]; then
      printf '%s\n' "$clean"
      return 0
    fi
  fi

  return 1
}

read_vbmeta_version() {
  slot_suffix="$1"
  [ "$slot_suffix" = "none" ] && slot_suffix=""
  vb_dev="${BY_NAME_DIR}/vbmeta${slot_suffix}"
  if [ ! -e "$vb_dev" ] && [ -n "$slot_suffix" ] && [ -e "${BY_NAME_DIR}/vbmeta" ]; then
    vb_dev="${BY_NAME_DIR}/vbmeta"
  fi
  [ -e "$vb_dev" ] || return 1

  # 验证 AVB0 头部魔数（按 4KB 对齐读取块设备再截前 4 字节，兼容所有 UFS/eMMC 设备）
  magic=$(dd if="$vb_dev" bs=4096 count=1 2>/dev/null | LC_ALL=C dd bs=1 count=4 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9' || true)
  [ "$magic" = "AVB0" ] || return 1

  # 读取 64KB vbmeta，按空字节拆行并保留可打印 ASCII 字符（注意 '-' 放在字符集末尾）
  vb_strings=$(dd if="$vb_dev" bs=65536 count=1 2>/dev/null \
    | LC_ALL=C tr '\0' '\n' \
    | LC_ALL=C tr -cd 'A-Za-z0-9._:/\n-')

  # 仅从包含 fingerprint / keys / ZUXOS / ZUI 的 Property 行提取，避免二进制噪声干扰
  candidates=$(printf '%s\n' "$vb_strings" | LC_ALL=C grep -E 'ZUXOS_[0-9]|ZUI_[0-9]|release-keys|test-keys' || true)
  if [ -n "$candidates" ]; then
    ver=$(parse_version_from_text "$candidates" || true)
    if [ -n "$ver" ]; then
      printf '%s\n' "$ver"
      return 0
    fi
  fi

  return 1
}

extract_running_version() {
  for prop_name in \
    ro.build.version.incremental \
    ro.build.display.id \
    ro.zuxos.version \
    ro.zui.version \
    ro.build.fingerprint
  do
    val=$(getprop "$prop_name" 2>/dev/null || true)
    [ -n "$val" ] || continue
    ver=$(parse_version_from_text "$val" || true)
    if [ -n "$ver" ]; then
      printf '%s\n' "$ver"
      return 0
    fi
  done

  for prop_name in ro.build.version.incremental ro.build.display.id; do
    val=$(getprop "$prop_name" 2>/dev/null || true)
    if [ -n "$val" ]; then
      clean=$(printf '%s' "$val" | LC_ALL=C tr -cs 'A-Za-z0-9._-' '_' | LC_ALL=C sed 's/^_*//; s/_*$//')
      if [ -n "$clean" ]; then
        printf '%s\n' "$clean"
        return 0
      fi
    fi
  done

  printf '%s\n' "dump"
}

TS=$(date +%Y%m%d_%H%M%S 2>/dev/null || echo "now")
MODEL=$(getprop ro.product.model 2>/dev/null || echo "unknown")
FINGERPRINT=$(getprop ro.build.fingerprint 2>/dev/null || echo "unknown")
RUNNING_VERSION=$(extract_running_version)

# 决定最终目录名与版本号来源
TARGET_VERSION=""
VERSION_SOURCE=""
DEFAULT_DIR_NAME=""

if [ "$SLOT_MODE" = "both" ]; then
  VER_A=$(read_vbmeta_version "_a" || true)
  VER_B=$(read_vbmeta_version "_b" || true)
  [ -z "$VER_A" ] && [ "$ACTIVE_SUFFIX" = "_a" ] && VER_A="$RUNNING_VERSION"
  [ -z "$VER_B" ] && [ "$ACTIVE_SUFFIX" = "_b" ] && VER_B="$RUNNING_VERSION"
  VER_A="${VER_A:-unknown}"
  VER_B="${VER_B:-unknown}"

  if [ "$VER_A" = "$VER_B" ] && [ "$VER_A" != "unknown" ]; then
    TARGET_