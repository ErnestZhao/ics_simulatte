#!/usr/bin/env bash
#
# icsgen 安装脚本。
#
# 默认做可编辑安装（pip install -e ".[dev,web,live]"）。加 --reinstall 会先卸载
# 已装的 icsgen（清掉 site-packages 里残留的 .pth）再带依赖重装 —— 因为旧
# .pth 会让 pip 的构建隔离子进程报错（No module named 'json' / 'traceback'）。
#
# 用法：
#   ./install.sh [选项]
#
# 选项：
#   --extras LIST    逗号分隔的可选依赖组，默认 "dev,web,live"；填 "none" 表示不带 extras
#   --reinstall      先 pip uninstall -y icsgen 再带依赖重装（覆盖安装）
#   --python PY      指定 Python 解释器，默认 python3
#   -h, --help       显示帮助
set -euo pipefail

EXTRAS="dev,web,live"
REINSTALL=0
PYTHON="python3"

usage() {
    cat <<'EOF'
icsgen 安装脚本

用法:
  ./install.sh [选项]

选项:
  --extras LIST   逗号分隔的可选依赖组，默认 "dev,web,live"；"none" 表示不带 extras
                  （live 装的是 live 生成要的外部协议栈：asyncua /
                   bacpypes3 / pycomm3 / python-snap7）
  --reinstall     先卸载已装的 icsgen（清掉残留 .pth）再带依赖重装，
                  用于解决构建隔离子进程报错（No module named 'json'）
  --python PY     指定 Python 解释器，默认 python3
  -h, --help      显示本帮助
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --extras)
            EXTRAS="${2:?--extras 需要一个值}"
            shift 2
            ;;
        --extras=*)
            EXTRAS="${1#*=}"
            shift
            ;;
        --reinstall)
            REINSTALL=1
            shift
            ;;
        --python)
            PYTHON="${2:?--python 需要一个值}"
            shift 2
            ;;
        --python=*)
            PYTHON="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "未知参数: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

cd "$(dirname "$0")"

if [[ "$EXTRAS" == "none" || -z "$EXTRAS" ]]; then
    TARGET="."
else
    TARGET=".[${EXTRAS}]"
fi

if [[ "$REINSTALL" -eq 1 ]]; then
    echo "==> 卸载已安装的 icsgen（清掉残留 .pth，否则重装会在构建隔离子进程报错）"
    "$PYTHON" -m pip uninstall -y icsgen
fi

echo "==> 可编辑安装: $TARGET"
exec "$PYTHON" -m pip install -e "$TARGET"
