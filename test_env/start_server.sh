#!/bin/bash

# PHP 服务器启动脚本
# 用于启动有漏洞的文件上传测试环境

echo "=========================================="
echo "文件上传漏洞测试环境"
echo "=========================================="
echo ""

# 检查 PHP 是否安装
if ! command -v php &> /dev/null; then
    echo "错误: 未找到 PHP，请先安装 PHP"
    exit 1
fi

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPLOADS_DIR="$SCRIPT_DIR/uploads"

# 创建上传目录
if [ ! -d "$UPLOADS_DIR" ]; then
    mkdir -p "$UPLOADS_DIR"
    echo "[*] 创建上传目录: $UPLOADS_DIR"
fi

# 设置权限
chmod 755 "$UPLOADS_DIR"

echo "[*] 测试环境目录: $SCRIPT_DIR"
echo "[*] 上传目录: $UPLOADS_DIR"
echo ""

# 启动 PHP 内置服务器
HOST="127.0.0.1"
PORT="8080"

echo "[*] 启动 PHP 服务器在 http://$HOST:$PORT"
echo "[*] 访问 http://$HOST:$PORT/vulnerable_upload.php 查看上传界面"
echo "[*] 按 Ctrl+C 停止服务器"
echo ""
echo "=========================================="
echo "测试命令:"
echo "python3 upload_scanner.py -u http://$HOST:$PORT/vulnerable_upload.php"
echo "=========================================="
echo ""

# 启动服务器
php -S "$HOST:$PORT" -t "$SCRIPT_DIR"
