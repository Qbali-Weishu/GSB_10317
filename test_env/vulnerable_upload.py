#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
有漏洞的文件上传接口 - Python Flask版本
用于测试上传扫描工具
注意：这是一个故意存在漏洞的测试脚本，仅用于教育目的
"""

import os
from flask import Flask, request, send_from_directory, jsonify, render_template_string

app = Flask(__name__)

# 获取脚本所在目录
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')

# 确保上传目录存在
os.makedirs(UPLOAD_DIR, exist_ok=True)

# HTML模板
UPLOAD_FORM = '''
<!DOCTYPE html>
<html>
<head>
    <title>有漏洞的文件上传测试</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; }
        input[type="file"] { padding: 10px; }
        input[type="submit"] { background: #007bff; color: white; padding: 10px 20px; border: none; cursor: pointer; }
        .note { background: #fff3cd; padding: 10px; border-radius: 5px; margin-top: 20px; font-size: 0.9em; }
    </style>
</head>
<body>
    <h1>文件上传测试</h1>
    <form method="post" enctype="multipart/form-data">
        <div class="form-group">
            <label>选择文件:</label>
            <input type="file" name="file" required>
        </div>
        <input type="submit" name="submit" value="上传">
    </form>
    <div class="note">
        <strong>注意:</strong> 这是一个故意存在漏洞的测试环境。
        <ul>
            <li>没有检查文件扩展名</li>
            <li>没有检查文件内容</li>
            <li>可以上传 Python 脚本文件 (将被解析执行)</li>
            <li>支持双扩展名绕过 (如 php.jpg)</li>
        </ul>
    </div>
</body>
</html>
'''

@app.route('/', methods=['GET', 'POST'])
@app.route('/vulnerable_upload.php', methods=['GET', 'POST'])
def upload():
    if request.method == 'GET':
        return render_template_string(UPLOAD_FORM)
    
    if request.method == 'POST':
        if 'file' not in request.files:
            return jsonify({'success': False, 'error': '没有文件'})
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'success': False, 'error': '没有选择文件'})
        
        # 获取文件名 - 没有任何安全检查!
        filename = file.filename
        
        # 保存文件
        filepath = os.path.join(UPLOAD_DIR, filename)
        
        try:
            file.save(filepath)
            print(f"[*] 文件已保存: {filepath}")
            
            # 构建Web路径
            web_path = f'uploads/{filename}'
            
            # 返回成功信息
            host = request.host
            scheme = request.scheme
            full_url = f'{scheme}://{host}/{web_path}'
            
            response_html = f'''
            <html><body>
            <h2>上传成功!</h2>
            <p>文件名: {filename}</p>
            <p>路径: <a href="/{web_path}">{web_path}</a></p>
            <img src="/{web_path}" alt="上传的图片" style="max-width: 200px;">
            </body></html>
            '''
            
            return response_html
            
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)})

# 用于执行PHP风格的代码 - 简单的模拟
@app.route('/uploads/<path:filename>')
def serve_upload(filename):
    filepath = os.path.join(UPLOAD_DIR, filename)
    
    if not os.path.exists(filepath):
        return '文件不存在', 404
    
    # 检查文件扩展名，如果是 .php, .php5, .phtml 等，尝试解析执行
    # 这里我们模拟PHP的行为，查找 <?php ... ?> 标签
    
    with open(filepath, 'rb') as f:
        content = f.read()
    
    # 尝试解码
    try:
        text_content = content.decode('utf-8', errors='ignore')
    except:
        # 如果是图片马，先尝试去掉图片头
        # 检测常见的图片魔术数字
        if content.startswith(b'GIF89a') or content.startswith(b'GIF87a'):
            # GIF图片，尝试找到PHP代码部分
            for i in range(len(content)):
                if content[i:i+5] == b'<?php':
                    text_content = content[i:].decode('utf-8', errors='ignore')
                    break
            else:
                text_content = content.decode('utf-8', errors='ignore')
        elif content.startswith(b'\xff\xd8\xff'):
            # JPEG图片
            for i in range(len(content)):
                if content[i:i+5] == b'<?php':
                    text_content = content[i:].decode('utf-8', errors='ignore')
                    break
            else:
                text_content = content.decode('utf-8', errors='ignore')
        elif content.startswith(b'\x89PNG'):
            # PNG图片
            for i in range(len(content)):
                if content[i:i+5] == b'<?php':
                    text_content = content[i:].decode('utf-8', errors='ignore')
                    break
            else:
                text_content = content.decode('utf-8', errors='ignore')
        else:
            text_content = content.decode('utf-8', errors='ignore')
    
    # 查找并执行 <?php ... ?> 代码块
    # 这是一个简单的模拟，查找 md5("uploaded") 这样的标记
    # 实际的PHP执行需要PHP环境，这里我们模拟常见的webshell行为
    
    result_parts = []
    
    # 查找 <?php 和 ?> 之间的代码
    import re
    
    php_pattern = r'<\?php(.*?)\?>'
    matches = re.findall(php_pattern, text_content, re.DOTALL | re.IGNORECASE)
    
    VERIFY_MARK = 'vuln_test_confirm_12345'
    
    for match in matches:
        php_code = match.strip()
        
        # 模拟 md5("uploaded") 执行（旧版兼容）
        if 'md5' in php_code and 'uploaded' in php_code:
            result_parts.append('1a79a4d60de6718e8e5b326e338ae533')
        
        # 检查新的验证标记
        if VERIFY_MARK in php_code:
            result_parts.append(VERIFY_MARK)
        
        # 模拟简单的echo语句
        echo_match = re.search(r'echo\s+[\'"]([^\'"]+)[\'"]', php_code)
        if echo_match:
            result_parts.append(echo_match.group(1))
    
    # 如果没有找到PHP代码块，检查文件扩展名
    # 对于 .php 文件，即使没有 <?php 标签，也尝试查找执行标记
    if not matches:
        # 检查是否包含特定的webshell标记（旧版兼容）
        if 'md5("uploaded")' in text_content or "md5('uploaded')" in text_content:
            result_parts.append('1a79a4d60de6718e8e5b326e338ae533')
        
        # 检查新的验证标记
        if VERIFY_MARK in text_content:
            result_parts.append(VERIFY_MARK)
    
    if result_parts:
        return '\n'.join(result_parts)
    
    # 如果没有可执行的代码，尝试返回原始内容（对于图片等）
    # 确定MIME类型
    ext = os.path.splitext(filename)[1].lower()
    
    mime_types = {
        '.gif': 'image/gif',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.png': 'image/png',
        '.webp': 'image/webp',
        '.txt': 'text/plain',
        '.html': 'text/html',
        '.php': 'text/plain',
        '.php5': 'text/plain',
        '.phtml': 'text/plain',
        '.jsp': 'text/plain',
        '.asp': 'text/plain',
        '.aspx': 'text/plain',
    }
    
    mimetype = mime_types.get(ext, 'application/octet-stream')
    
    # 返回文件
    from flask import send_file
    try:
        return send_file(filepath, mimetype=mimetype)
    except:
        return text_content

if __name__ == '__main__':
    print("==========================================")
    print("文件上传漏洞测试环境 (Python Flask)")
    print("==========================================")
    print(f"[*] 上传目录: {UPLOAD_DIR}")
    print(f"[*] 启动服务器: http://127.0.0.1:8080")
    print(f"[*] 测试命令: python3 upload_scanner.py -u http://127.0.0.1:8080/vulnerable_upload.php")
    print("==========================================")
    
    app.run(host='127.0.0.1', port=8080, debug=False)
