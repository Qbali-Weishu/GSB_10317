<?php
/**
 * 有漏洞的文件上传接口 - 用于测试上传扫描工具
 * 注意：这是一个故意存在漏洞的测试脚本，仅用于教育目的
 */

$upload_dir = __DIR__ . '/uploads/';
$web_upload_dir = 'uploads/';

// 创建上传目录
if (!is_dir($upload_dir)) {
    mkdir($upload_dir, 0755, true);
}

// 显示上传表单
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    ?>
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
                <li>可以上传 PHP/JSP/ASP 等脚本文件</li>
                <li>支持双扩展名绕过 (如 php.jpg)</li>
            </ul>
        </div>
    </body>
    </html>
    <?php
    exit;
}

// 处理上传
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
    $file = $_FILES['file'];
    
    // 检查上传错误
    if ($file['error'] !== UPLOAD_ERR_OK) {
        echo json_encode(['success' => false, 'error' => '上传错误: ' . $file['error']]);
        exit;
    }
    
    $filename = basename($file['name']);
    $target_path = $upload_dir . $filename;
    
    // 尝试移动上传的文件 - 没有任何安全检查!
    if (move_uploaded_file($file['tmp_name'], $target_path)) {
        $web_path = $web_upload_dir . $filename;
        
        // 返回成功信息，包含上传路径
        $response = [
            'success' => true,
            'message' => '文件上传成功',
            'filename' => $filename,
            'path' => $web_path,
            'url' => 'http://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['REQUEST_URI']) . '/' . $web_path
        ];
        
        // 也以 HTML 形式显示，方便从响应中提取路径
        echo '<html><body>';
        echo '<h2>上传成功!</h2>';
        echo '<p>文件名: ' . htmlspecialchars($filename) . '</p>';
        echo '<p>路径: <a href="' . htmlspecialchars($web_path) . '">' . htmlspecialchars($web_path) . '</a></p>';
        echo '<img src="' . htmlspecialchars($web_path) . '" alt="上传的图片" style="max-width: 200px;">';
        echo '</body></html>';
        
        error_log("文件上传成功: " . $target_path);
    } else {
        echo json_encode(['success' => false, 'error' => '无法保存文件']);
    }
}
