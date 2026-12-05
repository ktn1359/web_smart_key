<?php
require_once __DIR__.'/common.php'; header('Content-Type: application/json; charset=utf-8'); if(empty($_SESSION['user_id'])){http_response_code(401);echo json_encode(['error'=>'unauthorized']);exit;} echo json_encode(['ok'=>true,'user_id'=>(int)$_SESSION['user_id']],JSON_UNESCAPED_UNICODE);
