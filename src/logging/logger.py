"""
セキュリティログ記録システム
構造化ログ（JSON形式）でセキュリティイベントを記録
"""

import json
import logging
import os
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Dict, Any, Optional


class SecurityLogger:
    """セキュリティイベント用のロガークラス"""
    
    def __init__(self, config: Dict[str, Any]):
        """
        初期化
        
        Args:
            config: ログ設定
        """
        self.config = config
        self.log_dir = Path(config.get('output_dir', 'logs'))
        self.log_dir.mkdir(parents=True, exist_ok=True)
        
        # 各種ロガーの初期化
        self.access_logger = self._setup_logger('access', config['files']['access'])
        self.security_logger = self._setup_logger('security', config['files']['security'])
        self.error_logger = self._setup_logger('error', config['files']['error'])
        self.alert_logger = self._setup_logger('alert', config['files']['alert'])
    
    def _setup_logger(self, name: str, filename: str) -> logging.Logger:
        """
        ロガーのセットアップ
        
        Args:
            name: ロガー名
            filename: ログファイル名
            
        Returns:
            設定済みのロガー
        """
        logger = logging.getLogger(name)
        logger.setLevel(getattr(logging, self.config.get('level', 'INFO')))
        
        # 既存のハンドラをクリア
        logger.handlers.clear()
        
        # ファイルハンドラの設定（ローテーション付き）
        log_path = self.log_dir / filename
        handler = RotatingFileHandler(
            log_path,
            maxBytes=self.config['rotation']['max_bytes'],
            backupCount=self.config['rotation']['backup_count']
        )
        
        # JSON形式のフォーマッター
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        
        # コンソール出力も追加
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(ColoredFormatter())
        logger.addHandler(console_handler)
        
        return logger
    
    def log_access(self, ip: str, method: str, path: str, status: int, 
                   user_agent: str = "", user: str = "anonymous"):
        """
        アクセスログを記録
        
        Args:
            ip: IPアドレス
            method: HTTPメソッド
            path: アクセスパス
            status: ステータスコード
            user_agent: ユーザーエージェント
            user: ユーザー名
        """
        self.access_logger.info("Access", extra={
            'event_type': 'access',
            'ip': ip,
            'method': method,
            'path': path,
            'status': status,
            'user_agent': user_agent,
            'user': user
        })
    
    def log_security_event(self, event_type: str, severity: str, 
                          description: str, details: Optional[Dict] = None):
        """
        セキュリティイベントを記録
        
        Args:
            event_type: イベントタイプ
            severity: 重要度
            description: 説明
            details: 詳細情報
        """
        log_data = {
            'event_type': event_type,
            'severity': severity,
            'description': description
        }
        if details:
            log_data.update(details)
        
        self.security_logger.warning("Security Event", extra=log_data)
    
    def log_error(self, error_type: str, message: str, 
                  stack_trace: Optional[str] = None):
        """
        エラーログを記録
        
        Args:
            error_type: エラータイプ
            message: エラーメッセージ
            stack_trace: スタックトレース
        """
        self.error_logger.error("Error", extra={
            'event_type': 'error',
            'error_type': error_type,
            'message': message,
            'stack_trace': stack_trace
        })
    
    def log_alert(self, alert_level: str, alert_type: str, 
                  message: str, details: Optional[Dict] = None):
        """
        アラートログを記録
        
        Args:
            alert_level: アラートレベル
            alert_type: アラートタイプ
            message: メッセージ
            details: 詳細情報
        """
        log_data = {
            'event_type': 'alert',
            'alert_level': alert_level,
            'alert_type': alert_type,
            'message': message
        }
        if details:
            log_data.update(details)
        
        self.alert_logger.critical("Alert", extra=log_data)


class JsonFormatter(logging.Formatter):
    """JSON形式のログフォーマッター"""
    
    def format(self, record: logging.LogRecord) -> str:
        """
        ログレコードをJSON形式に変換
        
        Args:
            record: ログレコード
            
        Returns:
            JSON形式の文字列
        """
        log_data = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage()
        }
        
        # extraフィールドを追加
        if hasattr(record, '__dict__'):
            for key, value in record.__dict__.items():
                if key not in ['name', 'msg', 'args', 'created', 'filename', 
                              'funcName', 'levelname', 'levelno', 'lineno', 
                              'module', 'msecs', 'message', 'pathname', 
                              'process', 'processName', 'relativeCreated', 
                              'thread', 'threadName', 'exc_info', 'exc_text',
                              'stack_info']:
                    log_data[key] = value
        
        return json.dumps(log_data, ensure_ascii=False)


class ColoredFormatter(logging.Formatter):
    """コンソール出力用のカラーフォーマッター"""
    
    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',    # Red
        'CRITICAL': '\033[35m'  # Magenta
    }
    RESET = '\033[0m'
    
    def format(self, record: logging.LogRecord) -> str:
        """
        カラー付きフォーマット
        
        Args:
            record: ログレコード
            
        Returns:
            カラー付き文字列
        """
        color = self.COLORS.get(record.levelname, self.RESET)
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        message = f"{color}[{timestamp}] [{record.levelname}] {record.getMessage()}{self.RESET}"
        
        return message


# テスト実行
if __name__ == "__main__":
    # テスト用の設定
    test_config = {
        'level': 'INFO',
        'format': 'json',
        'output_dir': '../../logs',
        'rotation': {
            'max_bytes': 10485760,
            'backup_count': 5
        },
        'files': {
            'access': 'access.log',
            'security': 'security.log',
            'error': 'error.log',
            'alert': 'alert.log'
        }
    }
    
    # ロガーの初期化
    logger = SecurityLogger(test_config)
    
    print("=== ログ記録システムのテスト ===\n")
    
    # アクセスログのテスト
    print("1. アクセスログの記録...")
    logger.log_access(
        ip="192.168.1.100",
        method="GET",
        path="/api/users",
        status=200,
        user_agent="Mozilla/5.0",
        user="john_doe"
    )
    
    # セキュリティイベントのテスト
    print("2. セキュリティイベントの記録...")
    logger.log_security_event(
        event_type="brute_force_attempt",
        severity="HIGH",
        description="複数回のログイン失敗を検出",
        details={
            'ip': '10.0.0.50',
            'failed_attempts': 5,
            'username': 'admin'
        }
    )
    
    # エラーログのテスト
    print("3. エラーログの記録...")
    logger.log_error(
        error_type="DatabaseError",
        message="データベース接続に失敗しました",
        stack_trace="Traceback (most recent call last)..."
    )
    
    # アラートログのテスト
    print("4. アラートログの記録...")
    logger.log_alert(
        alert_level="CRITICAL",
        alert_type="sql_injection",
        message="SQLインジェクション攻撃を検出",
        details={
            'ip': '203.0.113.42',
            'path': '/login',
            'payload': "' OR '1'='1"
        }
    )
    
    print("\n✓ ログファイルが生成されました")
    print(f"  - {test_config['output_dir']}/access.log")
    print(f"  - {test_config['output_dir']}/security.log")
    print(f"  - {test_config['output_dir']}/error.log")
    print(f"  - {test_config['output_dir']}/alert.log")

# Made with Bob
