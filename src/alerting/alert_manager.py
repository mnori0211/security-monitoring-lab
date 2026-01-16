"""
セキュリティイベントアラートシステム
リアルタイムでセキュリティイベントを通知
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
import json


class AlertManager:
    """アラート管理クラス"""
    
    # アラートレベルの定義
    ALERT_LEVELS = {
        'LOW': 1,
        'MEDIUM': 2,
        'HIGH': 3,
        'CRITICAL': 4
    }
    
    def __init__(self, config: Dict):
        """
        初期化
        
        Args:
            config: アラート設定
        """
        self.config = config
        self.alert_history = []
        self.suppressed_alerts = defaultdict(list)  # alert_key -> [timestamp, ...]
        
    def create_alert(self, alert_level: str, alert_type: str, 
                    message: str, details: Optional[Dict] = None) -> Dict:
        """
        アラートを作成
        
        Args:
            alert_level: アラートレベル
            alert_type: アラートタイプ
            message: メッセージ
            details: 詳細情報
            
        Returns:
            アラート情報
        """
        alert = {
            'timestamp': datetime.now().isoformat(),
            'alert_id': self._generate_alert_id(),
            'level': alert_level,
            'type': alert_type,
            'message': message,
            'details': details or {},
            'status': 'new'
        }
        
        return alert
    
    def _generate_alert_id(self) -> str:
        """
        アラートIDを生成
        
        Returns:
            ユニークなアラートID
        """
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S%f')
        return f"ALERT-{timestamp}"
    
    def should_suppress(self, alert: Dict) -> bool:
        """
        アラートを抑制すべきかチェック
        
        Args:
            alert: アラート情報
            
        Returns:
            抑制フラグ
        """
        if not self.config['suppression']['enabled']:
            return False
        
        # アラートのキーを生成（同じタイプ・詳細のアラートを識別）
        alert_key = f"{alert['type']}:{json.dumps(alert['details'], sort_keys=True)}"
        
        now = datetime.now()
        time_window = timedelta(
            seconds=self.config['suppression']['time_window_seconds']
        )
        
        # 古いエントリを削除
        self.suppressed_alerts[alert_key] = [
            t for t in self.suppressed_alerts[alert_key]
            if now - t < time_window
        ]
        
        # 同じアラートが時間窓内に存在するかチェック
        if self.suppressed_alerts[alert_key]:
            return True
        
        # 新しいアラートを記録
        self.suppressed_alerts[alert_key].append(now)
        return False
    
    def send_alert(self, alert: Dict):
        """
        アラートを送信
        
        Args:
            alert: アラート情報
        """
        if not self.config['enabled']:
            return
        
        # 抑制チェック
        if self.should_suppress(alert):
            print(f"[抑制] アラートが抑制されました: {alert['type']}")
            return
        
        # アラート履歴に追加
        self.alert_history.append(alert)
        
        # 各チャネルに送信
        alert_level_value = self.ALERT_LEVELS.get(alert['level'], 0)
        
        # コンソール通知
        if self._should_notify('console', alert_level_value):
            self._send_to_console(alert)
        
        # メール通知
        if self._should_notify('email', alert_level_value):
            self._send_to_email(alert)
        
        # Slack通知
        if self._should_notify('slack', alert_level_value):
            self._send_to_slack(alert)
    
    def _should_notify(self, channel: str, alert_level_value: int) -> bool:
        """
        チャネルに通知すべきかチェック
        
        Args:
            channel: 通知チャネル
            alert_level_value: アラートレベルの値
            
        Returns:
            通知フラグ
        """
        channel_config = self.config['channels'].get(channel, {})
        
        if not channel_config.get('enabled', False):
            return False
        
        min_level = channel_config.get('min_level', 'LOW')
        min_level_value = self.ALERT_LEVELS.get(min_level, 0)
        
        return alert_level_value >= min_level_value
    
    def _send_to_console(self, alert: Dict):
        """
        コンソールに通知
        
        Args:
            alert: アラート情報
        """
        # カラーコード
        colors = {
            'LOW': '\033[36m',      # Cyan
            'MEDIUM': '\033[33m',   # Yellow
            'HIGH': '\033[31m',     # Red
            'CRITICAL': '\033[35m'  # Magenta
        }
        reset = '\033[0m'
        
        color = colors.get(alert['level'], reset)
        
        print(f"\n{color}{'='*60}")
        print(f"🚨 セキュリティアラート [{alert['level']}]")
        print(f"{'='*60}{reset}")
        print(f"ID: {alert['alert_id']}")
        print(f"時刻: {alert['timestamp']}")
        print(f"タイプ: {alert['type']}")
        print(f"メッセージ: {alert['message']}")
        
        if alert['details']:
            print(f"\n詳細:")
            for key, value in alert['details'].items():
                print(f"  - {key}: {value}")
        
        print(f"{color}{'='*60}{reset}\n")
    
    def _send_to_email(self, alert: Dict):
        """
        メール通知（シミュレーション）
        
        Args:
            alert: アラート情報
        """
        recipients = self.config['channels']['email'].get('recipients', [])
        
        print(f"📧 [メール通知シミュレーション]")
        print(f"   宛先: {', '.join(recipients)}")
        print(f"   件名: [セキュリティアラート] {alert['type']} - {alert['level']}")
        print(f"   本文: {alert['message']}")
    
    def _send_to_slack(self, alert: Dict):
        """
        Slack通知（シミュレーション）
        
        Args:
            alert: アラート情報
        """
        webhook_url = self.config['channels']['slack'].get('webhook_url', '')
        
        # Slackメッセージのフォーマット
        emoji = {
            'LOW': ':information_source:',
            'MEDIUM': ':warning:',
            'HIGH': ':rotating_light:',
            'CRITICAL': ':fire:'
        }
        
        print(f"💬 [Slack通知シミュレーション]")
        print(f"   Webhook: {webhook_url[:50]}...")
        print(f"   {emoji.get(alert['level'], '')} *{alert['level']}* - {alert['type']}")
        print(f"   {alert['message']}")
    
    def get_alert_statistics(self) -> Dict:
        """
        アラート統計を取得
        
        Returns:
            統計情報
        """
        stats = {
            'total_alerts': len(self.alert_history),
            'by_level': defaultdict(int),
            'by_type': defaultdict(int),
            'recent_alerts': []
        }
        
        for alert in self.alert_history:
            stats['by_level'][alert['level']] += 1
            stats['by_type'][alert['type']] += 1
        
        # 最新10件のアラート
        stats['recent_alerts'] = self.alert_history[-10:]
        
        return dict(stats)
    
    def get_critical_alerts(self) -> List[Dict]:
        """
        重大なアラートを取得
        
        Returns:
            重大アラートのリスト
        """
        return [
            alert for alert in self.alert_history
            if alert['level'] in ['HIGH', 'CRITICAL']
        ]
    
    def clear_old_alerts(self, days: int = 7):
        """
        古いアラートをクリア
        
        Args:
            days: 保持日数
        """
        cutoff_date = datetime.now() - timedelta(days=days)
        
        self.alert_history = [
            alert for alert in self.alert_history
            if datetime.fromisoformat(alert['timestamp']) > cutoff_date
        ]


# テスト実行
if __name__ == "__main__":
    print("=== アラートシステムのテスト ===\n")
    
    # テスト用の設定
    test_config = {
        'enabled': True,
        'levels': ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        'channels': {
            'console': {
                'enabled': True,
                'min_level': 'LOW'
            },
            'email': {
                'enabled': True,
                'min_level': 'HIGH',
                'recipients': ['security-team@example.com', 'admin@example.com']
            },
            'slack': {
                'enabled': True,
                'min_level': 'MEDIUM',
                'webhook_url': 'https://hooks.slack.com/services/YOUR/WEBHOOK/URL'
            }
        },
        'suppression': {
            'enabled': True,
            'time_window_seconds': 300
        }
    }
    
    manager = AlertManager(test_config)
    
    # 1. LOWレベルのアラート
    print("1. LOWレベルのアラート送信")
    alert1 = manager.create_alert(
        alert_level='LOW',
        alert_type='suspicious_activity',
        message='疑わしいアクティビティを検出',
        details={'ip': '192.168.1.100', 'action': 'multiple_page_views'}
    )
    manager.send_alert(alert1)
    
    # 2. MEDIUMレベルのアラート
    print("\n2. MEDIUMレベルのアラート送信")
    alert2 = manager.create_alert(
        alert_level='MEDIUM',
        alert_type='rate_limit_exceeded',
        message='レート制限を超過しました',
        details={'ip': '10.0.0.50', 'requests_per_minute': 150}
    )
    manager.send_alert(alert2)
    
    # 3. HIGHレベルのアラート
    print("\n3. HIGHレベルのアラート送信")
    alert3 = manager.create_alert(
        alert_level='HIGH',
        alert_type='brute_force_attack',
        message='ブルートフォース攻撃を検出',
        details={'ip': '203.0.113.42', 'failed_attempts': 10, 'username': 'admin'}
    )
    manager.send_alert(alert3)
    
    # 4. CRITICALレベルのアラート
    print("\n4. CRITICALレベルのアラート送信")
    alert4 = manager.create_alert(
        alert_level='CRITICAL',
        alert_type='sql_injection',
        message='SQLインジェクション攻撃を検出',
        details={
            'ip': '198.51.100.23',
            'path': '/login',
            'payload': "' OR '1'='1"
        }
    )
    manager.send_alert(alert4)
    
    # 5. 同じアラートの抑制テスト
    print("\n5. アラート抑制のテスト")
    alert5 = manager.create_alert(
        alert_level='CRITICAL',
        alert_type='sql_injection',
        message='SQLインジェクション攻撃を検出',
        details={
            'ip': '198.51.100.23',
            'path': '/login',
            'payload': "' OR '1'='1"
        }
    )
    manager.send_alert(alert5)  # 抑制されるはず
    
    # 統計情報の表示
    print("\n6. アラート統計")
    stats = manager.get_alert_statistics()
    print(f"   総アラート数: {stats['total_alerts']}")
    print(f"   レベル別:")
    for level, count in stats['by_level'].items():
        print(f"     - {level}: {count}")
    print(f"   タイプ別:")
    for alert_type, count in stats['by_type'].items():
        print(f"     - {alert_type}: {count}")
    
    # 重大アラートの表示
    print("\n7. 重大アラート")
    critical_alerts = manager.get_critical_alerts()
    print(f"   重大アラート数: {len(critical_alerts)}")
    for alert in critical_alerts:
        print(f"     - [{alert['level']}] {alert['type']}: {alert['message']}")
    
    print("\n✓ アラートシステムのテスト完了")

# Made with Bob
