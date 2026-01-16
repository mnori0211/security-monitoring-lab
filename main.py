"""
セキュリティモニタリング統合デモ
ログ記録、異常検出、アラートシステムを統合したデモンストレーション
"""

import yaml
import time
import random
from pathlib import Path
from src.logging.logger import SecurityLogger
from src.detection.anomaly_detector import AnomalyDetector
from src.alerting.alert_manager import AlertManager


class SecurityMonitoringDemo:
    """セキュリティモニタリングデモクラス"""
    
    def __init__(self, config_path: str = "config/config.yaml"):
        """
        初期化
        
        Args:
            config_path: 設定ファイルのパス
        """
        # 設定の読み込み
        with open(config_path, 'r', encoding='utf-8') as f:
            self.config = yaml.safe_load(f)
        
        # 各コンポーネントの初期化
        self.logger = SecurityLogger(self.config['logging'])
        self.detector = AnomalyDetector(self.config['detection'])
        self.alert_manager = AlertManager(self.config['alerting'])
        
        print("✓ セキュリティモニタリングシステムを初期化しました\n")
    
    def simulate_normal_access(self):
        """正常なアクセスをシミュレート"""
        print("=== 正常なアクセスのシミュレーション ===")
        
        normal_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
        paths = ["/", "/about", "/products", "/contact"]
        
        for i in range(5):
            ip = random.choice(normal_ips)
            path = random.choice(paths)
            
            # アクセスログを記録
            self.logger.log_access(
                ip=ip,
                method="GET",
                path=path,
                status=200,
                user_agent="Mozilla/5.0",
                user=f"user_{i}"
            )
            
            print(f"  ✓ 正常なアクセス: {ip} -> {path}")
            time.sleep(0.5)
        
        print()
    
    def simulate_brute_force_attack(self):
        """ブルートフォース攻撃をシミュレート"""
        print("=== ブルートフォース攻撃のシミュレーション ===")
        
        attacker_ip = "203.0.113.42"
        username = "admin"
        
        for attempt in range(6):
            # ログイン失敗を記録
            self.logger.log_access(
                ip=attacker_ip,
                method="POST",
                path="/login",
                status=401,
                user_agent="Python-requests/2.28.0",
                user=username
            )
            
            # ブルートフォース検出
            detected, details = self.detector.check_brute_force(
                ip=attacker_ip,
                username=username,
                success=False
            )
            
            if detected:
                print(f"  🚨 ブルートフォース攻撃を検出!")
                
                # セキュリティイベントを記録
                self.logger.log_security_event(
                    event_type="brute_force_attack",
                    severity="HIGH",
                    description=f"{attacker_ip}からのブルートフォース攻撃",
                    details=details
                )
                
                # アラートを送信
                alert = self.alert_manager.create_alert(
                    alert_level="HIGH",
                    alert_type="brute_force_attack",
                    message=f"ブルートフォース攻撃を検出: {attacker_ip}",
                    details=details
                )
                self.alert_manager.send_alert(alert)
                
                # IPをブロック
                self.detector.block_ip(attacker_ip)
                print(f"  🛡️  IPアドレスをブロック: {attacker_ip}")
                break
            else:
                print(f"  ⚠️  ログイン失敗 #{attempt + 1}: {attacker_ip}")
            
            time.sleep(0.3)
        
        print()
    
    def simulate_sql_injection(self):
        """SQLインジェクション攻撃をシミュレート"""
        print("=== SQLインジェクション攻撃のシミュレーション ===")
        
        attacker_ip = "198.51.100.23"
        malicious_payloads = [
            "' OR '1'='1",
            "'; DROP TABLE users--",
            "' UNION SELECT * FROM passwords--"
        ]
        
        for payload in malicious_payloads:
            request_data = {
                'path': '/login',
                'query': f"username=admin&password={payload}",
                'body': ''
            }
            
            # アクセスログを記録
            self.logger.log_access(
                ip=attacker_ip,
                method="POST",
                path=request_data['path'],
                status=400,
                user_agent="sqlmap/1.0"
            )
            
            # 攻撃パターン検出
            detected, details = self.detector.check_attack_patterns(request_data)
            
            if detected:
                print(f"  🚨 SQLインジェクション攻撃を検出!")
                print(f"     ペイロード: {payload}")
                
                # セキュリティイベントを記録
                self.logger.log_security_event(
                    event_type="sql_injection",
                    severity="CRITICAL",
                    description=f"{attacker_ip}からのSQLインジェクション攻撃",
                    details=details
                )
                
                # アラートを送信
                alert = self.alert_manager.create_alert(
                    alert_level="CRITICAL",
                    alert_type="sql_injection",
                    message=f"SQLインジェクション攻撃を検出: {attacker_ip}",
                    details=details
                )
                self.alert_manager.send_alert(alert)
                
                # IPをブロック
                self.detector.block_ip(attacker_ip)
                print(f"  🛡️  IPアドレスをブロック: {attacker_ip}")
            
            time.sleep(0.5)
        
        print()
    
    def simulate_rate_limit_violation(self):
        """レート制限違反をシミュレート"""
        print("=== レート制限違反のシミュレーション ===")
        
        attacker_ip = "10.0.0.50"
        
        for i in range(12):
            # アクセスログを記録
            self.logger.log_access(
                ip=attacker_ip,
                method="GET",
                path="/api/data",
                status=200,
                user_agent="bot/1.0"
            )
            
            # レート制限チェック
            detected, details = self.detector.check_rate_limit(attacker_ip)
            
            if detected:
                print(f"  🚨 レート制限違反を検出!")
                
                # セキュリティイベントを記録
                self.logger.log_security_event(
                    event_type="rate_limit_exceeded",
                    severity="MEDIUM",
                    description=f"{attacker_ip}がレート制限を超過",
                    details=details
                )
                
                # アラートを送信
                alert = self.alert_manager.create_alert(
                    alert_level="MEDIUM",
                    alert_type="rate_limit_exceeded",
                    message=f"レート制限違反: {attacker_ip}",
                    details=details
                )
                self.alert_manager.send_alert(alert)
                break
            else:
                print(f"  ⚠️  リクエスト #{i + 1}: {attacker_ip}")
            
            time.sleep(0.1)
        
        print()
    
    def simulate_blacklisted_ip(self):
        """ブラックリストIPからのアクセスをシミュレート"""
        print("=== ブラックリストIPのシミュレーション ===")
        
        blacklisted_ip = "203.0.113.42"
        
        # ブラックリストチェック
        detected, details = self.detector.check_blacklist(blacklisted_ip)
        
        if detected:
            print(f"  🚨 ブラックリストIPからのアクセスを検出!")
            print(f"     IP: {blacklisted_ip}")
            
            # アクセスログを記録
            self.logger.log_access(
                ip=blacklisted_ip,
                method="GET",
                path="/",
                status=403,
                user_agent="Unknown"
            )
            
            # セキュリティイベントを記録
            self.logger.log_security_event(
                event_type="blacklisted_ip_access",
                severity="HIGH",
                description=f"ブラックリストIPからのアクセス: {blacklisted_ip}",
                details=details
            )
            
            # アラートを送信
            alert = self.alert_manager.create_alert(
                alert_level="HIGH",
                alert_type="blacklisted_ip",
                message=f"ブラックリストIPからのアクセス: {blacklisted_ip}",
                details=details
            )
            self.alert_manager.send_alert(alert)
        
        print()
    
    def show_statistics(self):
        """統計情報を表示"""
        print("=== セキュリティ統計情報 ===")
        
        # アラート統計
        stats = self.alert_manager.get_alert_statistics()
        print(f"\n📊 アラート統計:")
        print(f"  総アラート数: {stats['total_alerts']}")
        print(f"  レベル別:")
        for level, count in stats['by_level'].items():
            print(f"    - {level}: {count}")
        
        # ブロックされたIP
        print(f"\n🛡️  ブロックされたIP:")
        for ip in self.detector.blocked_ips:
            print(f"    - {ip}")
        
        # 重大アラート
        critical_alerts = self.alert_manager.get_critical_alerts()
        print(f"\n🚨 重大アラート ({len(critical_alerts)}件):")
        for alert in critical_alerts:
            print(f"    - [{alert['level']}] {alert['type']}: {alert['message']}")
        
        print()
    
    def run_demo(self):
        """デモを実行"""
        print("\n" + "="*70)
        print("  セキュリティモニタリングシステム - 統合デモ")
        print("="*70 + "\n")
        
        # 各シナリオを実行
        self.simulate_normal_access()
        time.sleep(1)
        
        self.simulate_brute_force_attack()
        time.sleep(1)
        
        self.simulate_sql_injection()
        time.sleep(1)
        
        self.simulate_rate_limit_violation()
        time.sleep(1)
        
        self.simulate_blacklisted_ip()
        time.sleep(1)
        
        # 統計情報を表示
        self.show_statistics()
        
        print("="*70)
        print("  デモ完了")
        print("="*70)
        print("\n📁 ログファイルを確認してください:")
        print("  - logs/access.log")
        print("  - logs/security.log")
        print("  - logs/alert.log")
        print()


if __name__ == "__main__":
    try:
        demo = SecurityMonitoringDemo()
        demo.run_demo()
    except KeyboardInterrupt:
        print("\n\n⚠️  デモが中断されました")
    except Exception as e:
        print(f"\n❌ エラーが発生しました: {e}")
        import traceback
        traceback.print_exc()

# Made with Bob
