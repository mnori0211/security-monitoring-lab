"""
異常なアクセスパターン検出システム
ブルートフォース攻撃、SQLインジェクション、パストラバーサルなどを検出
"""

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from pathlib import Path


class AnomalyDetector:
    """異常検出クラス"""
    
    def __init__(self, config: Dict):
        """
        初期化
        
        Args:
            config: 検出設定
        """
        self.config = config
        
        # 追跡用のデータ構造
        self.failed_login_attempts = defaultdict(list)  # IP -> [timestamp, ...]
        self.request_counts = defaultdict(lambda: {'minute': [], 'hour': []})
        self.blocked_ips = set()
        
        # ブラックリストIPの読み込み
        self.blacklist_ips = self._load_blacklist()
        
        # 攻撃パターンの定義
        self.attack_patterns = self._define_attack_patterns()
    
    def _load_blacklist(self) -> set:
        """
        ブラックリストIPを読み込む
        
        Returns:
            ブラックリストIPのセット
        """
        blacklist = set()
        if self.config['ip_blacklist']['enabled']:
            blacklist_file = Path(self.config['ip_blacklist']['blacklist_file'])
            if blacklist_file.exists():
                with open(blacklist_file, 'r') as f:
                    blacklist = {line.strip() for line in f if line.strip()}
        return blacklist
    
    def _define_attack_patterns(self) -> Dict[str, List[str]]:
        """
        攻撃パターンを定義
        
        Returns:
            攻撃タイプごとのパターン辞書
        """
        patterns = {}
        
        if self.config['attack_patterns']['sql_injection']:
            patterns['sql_injection'] = [
                r"(\bUNION\b.*\bSELECT\b)",
                r"(\bOR\b\s+['\"]?1['\"]?\s*=\s*['\"]?1)",
                r"(;\s*DROP\s+TABLE)",
                r"(--\s*$)",
                r"(/\*.*\*/)",
                r"(\bEXEC\b.*\bxp_)",
            ]
        
        if self.config['attack_patterns']['xss']:
            patterns['xss'] = [
                r"(<script[^>]*>.*?</script>)",
                r"(javascript:)",
                r"(onerror\s*=)",
                r"(onload\s*=)",
                r"(<iframe[^>]*>)",
            ]
        
        if self.config['attack_patterns']['path_traversal']:
            patterns['path_traversal'] = [
                r"(\.\./)",
                r"(\.\.\\)",
                r"(%2e%2e/)",
                r"(%2e%2e\\)",
            ]
        
        if self.config['attack_patterns']['command_injection']:
            patterns['command_injection'] = [
                r"(;\s*cat\s+)",
                r"(;\s*ls\s+)",
                r"(\|\s*cat\s+)",
                r"(`.*`)",
                r"(\$\(.*\))",
            ]
        
        return patterns
    
    def check_brute_force(self, ip: str, username: str, 
                         success: bool) -> Tuple[bool, Optional[Dict]]:
        """
        ブルートフォース攻撃を検出
        
        Args:
            ip: IPアドレス
            username: ユーザー名
            success: ログイン成功/失敗
            
        Returns:
            (検出フラグ, 詳細情報)
        """
        if not self.config['brute_force']['enabled']:
            return False, None
        
        now = datetime.now()
        key = f"{ip}:{username}"
        
        if not success:
            # 失敗を記録
            self.failed_login_attempts[key].append(now)
            
            # 古いエントリを削除
            time_window = timedelta(
                seconds=self.config['brute_force']['time_window_seconds']
            )
            self.failed_login_attempts[key] = [
                t for t in self.failed_login_attempts[key]
                if now - t < time_window
            ]
            
            # 閾値チェック
            attempts = len(self.failed_login_attempts[key])
            max_attempts = self.config['brute_force']['max_failed_attempts']
            
            if attempts >= max_attempts:
                return True, {
                    'ip': ip,
                    'username': username,
                    'failed_attempts': attempts,
                    'time_window': time_window.seconds,
                    'detection_type': 'brute_force'
                }
        else:
            # 成功したらカウンタをリセット
            if key in self.failed_login_attempts:
                del self.failed_login_attempts[key]
        
        return False, None
    
    def check_rate_limit(self, ip: str) -> Tuple[bool, Optional[Dict]]:
        """
        アクセス頻度制限をチェック
        
        Args:
            ip: IPアドレス
            
        Returns:
            (制限超過フラグ, 詳細情報)
        """
        if not self.config['rate_limiting']['enabled']:
            return False, None
        
        now = datetime.now()
        
        # リクエストを記録
        self.request_counts[ip]['minute'].append(now)
        self.request_counts[ip]['hour'].append(now)
        
        # 古いエントリを削除
        one_minute_ago = now - timedelta(minutes=1)
        one_hour_ago = now - timedelta(hours=1)
        
        self.request_counts[ip]['minute'] = [
            t for t in self.request_counts[ip]['minute']
            if t > one_minute_ago
        ]
        self.request_counts[ip]['hour'] = [
            t for t in self.request_counts[ip]['hour']
            if t > one_hour_ago
        ]
        
        # 制限チェック
        minute_count = len(self.request_counts[ip]['minute'])
        hour_count = len(self.request_counts[ip]['hour'])
        
        max_per_minute = self.config['rate_limiting']['max_requests_per_minute']
        max_per_hour = self.config['rate_limiting']['max_requests_per_hour']
        
        if minute_count > max_per_minute:
            return True, {
                'ip': ip,
                'requests_per_minute': minute_count,
                'limit': max_per_minute,
                'detection_type': 'rate_limit_minute'
            }
        
        if hour_count > max_per_hour:
            return True, {
                'ip': ip,
                'requests_per_hour': hour_count,
                'limit': max_per_hour,
                'detection_type': 'rate_limit_hour'
            }
        
        return False, None
    
    def check_blacklist(self, ip: str) -> Tuple[bool, Optional[Dict]]:
        """
        ブラックリストIPをチェック
        
        Args:
            ip: IPアドレス
            
        Returns:
            (ブラックリストフラグ, 詳細情報)
        """
        if not self.config['ip_blacklist']['enabled']:
            return False, None
        
        if ip in self.blacklist_ips:
            return True, {
                'ip': ip,
                'detection_type': 'blacklisted_ip'
            }
        
        return False, None
    
    def check_attack_patterns(self, request_data: Dict) -> Tuple[bool, Optional[Dict]]:
        """
        攻撃パターンをチェック
        
        Args:
            request_data: リクエストデータ（path, query, body等）
            
        Returns:
            (検出フラグ, 詳細情報)
        """
        if not self.config['attack_patterns']['enabled']:
            return False, None
        
        # チェック対象のテキストを結合
        check_text = " ".join([
            str(request_data.get('path', '')),
            str(request_data.get('query', '')),
            str(request_data.get('body', '')),
            str(request_data.get('headers', ''))
        ])
        
        # 各攻撃パターンをチェック
        for attack_type, patterns in self.attack_patterns.items():
            for pattern in patterns:
                match = re.search(pattern, check_text, re.IGNORECASE)
                if match:
                    return True, {
                        'attack_type': attack_type,
                        'pattern_matched': pattern,
                        'matched_text': match.group(0),
                        'detection_type': 'attack_pattern',
                        'request_data': request_data
                    }
        
        return False, None
    
    def check_suspicious_user_agent(self, user_agent: str, 
                                   suspicious_agents: List[str]) -> Tuple[bool, Optional[Dict]]:
        """
        疑わしいユーザーエージェントをチェック
        
        Args:
            user_agent: ユーザーエージェント文字列
            suspicious_agents: 疑わしいエージェントのリスト
            
        Returns:
            (検出フラグ, 詳細情報)
        """
        user_agent_lower = user_agent.lower()
        
        for suspicious in suspicious_agents:
            if suspicious.lower() in user_agent_lower:
                return True, {
                    'user_agent': user_agent,
                    'matched_pattern': suspicious,
                    'detection_type': 'suspicious_user_agent'
                }
        
        return False, None
    
    def check_suspicious_path(self, path: str, 
                            suspicious_paths: List[str]) -> Tuple[bool, Optional[Dict]]:
        """
        疑わしいパスをチェック
        
        Args:
            path: アクセスパス
            suspicious_paths: 疑わしいパスのリスト
            
        Returns:
            (検出フラグ, 詳細情報)
        """
        for suspicious in suspicious_paths:
            if suspicious in path:
                return True, {
                    'path': path,
                    'matched_pattern': suspicious,
                    'detection_type': 'suspicious_path'
                }
        
        return False, None
    
    def block_ip(self, ip: str):
        """
        IPアドレスをブロック
        
        Args:
            ip: ブロックするIPアドレス
        """
        self.blocked_ips.add(ip)
    
    def is_blocked(self, ip: str) -> bool:
        """
        IPがブロックされているかチェック
        
        Args:
            ip: IPアドレス
            
        Returns:
            ブロック状態
        """
        return ip in self.blocked_ips


# テスト実行
if __name__ == "__main__":
    import yaml
    
    print("=== 異常検出システムのテスト ===\n")
    
    # テスト用の設定
    test_config = {
        'brute_force': {
            'enabled': True,
            'max_failed_attempts': 5,
            'time_window_seconds': 300
        },
        'rate_limiting': {
            'enabled': True,
            'max_requests_per_minute': 10,
            'max_requests_per_hour': 100
        },
        'ip_blacklist': {
            'enabled': True,
            'blacklist_file': '../../data/blacklist_ips.txt'
        },
        'attack_patterns': {
            'enabled': True,
            'sql_injection': True,
            'xss': True,
            'path_traversal': True,
            'command_injection': True
        }
    }
    
    detector = AnomalyDetector(test_config)
    
    # 1. ブルートフォース攻撃のテスト
    print("1. ブルートフォース攻撃の検出テスト")
    test_ip = "192.168.1.100"
    for i in range(6):
        detected, details = detector.check_brute_force(test_ip, "admin", False)
        if detected:
            print(f"   ✓ ブルートフォース攻撃を検出: {details}")
            break
    
    # 2. レート制限のテスト
    print("\n2. レート制限の検出テスト")
    test_ip2 = "10.0.0.50"
    for i in range(12):
        detected, details = detector.check_rate_limit(test_ip2)
        if detected:
            print(f"   ✓ レート制限超過を検出: {details}")
            break
    
    # 3. SQLインジェクションのテスト
    print("\n3. SQLインジェクション攻撃の検出テスト")
    malicious_request = {
        'path': '/login',
        'query': "username=admin' OR '1'='1",
        'body': ''
    }
    detected, details = detector.check_attack_patterns(malicious_request)
    if detected:
        print(f"   ✓ SQLインジェクション攻撃を検出: {details['attack_type']}")
    
    # 4. XSS攻撃のテスト
    print("\n4. XSS攻撃の検出テスト")
    xss_request = {
        'path': '/comment',
        'query': '',
        'body': '<script>alert("XSS")</script>'
    }
    detected, details = detector.check_attack_patterns(xss_request)
    if detected:
        print(f"   ✓ XSS攻撃を検出: {details['attack_type']}")
    
    # 5. パストラバーサルのテスト
    print("\n5. パストラバーサル攻撃の検出テスト")
    traversal_request = {
        'path': '/files/../../../etc/passwd',
        'query': '',
        'body': ''
    }
    detected, details = detector.check_attack_patterns(traversal_request)
    if detected:
        print(f"   ✓ パストラバーサル攻撃を検出: {details['attack_type']}")
    
    print("\n✓ 異常検出システムのテスト完了")

# Made with Bob
