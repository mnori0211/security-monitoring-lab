# クイックスタートガイド

このガイドでは、セキュリティモニタリング学習環境を5分で起動して実行する方法を説明します。

## 🚀 5分でスタート

### 1. プロジェクトディレクトリに移動

```bash
cd security-monitoring-lab
```

### 2. 依存パッケージのインストール

```bash
pip install -r requirements.txt
```

### 3. デモの実行

```bash
python main.py
```

これだけです！デモが自動的に以下を実行します：

- ✅ 正常なアクセスのシミュレーション
- 🚨 ブルートフォース攻撃の検出
- 🚨 SQLインジェクション攻撃の検出
- 🚨 レート制限違反の検出
- 🚨 ブラックリストIPの検出

## 📊 結果の確認

### コンソール出力

デモ実行中、リアルタイムでアラートが表示されます：

```
🚨 セキュリティアラート [HIGH]
============================================================
ID: ALERT-20260116020000000000
時刻: 2026-01-16T02:00:00.000000
タイプ: brute_force_attack
メッセージ: ブルートフォース攻撃を検出: 203.0.113.42
```

### ログファイル

生成されたログファイルを確認：

```bash
# アクセスログ
cat logs/access.log

# セキュリティイベントログ
cat logs/security.log

# アラートログ
cat logs/alert.log
```

## 🧪 個別コンポーネントのテスト

### ログ記録システム

```bash
python src/logging/logger.py
```

**確認ポイント:**

- JSON形式のログが生成される
- 各ログレベル（INFO, WARNING, ERROR, CRITICAL）が記録される
- ログファイルが`logs/`ディレクトリに作成される

### 異常検出システム

```bash
python src/detection/anomaly_detector.py
```

**確認ポイント:**

- ブルートフォース攻撃が検出される
- SQLインジェクションが検出される
- XSS攻撃が検出される
- パストラバーサルが検出される

### アラートシステム

```bash
python src/alerting/alert_manager.py
```

**確認ポイント:**

- 異なるレベルのアラートが生成される
- コンソールに色付きで表示される
- メール・Slack通知のシミュレーションが動作する
- アラート統計が表示される

## 🎯 次のステップ

### 設定のカスタマイズ

`config/config.yaml`を編集して、検出ルールやアラート設定を変更：

```yaml
# ブルートフォース攻撃の閾値を変更
detection:
  brute_force:
    max_failed_attempts: 3  # デフォルト: 5
    time_window_seconds: 180  # デフォルト: 300
```

### 新しい攻撃パターンの追加

`src/detection/anomaly_detector.py`を編集して、独自の検出ルールを追加。

### ログ分析

生成されたログファイルを分析：

```bash
# JSON形式のログを整形して表示
cat logs/security.log | python -m json.tool

# 特定のイベントタイプを検索
grep "sql_injection" logs/security.log
```

## 📚 詳細な学習

より詳しい学習内容については、以下を参照してください：

- **[LEARNING_GUIDE.md](LEARNING_GUIDE.md)** - 詳細な学習ガイド
- **[README.md](README.md)** - プロジェクト概要

## 🐛 トラブルシューティング

### エラー: ModuleNotFoundError

```bash
# 依存パッケージを再インストール
pip install -r requirements.txt
```

### エラー: Permission denied (ログファイル)

```bash
# logsディレクトリの権限を確認
chmod 755 logs/
```

### エラー: FileNotFoundError (config.yaml)

```bash
# 正しいディレクトリにいることを確認
pwd
# 出力: /path/to/security-monitoring-lab
```

## 💡 ヒント

### ログファイルのクリア

```bash
# 古いログファイルを削除
rm logs/*.log
```

### リアルタイムでログを監視

```bash
# アラートログをリアルタイムで表示
tail -f logs/alert.log
```

### JSON形式のログを見やすく表示

```bash
# jqコマンドを使用（インストールが必要）
cat logs/security.log | jq '.'
```

## 🎓 学習の進め方

1. **まずデモを実行** - 全体の動作を理解
2. **個別コンポーネントをテスト** - 各機能を詳しく学習
3. **設定をカスタマイズ** - 閾値やルールを変更
4. **独自のルールを追加** - 新しい検出パターンを実装
5. **ログを分析** - 実際のデータから学習

---

**準備完了！セキュリティモニタリングの学習を始めましょう！** 🔐
