# GitHub公開手順

このドキュメントでは、セキュリティモニタリング学習環境をGitHubに公開する手順を説明します。

## 📋 前提条件

- ✅ Gitリポジトリが初期化済み
- ✅ 初回コミットが完了
- ✅ GitHubアカウントを持っている

## 🚀 GitHub公開手順

### 1. GitHubで新しいリポジトリを作成

1. [GitHub](https://github.com)にログイン
2. 右上の「+」→「New repository」をクリック
3. リポジトリ情報を入力：
   - **Repository name**: `security-monitoring-lab`
   - **Description**: `セキュリティ防御のためのログとモニタリング学習環境`
   - **Public/Private**: お好みで選択
   - **Initialize this repository with**: 何もチェックしない（既にローカルにファイルがあるため）
4. 「Create repository」をクリック

### 2. リモートリポジトリを追加

GitHubで作成したリポジトリのURLをコピーして、以下のコマンドを実行：

```bash
cd "/Users/norikomiyazaki/Documents/Documents/SkillUp/IBM Bob/security-monitoring-lab"

# リモートリポジトリを追加（URLは自分のものに置き換える）
git remote add origin https://github.com/mnori0211/security-monitoring-lab.git

# リモートリポジトリを確認
git remote -v
```

### 3. プッシュ

```bash
# mainブランチをプッシュ
git push -u origin main
```

初回プッシュ時、GitHubの認証が求められる場合があります：

- **Personal Access Token**を使用することを推奨
- または**SSH鍵**を設定

### 4. GitHub Personal Access Tokenの作成（必要な場合）

1. GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)
2. 「Generate new token」→「Generate new token (classic)」
3. 以下を設定：
   - **Note**: `security-monitoring-lab`
   - **Expiration**: お好みで
   - **Select scopes**: `repo`にチェック
4. 「Generate token」をクリック
5. 生成されたトークンをコピー（一度しか表示されません）

プッシュ時にパスワードを求められたら、このトークンを入力します。

## 📝 リポジトリの説明を充実させる

GitHubリポジトリページで以下を追加することをお勧めします：

### About（リポジトリの説明）

```
セキュリティ防御のためのログとモニタリング学習環境
```

### Topics（タグ）

```
security
monitoring
logging
python
cybersecurity
education
threat-detection
incident-response
```

### README.mdのバッジ追加（オプション）

README.mdの先頭に以下のようなバッジを追加できます：

```markdown
![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-active-success.svg)
```

## 🔄 今後の更新手順

変更を加えた後、以下のコマンドで更新をプッシュ：

```bash
# 変更をステージング
git add .

# コミット
git commit -m "更新内容の説明"

# プッシュ
git push
```

## 🌟 推奨設定

### .github/workflows/test.yml（CI/CD）

将来的にGitHub Actionsでテストを自動化する場合：

```yaml
name: Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Set up Python
        uses: actions/setup-python@v2
        with:
          python-version: '3.8'
      - name: Install dependencies
        run: pip install -r requirements.txt
      - name: Run tests
        run: python -m pytest tests/
```

### Issue Templates

`.github/ISSUE_TEMPLATE/`ディレクトリを作成して、バグレポートや機能リクエストのテンプレートを追加できます。

## 📢 公開後のチェックリスト

- [ ] リポジトリが正しく公開されている
- [ ] README.mdが適切に表示されている
- [ ] LICENSEファイルが認識されている
- [ ] .gitignoreが機能している（logsディレクトリが除外されている）
- [ ] すべてのドキュメントが読みやすい
- [ ] リンクが正しく機能している

## 🤝 コントリビューション

他の人からの貢献を受け入れる場合、CONTRIBUTING.mdを作成することをお勧めします。

## 📊 GitHub Pagesでドキュメントを公開（オプション）

学習ガイドをWebサイトとして公開する場合：

1. リポジトリ設定 → Pages
2. Source: `main` branch, `/docs` folder
3. docsディレクトリにMarkdownファイルを配置

---

**これでセキュリティモニタリング学習環境がGitHubで公開されます！** 🎉
