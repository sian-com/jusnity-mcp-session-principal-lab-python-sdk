# jusnity-mcp-session-principal-lab-python-sdk

Model Context Protocol の Python SDK（PyPI のパッケージ `mcp`）について 2026年6月5日（UTC）に公開されたセキュリティアドバイザリ「[HTTP transports serve session requests without verifying the authenticated principal](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-jpw9-pfvf-9f58)」（GHSA-jpw9-pfvf-9f58、CVE-2026-52869）で公表された構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。公表された構造は、**SSE と Streamable HTTP のサーバー側トランスポートが、届いた要求を既存のセッションへセッション ID だけで振り分け、その要求がセッションを作ったのと同じ主体として認証されているかを確かめていなかった**というものです。アドバイザリは、セッション ID を知った者は、要求がどのベアラートークンを持っていてもそのセッションに JSON-RPC のメッセージを送れたと説明しています。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[セッションの主体の照合の欠落｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/mcp-session-principal-lab-python-sdk/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Model Context Protocol のプロジェクト、Python SDK の保守者、その運営団体と提携・認定・公式の関係はありません。SDK のコード（PyPI の `mcp` パッケージを含む）は一切使っておらず、教材用に自作した最小の互換サーバー（Python・Starlette）と模擬の認可サーバーだけで構造を再現しています。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。クラス名・ヘッダー名・応答の文言の一部は学習のために公表資料の表記に合わせていますが、SDK の実装の写しではありません。
> - 公表資料（GitHub のアドバイザリ・CVE レコード・NVD）に、悪用や被害の発生の記載はありません。本教材は被害事案の再現ではなく、脆弱性の構造を学ぶためのものです。
> - 第三者が管理するシステムや、実在のサーバー・SDK を使った環境へ、検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報・実在のトークンを投入しないでください。セッション ID の推測・総当たりは扱いません（スクリプトが他人のセッションとして使うのは、正規の利用者が受け取った ID だけです。ほかには、未知のセッションへの応答と比べるために、その場で乱数から作った存在しない ID を1件ずつ送るだけです）。
> - 教材用のデモ資格情報（固定のパスワード・クライアントの秘密）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [GHSA-jpw9-pfvf-9f58（リポジトリのセキュリティアドバイザリ）](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-jpw9-pfvf-9f58) | modelcontextprotocol/python-sdk | 2026年6月5日 |
| [GHSA-jpw9-pfvf-9f58（GitHub Advisory Database）](https://github.com/advisories/GHSA-jpw9-pfvf-9f58) | GitHub | 2026年7月16日 |
| [CVE-2026-52869](https://www.cve.org/CVERecord?id=CVE-2026-52869) | CVE（CNA：GitHub） | 2026年7月15日 |
| [NVD CVE-2026-52869](https://nvd.nist.gov/vuln/detail/CVE-2026-52869) | NIST NVD | 2026年7月15日 |
| [PR #2719 [v1.x] Bind transport sessions to the authenticated principal](https://github.com/modelcontextprotocol/python-sdk/pull/2719) | modelcontextprotocol/python-sdk | 2026年5月29日 |
| [PR #2718 Bind transport sessions to the authenticated principal（#2719 の移植元。main 向け）](https://github.com/modelcontextprotocol/python-sdk/pull/2718) | modelcontextprotocol/python-sdk | 2026年5月29日 |
| [PR #2690 [v1.x] Add subject and claims to AccessToken](https://github.com/modelcontextprotocol/python-sdk/pull/2690) | modelcontextprotocol/python-sdk | 2026年5月26日 |
| [v1.27.2（修正版）](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v1.27.2) | modelcontextprotocol/python-sdk | 2026年5月29日 |

影響を受ける版は 1.27.2 より前（アドバイザリの表記は `<= 1.27.1`）、修正版は 1.27.2 です。SSE は最初のリリースから、Streamable HTTP は 1.8.0 から影響を受けていたと説明されています。重大度は high、CVSS v3.1 の基本値は 7.1（GitHub が付けた値）、CWE は CWE-639 です。影響を受けるのは、HTTP のトランスポート（SSE、または状態を持つモードの Streamable HTTP）を使い、**かつ**要求を認証しているサーバーです。2.x の版は影響範囲に入っていません。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`server/`・`authz/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小の互換サーバーと模擬の認可サーバー | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（`reproduce.sh` で再現する、同じ共有クライアントの別の利用者によるセッションの利用）が両トランスポートで遮断されることの確認 |
| `./scripts/lab_client.py` | スクリプト共通の HTTP クライアント（Python 標準ライブラリのみ） | ログイン・リフレッシュ・両トランスポートの呼び出し |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層修正の差分（`.patch`）と、4つの観点を層ごとに確かめる多層の検証、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/mcp-session-principal-lab-python-sdk/)で確認できます。**

## 構成図（`main` ブランチ）

```text
[演習スクリプト（Bearer トークン）]
   │ ① 模擬ログイン・トークン取得（ホスト公開は 127.0.0.1:27221 のみ）
   ▼
[authz：模擬の認可サーバー :8000]  /authorize → /token（認可コード・リフレッシュ）/introspect /revoke
   ▲ ③ 要求ごとにトークンを問い合わせる（コンテナ間の通信だけ）
   │
[server：互換サーバー :8000]  ② ホスト公開は 127.0.0.1:27220 のみ
   ・認証：要求ごとにベアラートークンを確かめる（未認証・無効なトークンは 401）
   ・SSE：GET /sse でセッションを作り、POST /messages/?session_id=<ID> で送る（返事はストリームへ）
   ・Streamable HTTP：POST /mcp の initialize でセッションを作り、以後は Mcp-Session-Id ヘッダーで指定（返事は送った要求へ）
       └ どちらもセッションを ID だけで引き、作った主体と比べない（層1の欠陥）
   ・トークン検証器：イントロスペクションの sub と iss を捨て、主体が client_id だけになる（層2の欠陥）
   ・authz のリフレッシュ：新しいトークンに subject を運ばない（層3の欠陥）
   ・SSE の接続が終わってもセッションの記録が残り、古い ID が 202 で答え続ける（層4の欠陥）
```

## 架空データ

| アカウント | 発行者（realm） | subject（sub） | 使うクライアント | 役割 |
|---|---|---|---|---|
| alice（山田 花子・架空） | `https://id.example.com/realms/staff` | `u-1001` | `lab-shared-client`（共有）・`lab-cli-client` | セッションを作る利用者 |
| bob（佐藤 次郎・架空） | `https://id.example.com/realms/staff` | `u-1002` | `lab-shared-client`（共有）・`lab-cli-client` | 別の利用者 |
| guest（協力会社 検証用・架空） | `https://id.example.com/realms/partner` | `u-1001`（alice と同じ値） | `lab-shared-client`（共有） | 発行者が違えば同じ sub でも別人であることを確かめる検証用アカウント |

`lab-shared-client` は、多数の利用者が1つの OAuth クライアントを通る構成（ホスト型のクライアント・中継）の想定です。パスワードとクライアントの秘密はデモ用の固定値ですが、トークンは発行ごとに乱数で作ります（固定のトークンはありません）。模擬の認可サーバーは簡略化しており、トークン応答の項目名は `token`（アクセストークン）・`refresh_token`・`expires_in` です。セッションの中身は、道具 `memo_save`・`memo_list` で扱う架空のメモだけです。道具 `whoami` は、その要求を送った主体としてサーバーが認識している値（client_id・subject・issuer）を返します。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（両トランスポートでのセッションと主体の照合）**：アドバイザリは、どちらのトランスポートも宛先のセッションを識別子だけで引くこと（SSE はクエリパラメーター `session_id`、Streamable HTTP は `Mcp-Session-Id` ヘッダー）、引けた後は要求の認証の情報をセッションを作ったときの資格情報と比べずに処理したため、別の OAuth クライアントとして認証された要求がメッセージを差し込めたことを説明しています。応答は、SSE では元のクライアントのイベントストリームに届き、Streamable HTTP では差し込んだ要求に返ると説明されています。修正版は、各セッションを作った主体を記録し、別の主体の要求には未知のセッションと同じ 404 で答えます | 自作の互換サーバーの `SseServerTransport` と `StreamableHTTPSessionManager` が、セッションを ID だけで引く構成。`main` では、別の主体が alice のセッションのメモを読める（Streamable HTTP）、alice のセッションにメモを差し込めて返事が alice のストリームに届く（SSE）、alice のセッションを DELETE で終わらせられる、という形で再現します |
| **層2（主体の要素）**：アドバイザリによると、修正版が記録する主体は OAuth のクライアント ID で、トークン検証器が渡す場合はトークンの issuer と subject も加わります。多数の利用者が1つの OAuth クライアントを共有する構成では、トークン検証器が `AccessToken.subject` を（たとえばトークンの `sub` から）埋めるべきだともしています。main 向けの修正のプルリクエスト（#2718）は、主体を client_id・issuer・subject の3つで区別し、検証器が埋めなければ欠けた要素は `None` になり、比較は残りの要素だけに縮むと説明しています。修正のコードでは issuer はトークンの `claims` の `iss` から取ります | 自作のトークン検証器（イントロスペクションで確かめる）が、`main` では `sub` と `iss` を捨てて client_id だけを返す構成。主体の照合だけを足しても、同じ共有クライアントの bob や、別の発行者で同じ sub の値を持つ guest を alice と区別できないことを学ぶ題材です |
| 修正のプルリクエスト（#2690）は、`AccessToken` に任意の `subject`・`claims` を、認可コードとリフレッシュトークンにも `subject` を足し、認可コードとトークンの交換・リフレッシュを通して値を運べるようにしたと説明しています。ただし、運ぶ処理は認可サーバー側の実装が書くもので、イントロスペクションの応答に `sub`・`iss` を足したのは SDK 本体ではなく例（simple-auth）のコードです。**アドバイザリの本文は、リフレッシュ後のトークンについて何も述べていません** | **層3（リフレッシュ時の subject の受け渡し）**：`main` の模擬の認可サーバーは、リフレッシュで発行したトークンに subject を運ばない構成です。**この層は公式発表の本文に無い、教材として足した関連対策です**。主体の照合（層1・層2）を入れても、リフレッシュ後に subject が消えると、本人が自分のセッションを続けられなくなり、リフレッシュ後のトークンどうしが同じ主体（client_id と issuer だけ）に見えてしまうことを学ぶ題材です |
| **層4（応答の一様性とセッションの後始末）**：アドバイザリと修正のプルリクエストは、別の主体を示す要求に未知のセッション ID と同じ 404 で答えると説明しています（修正のコードでは、SSE は既存の「Could not find session」、Streamable HTTP は既存の JSON-RPC の「Session not found」と同じ応答）。プルリクエストは、SSE のセッションの記録を、トランスポートが動いている間ずっと残すのではなく、接続が終わったときに消すようにしたとも説明しています | `main` では、SSE の接続が終わってもセッションの記録が残り、古い ID への POST が 202 で受け付けられ続ける構成です。別の主体への応答を、未知のセッションへの応答と状態コード・本文まで同じにすること（そのセッションが有るかどうかを応答から区別させないこと）と、終わったセッションを「無いもの」として扱うことを学ぶ題材です |
| アドバイザリは、セッション ID は乱数の UUID なので、悪用には別の経路（ログ、ネットワークの観測）で入手する必要があると説明しています | 演習スクリプトは、alice が受け取ったセッション ID を別の主体の要求にそのまま使います（別の経路で知った、という前提の再現）。ID の推測・総当たりは扱いません |
| アドバイザリは、ベアラートークン認証を有効にしていないサーバーには迂回されるクライアントごとの分離がもともと無く、このアドバイザリの対象外だとしています。そのうえで、組み込みの `BearerAuthBackend` 以外の独自の認証の仕組みを使う構成には、同等の確認を自分で行うよう求めています | 本教材の互換サーバーは、すべての要求（`/ready` を除く）にベアラートークンを求める自作のミドルウェアだけを持ちます。認証なしのセッションは扱いません |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`bash`、`python3`（3.10 以降。スクリプトは標準ライブラリだけを使います）
- **ポート変更**：環境変数 `LAB_PORT`（互換サーバー、既定 `27220`）と `LAB_AUTH_PORT`（模擬の認可サーバー、既定 `27221`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、alice が作ったセッションの ID を使って、別のクライアントの bob・同じ共有クライアントの bob・別の発行者の guest が、Streamable HTTP で alice のメモを読めること、DELETE で alice のセッションを終わらせられること、SSE で alice のセッションにメモを差し込めて返事が alice のストリームに届くことを確かめます。続けて、サーバーの検証器が `sub` と `iss` を捨てていること、リフレッシュ後のトークンから subject が消えること、SSE の接続を閉じた後も古いセッション ID が 202 で答えることを確かめます。

### 2. 4つの観点を修正する

1. **層1 両トランスポートでのセッションと主体の照合**：SSE と Streamable HTTP の両方で、セッションを作ったときの主体を記録し、以後の要求（SSE の POST、Streamable HTTP の POST と DELETE）の主体が記録と違えば、そのセッションで処理しないこと。同じ主体が取り直した別のトークンでは、従来どおり使えること。
2. **層2 主体の要素**：主体を client_id・issuer（`iss`）・subject（`sub`）の3つで表し、トークン検証器がイントロスペクションの `sub` と `iss` を捨てずに渡すこと。同じ共有クライアントの別の利用者や、別の発行者で同じ sub の値を持つ利用者を区別できること。
3. **層3 リフレッシュ時の subject の受け渡し**：認可コードからトークン、リフレッシュ後のトークンへ subject を運ぶこと。リフレッシュ後のトークンで本人が自分のセッションを続けられ、別の利用者のリフレッシュ後のトークンでは使えないこと。
4. **層4 応答の一様性とセッションの後始末**：別の主体の要求には、未知のセッションへの応答と同じ状態コード・本文（SSE は 404「Could not find session」、Streamable HTTP は 404 の JSON-RPC「Session not found」）で答えること。SSE の接続が終わったら、そのセッションの記録（主体の記録を含む）を消し、以後の要求を未知のセッションと同じ応答にすること。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

会員ページの差分（`.patch`）を当てて確かめる場合は、**当てる前に**この構成で `docker compose down -v` を実行してください。差分は Compose のプロジェクト名も変えるため、当てた後の `docker compose down -v` では、この構成で起動したコンテナが止まらず、続く起動がポートの重複で失敗します。当てた後に気づいた場合は、プロジェクト名を指定して止めます。

```bash
docker compose -p jusnity-mcp-session-principal-lab-main down -v
```

自分で修正した場合（プロジェクト名を変えていない場合）は、次のとおりです。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：alice が両トランスポートでセッションを作り、メモの保存と一覧ができること。alice が取り直した別のトークンでも、同じセッションを使い続けられること。SSE では返事が alice のストリームに届くこと。同じ共有クライアントの bob のトークンも有効で、bob が自分のセッションを使えること（bob をどこでも締め出す直し方は合格にしません）。
- **代表的な攻撃の遮断**：同じ共有クライアントを使う bob が、alice のセッション ID で Streamable HTTP のメモを読めないこと、SSE のセッションにメモを差し込めないこと（返事も alice のストリームに届かず、alice のメモも変わらないこと）。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層修正の差分は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

会員ページの差分（`.patch`）を当てた作業ツリーでは、上のコマンドは差分の構成だけを対象にします。この構成（`main`）のコンテナが残っていないかも、次のコマンドで止めて確かめてください。1行目は残っていなければ何もせず、2行目は何も表示されなければ残っていません。

```bash
docker compose -p jusnity-mcp-session-principal-lab-main down -v
docker container ls -aq --filter label=com.docker.compose.project=jusnity-mcp-session-principal-lab-main
```

## 関連リンク（Jusnity）

- 解説記事：[セッションの主体の照合の欠落｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/mcp-session-principal-lab-python-sdk/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
