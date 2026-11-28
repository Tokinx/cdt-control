# CDT Control

轻量级、低内存占用的多云流量监控与实例自动化管理面板，支持 **阿里云 CDT + ECS** 与 **Google Cloud (GCP) Compute Engine + Cloud Monitoring**（Go 单二进制 + 内嵌静态前端 + SQLite）。

## 功能特性

- **极低资源占用**：Go 单二进制 + 内嵌前端 + SQLite，Alpine 镜像仅约 10 MB，容器内实测常驻内存 < 15 MB，可直接限制 `mem_limit: 64m`。
- **多云账号管理（阿里云 & GCP）**：
  - 在独立的「账号管理」页面维护阿里云 AccessKey 或 GCP Service Account JSON 凭证，支持连通性测试与一键发现可用实例，未获取到时支持手动录入。
  - 阿里云按账号统计 CDT 境内/境外月度流量；GCP 按项目统计月度出站流量（基于美国太平洋时间自然月），并在添加/更新账号或实例后立即执行一次巡检。
- **流量监控与自动熔断**：
  - 阿里云：自动区分境内（`cn-*` 排除 `cn-hongkong`、`cn-taiwan`）与境外流量，支持超限自动关机熔断。
  - GCP：支持「同地域共享池（`region`）」与「单实例出站（`instance`）」两种流量口径，自动识别网络层（`STANDARD` / `PREMIUM`）并支持超限关机熔断。
- **定时控制与手动防护**：
  - 支持跨零点定时开关机窗口（如 `08:00–00:00`、`22:00–06:00`）。
  - 支持「自动开关机 / 仅超限关机 / 仅监控流量」三种策略模式；阿里云默认采用 `StopCharging`（节省停机）计费模式（可按实例切换为 `KeepCharging`）。
  - 针对实例缺失或过渡态（`Starting` / `Stopping` / `Repairing`）自动跳过指令，防止无效 API 调用刷屏。
- **简洁双页交互**：
  - 「实例管理」与「账号管理」拆分为独立页面并用表格展示，新增/编辑操作与通知调度设置均在弹窗完成；实例详情页内嵌实时巡检心跳与持久化审计日志。
- **通知推送**：支持 Bark 与通用 Webhook（飞书、钉钉、自定义接口），支持按事件订阅。
- **安全鉴权**：账号密码通过容器环境变量配置，内置防爆破限流、HttpOnly Cookie 会话及 SQLite AES-GCM 凭证加密存储。

## GCP 接入准备

### 1. 创建 Service Account 并下载 JSON 密钥

所需最小 IAM 权限：
- `Compute Instance Admin (v1)`（`roles/compute.instanceAdmin.v1`）：用于拉取可用区与实例列表并执行启停操作。
- `Monitoring Viewer`（`roles/monitoring.viewer`）：用于查询 `compute.googleapis.com/instance/network/sent_bytes_count` 月度出站流量。

推荐直接在 **Google Cloud Console** 右上角打开 **Cloud Shell**（确认已选中目标项目，或先执行 `gcloud config set project <你的项目ID>`），粘贴运行以下脚本。脚本会自动启用所需 API、创建服务账号并绑定最小权限、放行项目级密钥创建限制，随后生成并自动触发浏览器下载 `gcp-sa-key.json`：

```bash
PROJECT_ID=$(gcloud config get-value project)
SA_NAME="cdt-panel"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

# 1. 启用 API
gcloud services enable compute.googleapis.com monitoring.googleapis.com orgpolicy.googleapis.com --project="${PROJECT_ID}"

# 2. 创建服务账号（已存在则跳过）并等待 IAM 同步
gcloud iam service-accounts create "${SA_NAME}" --display-name="CDT Control Panel" --project="${PROJECT_ID}" 2>/dev/null || true
sleep 10

# 3. 绑定最小权限角色
gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${SA_EMAIL}" --role="roles/compute.instanceAdmin.v1" >/dev/null
gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${SA_EMAIL}" --role="roles/monitoring.viewer" >/dev/null

# 4. 放行当前项目的密钥创建限制（兼容新旧两条约束）
for POLICY in iam.disableServiceAccountKeyCreation iam.managed.disableServiceAccountKeyCreation; do
  gcloud org-policies set-policy /dev/stdin <<EOF 2>/dev/null || true
name: projects/${PROJECT_ID}/policies/${POLICY}
spec:
  rules:
  - enforce: false
EOF
done

# 5. 等待策略生效后生成 JSON 并直接下载（避免 cat 复制折行）
for i in $(seq 12); do
  if gcloud iam service-accounts keys create ./gcp-sa-key.json --iam-account="${SA_EMAIL}" 2>/dev/null; then
    cloudshell download ./gcp-sa-key.json
    echo "完成！请使用下载的 gcp-sa-key.json 在面板中点击「导入 JSON 文件」。"
    break
  fi
  echo "等待策略生效，15秒后重试 ($i/12)..."
  sleep 15
done
```

下载完成后，在面板「账号管理」页面新增账号，云厂商选择 **Google Cloud**，点击「导入 JSON 文件」选择 `gcp-sa-key.json` 即可完成导入。

### 2. 中国内地服务器部署代理说明

GCP 客户端默认读取标准环境变量 `HTTPS_PROXY` / `HTTP_PROXY`（以及 `NO_PROXY`）。若部署在无法直连 `oauth2.googleapis.com`、`compute.googleapis.com`、`monitoring.googleapis.com` 的中国内地环境，请在 `.env` 或 `docker-compose.yml` 中配置 `HTTPS_PROXY`（如 `HTTPS_PROXY=http://127.0.0.1:7890`）。

## 快速部署（Docker Compose）

1. 复制环境变量模板并修改密码：

```bash
cp .env.example .env
# 编辑 .env 中的 PANEL_PASSWORD
```

2. 启动容器（使用 GitHub Container Registry 预构建多架构镜像，或添加 `--build` 本地构建）：

```bash
docker compose up -d
# 若需从本地源码构建：
docker compose up -d --build
```

3. 浏览器访问 `http://<服务器IP>:8080`，使用配置的 `PANEL_USERNAME` / `PANEL_PASSWORD` 登录。

## 环境变量说明

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PANEL_USERNAME` | `admin` | 面板登录用户名 |
| `PANEL_PASSWORD` | 无（未填时生成随机密码输出到日志） | 面板登录密码 |
| `PANEL_PASSWORD_HASH` | 无 | 可选 bcrypt 哈希密码（优先级高于 `PANEL_PASSWORD`） |
| `SESSION_SECRET` | 自动生成 | 会话签名与凭证加密主密钥（自动保存于 `/app/data/.session_secret`） |
| `PORT` | `8080` | Web 服务监听端口 |
| `TZ` | `Asia/Shanghai` | 容器时区（决定定时开关机时间） |
| `DATA_DIR` | `/app/data` | SQLite 数据库持久化目录 |
| `CHECK_INTERVAL` | `60` | 默认巡检间隔（秒） |
| `COOKIE_SECURE` | `false` | 启用 HTTPS 反代时建议设为 `true` |

## 本地开发运行

```bash
PANEL_USERNAME=admin PANEL_PASSWORD=devpass go run .
```

## 测试

```bash
go test ./...
```
