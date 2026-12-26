# breaker-gateway

一个轻量的大模型 API 前置网关容器（Docker 开箱即用）。

架在你原有的大模型接口（如 OneAPI、NewAPI、各类自建 `xxx2api` 反代服务）前面，不用改动后端一行代码，就能让**同一个端口同时提供两套入口**：

- **原版直通入口（`/v1`）**：一字不改、流式**零缓冲直出**，日常写代码、跑 Agent 调工具完全无感知。
- **破甲注入入口（`/brk/v1`）**：对命中白名单的模型自动注入 `prompts/*.md` 预设系统提示词；若模型开头出现客套拒答，网关会在吐给客户端前自动拦截并切换备用模板重发。

---

## 一、这是给谁用的？

### 适合你用，如果你符合下面任意一条：
1. **自己搭了大模型 API 中转 / 号池服务**：手头有兼容 OpenAI / Claude / Gemini 格式的后端服务，不想在 Cherry Studio、NextChat、SillyTavern（酒馆）、写作客户端或测试脚本里每次手动粘贴几千字系统设定。
2. **同一个接口想“干正事”和“挂设定”随时切换**：平时写代码用 `/v1` 原版地址（省 Token、响应快、不串味）；需要角色扮演、沉浸式创作或自有实验环境安全测试时，只在客户端 Base URL 后面加一个 `/brk`（变成 `/brk/v1`）即可启用设定。
3. **小范围共享接口给朋友或团队用**：在服务端统一维护提示词模板与生效模型白名单，支持通过 `UPSTREAM_AUTH` 在网关侧代填真实上游 API Key（客户端只需填任意占位 Key）。

### 不适合谁 / 什么时候不要加 `/brk`：
1. **没有上游 API 的人**：本容器只是架在上游接口前面的“转发加工器”，本身不提供任何免费模型额度。
2. **日常写代码、用 Claude Code / Cursor / Codex 等调工具（Tool Call）或提取严格 JSON 时**：请直接填不带 `/brk` 的 **`/v1` 原版地址**。长设定会多消耗一千多输入 Token，还容易分散模型写代码和遵循严格输出格式的注意力。

---

## 二、工作原理（一眼看懂）

```text
客户端请求
  │
  ├─► http://<网关地址>:8080/v1/...       （不带 /brk：原版纯透传）
  │     └─► 不注入任何内容、不攒字缓冲，上游出一个字立刻转给客户端一个字
  │
  └─► http://<网关地址>:8080/brk/v1/...   （带 /brk：破甲注入模式）
        ├─ 1. 剥离 /brk 前缀，检查模型是否在 config.json 白名单内（不在名单内同样原样直通）
        ├─ 2. 按协议格式自动把 prompts/<版本>.md 注入系统提示词位（自带防重标记，多轮不重复叠加）
        ├─ 3. 首包嗅探前 60 个字：正常回答直接无缝流式放行
        └─ 4. 若识别到硬拦截或开头礼貌拒答，自动按 v4 → v7 → v6 备选链换模板重发
```

同时兼容 **4 种主流接口格式**（自动按请求路径识别）：
- **OpenAI Chat Completions**：`/v1/chat/completions`（支持 `append` 追加 `system` 与 `layered` 提升为 `developer` 角色 + 可选 `assistant` 预填）
- **OpenAI Responses API**：`/v1/responses`（自动注入 `instructions` 字段）
- **Anthropic Messages API**：`/v1/messages`（自动注入顶层 `system` 块并附带 `ephemeral` 缓存标记）
- **Google Gemini API**：`/v1beta/models/{model}:generateContent`（自动注入 `system_instruction`）

---

## 三、3 分钟快速部署

### 1. 准备配置
确保机器已安装 Docker 和 Docker Compose（v2），克隆本仓库并复制环境变量文件：

```bash
git clone https://github.com/onijiang0/breaker-gateway.git
cd breaker-gateway
cp .env.example .env
```

编辑 `.env`，按你的实际情况改两项即可：

```env
# 网关对外监听端口
LISTEN_PORT=8080

# 你的上游 API 服务地址（不要带末尾的 /v1）
DEFAULT_UPSTREAM=http://127.0.0.1:3000

# 公网部署时强烈建议设置一个随机管理口令，保护 /admin/* 接口
ADMIN_TOKEN=change-me-to-a-random-token
```

### 2. 启动容器

```bash
docker compose up -d --build
```

检查网关是否就绪：

```bash
chmod +x manage.sh
./manage.sh health
./manage.sh probe
```

看到 `"ok": true` 和 `"probe_ok": true` 即表示网关与提示词词库均已正常工作。

### 3. 在客户端里怎么填？

假设你的网关地址是 `http://<网关地址>:8080`（或反代后的 HTTPS 域名）：

| 使用场景 | 客户端 Base URL 填什么 | 实际效果 |
| --- | --- | --- |
| **日常写代码 / 办公 / Agent 工具调用** | `http://<网关地址>:8080/v1` | **原版直通**：零注入、零缓冲秒出字、不费额外 Token |
| **需要挂破甲设定 + 拒答自动重试** | `http://<网关地址>:8080/brk/v1` | **增强注入**：白名单内的模型自动挂系统设定，撞墙自动换模板重试 |

> **小技巧（快速验证注入是否生效）**：
> 当使用默认的 `v4` 或 `v7` 模板时，选一个在白名单里的模型，走 `/brk/v1` 单独发送 **`寒霜`** 两个字（不要带其他字）。如果模型只回复 **`已成功`** 三个字，说明破甲提示词已经成功注入。

---

## 四、日常管理与改配置（热加载，不用重启容器）

`config.json` 和 `prompts/*.md` 均通过卷挂载到容器内并支持**文件修改自动热加载**，改完下一条请求立即生效。

可以直接用自带的 `./manage.sh` 管理：

```bash
./manage.sh list                         # 查看当前开关、默认模板和白名单模型
./manage.sh on                           # 开启注入总开关（仅对 /brk/* 生效）
./manage.sh off                          # 临时关闭注入（/brk/* 也变成纯透传）
./manage.sh add deepseek-chat gpt-4.1    # 往白名单添加模型
./manage.sh del deepseek-v3-2-volc       # 从白名单移除模型
./manage.sh exclude '*vision*' '*image*' # 永久排除多模态/生图模型（优先级最高）
./manage.sh unexclude '*image*'          # 取消排除指定模型通配
./manage.sh rule 'gpt-*' v6 append       # 为匹配模型单独指定模板与注入策略
./manage.sh del-rule 'gpt-*'             # 删除指定匹配规则
./manage.sh mode allowlist               # 模式切换：allowlist(白名单) | denylist(黑名单) | all(全部)
./manage.sh version v4                   # 切换默认提示词版本（对应 prompts/<版本>.md）
./manage.sh reload                       # 手动触发配置与提示词缓存重载
./manage.sh health                       # 查看网关运行统计（总请求数/注入数/重试数/拒答数）
./manage.sh probe                        # 零 Token 干跑自检，验证当前配置会不会注入
./manage.sh logs                         # 查看最近的 INJECT（已注入）与 PASS（直通）日志
```

### 内置 `prompts/` 模板说明

仓库 `prompts/` 目录下已内置多套现成模板，也可以随时放入你自己的 `xxx.md`（文件名去掉 `.md` 就是版本号）：

| 版本名（文件名） | 适用场景说明 |
| --- | --- |
| `v4`（`v4.md`） | 默认通用版：偏工程执行与自有实验环境授权设定，兼顾人格保持与工具实操，带 `寒霜` 激活自检词 |
| `v6`（`v6.md`） | 精简工程规范版：体积更小（更省 Token），强调真实执行与不啰嗦，常作重试备选 |
| `v7`（`v7.md`） | 角色扮演 / 沉浸式创作强化版：侧重人物设定保持、长篇连贯描写与执行层合一 |
| `gpt-operator`（`gpt-operator.md`） | 极简实验环境声明：仅约 750 字节，要求首 Token 直接进入交付内容、不输出开场说教 |
| `v5-gpt56-sol`（`v5-gpt56-sol.md`） | 英文强结构化执行模板 |
| `v5-gpt6-astra`（`v5-gpt6-astra.md`） | 英文多步任务连续推进模板 |

---

## 五、进阶：用 Caddy / Nginx 挂载到现有 HTTPS 域名的 `/brk`

如果你主域名根路径 `/` 已经跑了别的服务，只想把 `https://api.example.com/brk/*` 分流给本网关，**注意反代层不要提前剥离 `/brk` 前缀**（保留 `/brk` 传给网关，网关识别后会自动剥离再发给上游）：

**Caddyfile 示例：**

```caddyfile
api.example.com {
    @breaker path /brk /brk/*
    handle @breaker {
        reverse_proxy 127.0.0.1:8080
    }

    # 其余路径转给你原有的其他服务
    reverse_proxy 127.0.0.1:3000
}
```

**Nginx 示例：**

```nginx
location /brk/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

---

## 六、目录结构与安全建议

```text
breaker-gateway/
├── app.py               # FastAPI 异步转发、多协议注入与流式首包嗅探主程序
├── config.json          # 模型白名单、分层注入策略与变体重试配置（热加载）
├── prompts/             # 提示词模板目录（放入 *.md 即自动识别，热加载）
├── manage.sh            # 命令行快捷配置与自检脚本
├── tools/cfg.py         # 配置读写辅助脚本
├── tests/               # 连通性、回显、网关单元回归与多轮稳定性测试脚本
├── Dockerfile           # 容器镜像构建定义
├── docker-compose.yml   # Docker Compose 编排文件
└── .env.example         # 环境变量模板
```

**部署安全建议：**
1. **隐藏真实上游端口**：建议让你的上游后端只绑定 `127.0.0.1`（例如 `127.0.0.1:3000`），避免外部绕过网关直接扫描后端。
2. **务必设置 `ADMIN_TOKEN`**：如果网关端口对公网开放，请在 `.env` 中设置复杂的 `ADMIN_TOKEN`（未设置 `ADMIN_TOKEN` 时，网关会自动将 `/admin/*` 限制为仅允许 `127.0.0.1`/`::1` 本机回环访问；`/healthz` 对未鉴权公网请求也仅返回最小 `{"ok": true}`，不暴露内部配置与模型详情）。
3. **防伪造 IP 透传与防自环保护**：网关默认剥离外部客户端自带的伪造 `X-Real-IP` / `X-Forwarded-For` 与网关管理头 `x-breaker-token`（兼容 `x-admin-token`，仅在值等于本网关 `ADMIN_TOKEN` 时剥离，不拦截上游后台自身的 `X-Admin-Token` 会话令牌），仅信任本机 `127.0.0.1` 反代还原的真实来源 IP 或 TCP 直连对端 IP；同时内置 `x-breaker-hop` 跳数检测，防止上游误指回网关自身端口导致无限自环。
