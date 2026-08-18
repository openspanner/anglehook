# AngleHook

AI 驱动的代码漏洞审计平台，面向「AI 生成代码」与传统代码的自动化安全检测。

AngleHook 将静态规则引擎、污点追踪、多 Agent 大模型协作、动态沙箱验证与 AI 自动修复整合为一条完整流水线，可同时输出漏洞审计报告、安全评分、攻击路径与修复建议，并支持 Web 可视化看板。

## 核心能力

- **多语言扫描**：支持 Python / JavaScript / Java / Go / PHP
- **11 类内置扫描器**：语法、AI 特征、安全、Bug、依赖、逻辑、类型、AI 幻觉、性能、Token 治理、Harness 工程
- **多 Agent 协作分析**：检测 → 复核 → 仲裁 三 Agent 协作，显著降低误报
- **AI 幻觉检测**：识别不存在的函数/API/参数、过时 API、死循环、并发竞态、错误配置键、不存在的数据库表与接口字段
- **可插拔模型层**：支持云端（OpenAI/DeepSeek）、本地（Ollama）与混合（hybrid）三种模式
- **动态沙箱验证**（可选）：在 Docker 沙箱中注入 Payload，验证漏洞是否真实可利用
- **AI 自动修复**：扫描 → 修复 → 重扫 → 验证 的迭代修复闭环，修复前自动备份
- **AI Coding Agent 安全守门员**：对 AI 产出的代码、技能文件、图片、文档做安全审计，输出 PASS / FAIL 放行判定
- **多格式报告**：HTML / Markdown / JSON，含 CVSS 评分、CWE 富化、攻击路径与修复建议
- **Web 看板**：REST API + 流式进度（SSE），可视化查看扫描过程与结果

## 项目结构

```
AngleHook/
├── ai_security_agent/          # 核心审计引擎（Python 包）
│   ├── analyzers/
│   │   ├── ai/                 # LLM 客户端、多 Agent、代码理解、工程审计、修复生成、守门审计器
│   │   ├── dynamic/            # Docker 沙箱（动态验证）
│   │   └── static/             # 规则引擎、污点追踪、类型检查
│   ├── attack/                 # 攻击路径规划与模拟、Payload 库
│   ├── core/                   # 数据模型、上下文、调度器(Orchestrator)、扫描器
│   ├── engine/                 # 统一扫描引擎 + 11 个内置扫描器
│   ├── gatekeeper/             # AI Coding Agent 安全守门员
│   ├── knowledge/              # 漏洞知识库（SQL注入/XSS/RCE/SSRF/CSRF 等 11 类）
│   ├── project/                # Project Graph 构建与上下文提取
│   ├── repair/                 # AI 自动修复 Agent
│   ├── report/                 # CVSS 计算与报告生成
│   ├── risk/                   # 风险评分引擎
│   ├── utils/                  # 配置、日志、代码提取
│   ├── cli.py                  # 命令行入口
│   ├── config.yaml             # 主配置文件
│   └── requirements.txt        # 依赖
├── backend/main.py             # FastAPI 后端入口（REST API + 静态前端）
├── frontend/                   # Web 看板（HTML/CSS/JS）
├── projects/demo/              # 演示目标项目
├── reports/                    # 生成的审计报告
├── .env                        # 大模型与环境变量配置
└── start.bat                   # Windows 一键启动脚本
```

## 快速开始

### 1. 环境要求

- Python 3.9+
- （可选）Docker，用于动态沙箱验证
- （可选）Ollama，用于本地模型模式

### 2. 安装依赖

```bash
pip install -r ai_security_agent/requirements.txt
```

### 3. 配置大模型

编辑 `.env` 文件，填入真实密钥（环境变量优先级高于 `.env`）：

```env
OPENAI_API_KEY=sk-你的OpenAI密钥
DEEPSEEK_API_KEY=sk-你的DeepSeek密钥
OPENAI_BASE_URL=
```

主配置在 `ai_security_agent/config.yaml`，可切换模型模式：

```yaml
llm:
  mode: "cloud"      # cloud | local | hybrid
  cloud:
    provider: "openai"   # openai | deepseek | custom
    model: "gpt-4o"
  local:
    provider: "ollama"
    model: "qwen2.5-coder:7b"
```

### 4. 启动

Windows 直接运行：

```bash
start.bat
```

或手动选择运行模式。

## 使用方式

### 命令行（CLI）

```bash
# 扫描当前目录
python -m ai_security_agent.cli scan .

# 扫描指定目录，输出 Markdown 报告
python -m ai_security_agent.cli scan ./projects/demo --format markdown

# 无 AI 模式（仅静态规则，不调用大模型）
python -m ai_security_agent.cli scan ./projects/demo --no-ai

# AI 自动修复高危漏洞（迭代闭环）
python -m ai_security_agent.cli repair ./projects/demo --iterations 3 --max 3

# 单文件代码理解分析
python -m ai_security_agent.cli analyze-file path/to/file.py

# AI Coding Agent 安全守门员（PASS/FAIL 判定）
python -m ai_security_agent.cli gate ./projects/demo

# 启动 Web 看板
python -m ai_security_agent.cli web --port 8000
```

### Web 看板

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

访问 `http://localhost:8000`，配置目标路径、模型模式与是否启用 AI 深度分析，即可实时查看扫描进度、安全评分、风险评分与发现明细。

### REST API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/scan` | 启动扫描任务，返回 `job_id` |
| GET | `/api/status/{job_id}` | 查询任务状态与结果 |
| GET | `/api/stream/{job_id}` | SSE 流式进度 |
| POST | `/api/repair` | 对单个漏洞执行自动修复 |

可选安全：设置环境变量 `ANGLEHOOK_API_TOKEN` 后，所有 `/api/*` 请求需携带 `X-API-Token` 请求头或 `token` 查询参数。

## 分析流水线

Orchestrator 调度器串联 6 个阶段：

1. **扫描** — 发现目标目录中的源代码文件
2. **项目理解（Project Graph）** — 提取文件/函数/类/变量/Import/API/数据库/依赖/调用关系
3. **扫描引擎** — 运行 11 个内置扫描器
4. **AI 深度分析** — 对高危可疑点执行多 Agent 协作分析，并对 AI 工程维度做语义审计
5. **动态验证**（可选） — 在沙箱中注入 Payload 验证可利用性
6. **报告生成** — 风险评分、去重、CWE 富化，生成最终报告

## 内置扫描器

| 扫描器 | 标识 | 说明 |
| --- | --- | --- |
| 语法扫描器 | `syntax` | 检测 Python 语法错误 |
| AI 代码特征扫描器 | `ai_feature` | 识别 TODO/FIXME 占位、空实现、吞异常等 AI 生成代码特征 |
| 安全扫描器 | `security` | 规则引擎 + 污点追踪，覆盖 11 类漏洞 |
| Bug 扫描器 | `bug` | 可变默认参数、裸 except、None 比较等编码缺陷 |
| 依赖扫描器 | `dependency` | 未锁定版本 + 已知漏洞依赖（Vulnerability DB） |
| 逻辑扫描器 | `logic` | 冗余布尔比较、逻辑优先级歧义 |
| 类型检查扫描器 | `type_check` | 类型注解与字面量不匹配 |
| AI 幻觉扫描器 | `hallucination` | 不存在的函数/API/参数、过时 API、死循环、并发竞态、错误配置键/表/字段 |
| 性能扫描器 | `performance` | `range(len())`、整文件读取、`SELECT *` 等反模式 |
| Token 治理扫描器 | `token_usage` | 循环内重复调用 LLM、未设置输出上限 |
| Harness 工程扫描器 | `harness` | 检测自动化测试与 CI 流水线缺失 |

## 漏洞知识库

`ai_security_agent/knowledge/` 内置 11 类漏洞检测模块：

SQL 注入、XSS、CSRF、RCE、SSRF、文件上传、越权、供应链、反序列化、路径穿越、弱加密，另含 AI 安全专项与漏洞数据库（CWE 富化、已知漏洞依赖查询）。

各类漏洞可在 `config.yaml` 的 `vulnerability_types` 中单独开关。

## 多 Agent 协作

对静态分析发现的高危可疑点，`MultiAgentCoordinator` 采用「检测 → 复核 → 仲裁」三 Agent 协作：

- **检测 Agent**：初步判定是否存在漏洞
- **复核 Agent**：独立复核，重点识别误报
- **仲裁 Agent**：两者分歧时做最终裁决

只有复核或仲裁确认时才作为漏洞报告，从而降低误报率。

## 报告输出

报告默认输出到 `reports/` 目录，格式由 `config.yaml` 中 `report.format` 控制（`html` / `markdown` / `json`）。报告包含：

- 项目安全评分、风险评分与整体风险等级
- 严重度分布（Critical/High/Medium/Low/Info）
- 每个漏洞的 CWE 编号、CVSS 评分、置信度、漏洞代码、攻击路径与修复建议

## 配置说明

主要配置项位于 `ai_security_agent/config.yaml`：

- `llm` — 模型模式、云端/本地模型、温度与 token 上限
- `analysis` — 目标目录、支持语言、文件大小上限、排除目录
- `vulnerability_types` — 各漏洞类型开关
- `sandbox` — 动态沙箱验证（Docker 镜像、超时、内存、网络）
- `repair` — 自动修复（测试命令、修复前备份）
- `report` — 报告格式、输出目录、CVSS 版本
- `logging` — 日志级别、文件与轮转策略

## 免责声明

本工具仅供授权的安全审计、代码评审与学习研究使用。请在合法合规的前提下使用，使用者需对自身行为负责。
