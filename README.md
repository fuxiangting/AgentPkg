<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-blue" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License" />
  <img src="https://img.shields.io/badge/Status-Alpha-orange" alt="Alpha" />
</p>

<h1 align="center">AgentPkg</h1>

<h3 align="center">Agent 能力的 npm + Docker Registry</h3>

---

AgentPkg 是一个框架无关的 Agent 能力治理层。它提供能力打包、加密签名、注册中心、运行时执行约束、审计追踪和策略控制——让任何框架的 Agent（LangChain、CrewAI、AutoGen 或自研）都能安全地声明、共享和治理自己的能力。

## 为什么需要 AgentPkg？

| 问题 | AgentPkg 方案 |
|------|--------------|
| Agent 没有标准方式声明自己的能力 | **Capability Spec** — 结构化 YAML 声明工具、钩子、约束和数据分类 |
| 无法验证能力包的来源 | **ed25519 签名** — 每个包都可签名和验签 |
| 没有 Agent 能力的共享注册中心 | **本地注册中心** — SQLite 存储，内容寻址，支持全文搜索 |
| Agent 运行时没有任何护栏 | **运行时执行器** — 默认拒绝、滑动窗口限流、审批门控 |
| 没有 Agent 行为的审计追踪 | **审计总线** — 结构化事件日志，支持 OTLP 导出 |
| 没有能力部署的策略控制 | **策略引擎** — 7 条内置规则 + 准入控制 + 金丝雀发布 |
| MCP 服务器和 A2A Agent 是割裂的 | **适配器** — MCP 安全扫描打包、A2A Agent Card 导入 |

## 架构

```
┌─────────────────────────────────────────────────────────────┐
│                        AgentPkg                             │
├─────────┬──────────┬───────────┬──────────┬────────────────┤
│  Spec   │ Builder  │ Registry  │ Enforcer │   Audit Bus    │
│ (YAML)  │(打包/签名)│(SQLite)   │(运行时)  │  (OTLP/sqlite) │
├─────────┴──────────┴───────────┴──────────┴────────────────┤
│                     Policy Engine                           │
│            (7 条内置规则 + 准入控制)                          │
├─────────────────────────┬───────────────────────────────────┤
│     MCP 适配器           │        A2A 适配器                 │
│  (扫描 → 打包)           │   (Agent Card → 能力包)           │
├─────────────────────────┴───────────────────────────────────┤
│                    CLI (Click+Rich)                         │
│                    SDK (Python)                             │
└─────────────────────────────────────────────────────────────┘
```

## 快速开始

```bash
# 安装
pip install agentpkg[all]

# 创建能力包
agentpkg init deploy-to-production --template full

# 编辑声明文件
vim deploy-to-production/capability-spec.yaml

# 构建 + 代码检查
agentpkg build deploy-to-production/
agentpkg lint deploy-to-production/capability-spec.yaml

# 生成签名密钥并签名
agentpkg keygen --output ./keys
agentpkg sign deploy-to-production-0.1.0.tar.gz --key ./keys/signing-key.pem

# 发布到本地注册中心
agentpkg publish deploy-to-production-0.1.0.tar.gz

# 在另一台机器安装
agentpkg install deploy-to-production

# 带执行约束运行
agentpkg run deploy-to-production --spec deploy-to-production/capability-spec.yaml

# 查看审计记录
agentpkg audit deploy-to-production
```

## SDK 使用

```python
from agentpkg.sdk import AgentPkgClient, EnforcerSession

client = AgentPkgClient()

# 构建和签名
client.init("my-capability", template="tool")
bundle = client.build("./my-capability")
key, ver_key = client.generate_keypair()
client.sign(bundle, key)

# 运行时执行约束
with EnforcerSession(client, "my-capability", spec_path="./spec.yaml") as session:
    decision = session.call_tool("deploy", {"target": "prod"})
    if decision.allowed:
        # 放行，执行操作
        pass
    else:
        print(f"拒绝: {decision.reason}")
```

## 能力声明格式

`capability-spec.yaml` 声明能力的全部信息：

```yaml
apiVersion: v1
kind: Capability
metadata:
  name: deploy-to-production
  version: 1.0.0
  description: "带审批门控的生产部署"
  author: your-team
  license: MIT
  tags: [deployment, production]

declares:
  tools:
    - name: deploy
      description: "部署到生产环境"
      riskLevel: critical        # 低/中/高/关键
      requiresApproval: true     # 需要人工审批
      destructive: false
      rateLimit:
        maxCalls: 5
        windowMinutes: 60
  hooks:
    - name: pre-deploy-check
      trigger: before_tool_call  # 工具调用前触发
      selector: 'tool.name == "deploy"'
      action: validate
      priority: 100
  promptFragments:
    - name: deployment-context
      description: 当前部署状态的上下文
      inject: system_prompt
  memoryHooks:
    - event: tool_success
      operation: encode          # 写入记忆
    - event: tool_failure
      operation: consolidate     # 合并分析

constraints:
  deniedTools: [delete-database, drop-table]
  networkAccess: restricted      # none/restricted/full
  fileSystemAccess: read-only    # none/read-only/read-write
  envVarAccess: [DEPLOY_TOKEN, DEPLOY_ENV]
  maxExecutionTime: 600

dataClassification:
  inputs:
    - type: deployment-status
      sensitivity: confidential  # public/internal/confidential/restricted
  outputs:
    - type: deployment-status
      sensitivity: confidential

audit:
  logLevel: detailed             # minimal/standard/detailed
  retentionDays: 90
  exportTo: [audit-logger, siem]

lifecycle:
  autoEnable: false
  defaultPriority: 80
  canary:
    enabled: true
    rolloutPercent: 10
  rollbackOnFailure: true
```

## 8 条代码检查规则

| 规则 | 级别 | 检查内容 |
|------|------|---------|
| auto-enable-high-risk | 警告 | 高风险工具设置了 autoEnable=true |
| destructive-without-approval | 错误 | 破坏性工具没有设置 requiresApproval |
| empty-capability | 警告 | 未声明任何工具、钩子或提示片段 |
| undeclared-denied-tool | 警告 | deniedTools 引用了未声明的工具 |
| priority-too-high | 警告 | 钩子优先级超过 80 |
| network-full-no-audit | 错误 | 完全网络访问但未开启审计 |
| fs-write-no-audit | 错误 | 读写文件系统但未开启审计 |
| critical-rate-limit-wide | 警告 | 关键工具限流过宽（超过60次/小时） |

## 信任级别

| 级别 | 要求 | 运行时行为 |
|------|------|-----------|
| unsigned | 无签名 | fail-closed 模式下直接拒绝 |
| signed | 有效 ed25519 签名 | 标准约束执行 |
| verified | 签名 + CA 证书 | 提升信任，放宽限制 |
| audited | verified + 审计记录 | 完整权限，合规就绪 |

## MCP 与 A2A 集成

```bash
# 扫描 MCP 服务器配置的安全问题
agentpkg mcp-scan ./mcp-config.json

# 将 A2A Agent Card 导入为能力包
agentpkg a2a-import ./agent-card.json -o ./capabilities
```

```python
# SDK 方式
client = AgentPkgClient()
result = client.scan_mcp(MCPConfig(servers=[...]))
bundle = client.package_mcp(config, name="my-mcp-server")
```

## 项目结构

```
AgentPkg/
├── src/agentpkg/
│   ├── spec/          # 能力声明模型、校验、版本迁移
│   ├── builder/       # 打包、归档、ed25519签名
│   ├── registry/      # SQLite本地注册中心（FTS5全文搜索）
│   ├── enforcer/      # 运行时约束执行 + 限流 + 沙箱
│   ├── audit/         # 事件总线（OTLP导出）
│   ├── policy/        # 策略引擎 + 准入控制 + 金丝雀
│   ├── adapters/
│   │   ├── mcp/       # MCP 安全扫描 + 打包器
│   │   └── a2a/       # A2A Agent Card 导入器
│   ├── cli/           # Click + Rich 命令行
│   └── sdk/           # Python SDK
├── tests/             # 单元测试 + 集成测试
├── examples/          # 示例能力包
├── docs/              # 架构文档
├── pyproject.toml
└── README.md
```

## 相关项目

| 项目 | 定位 | 组成 |
|------|------|------|
| **[harness-skills](https://github.com/fuxiangting/harness-skills)** | 约束工程技能集 | 5 个 Skill：规划→检查→沙箱→委托→学习 |
| **[cogmem-skills](https://github.com/fuxiangting/cogmem-skills)** | 认知记忆技能集 | 5 个 Skill：编码→召回→巩固→遗忘→反思 |
| **AgentPkg** | 能力治理基础设施 | 9 个模块：声明→打包→签名→注册→执行→审计→策略→MCP→A2A |

三者关系：harness-skills 定义"约束怎么写"，cogmem-skills 定义"记忆怎么用"，AgentPkg 提供"能力怎么管"——从声明到运行时执行的全链路治理。

## 核心设计决策

### 为什么是框架无关的？

LangChain、CrewAI、AutoGen 各有自己的能力声明方式，但都缺乏统一的治理层。AgentPkg 不替代任何框架，而是在框架之上提供"能力护照"：不管你的 Agent 用什么框架，它的能力都有一份标准化的声明、签名和运行时约束。

### 为什么用 SQLite 而不是远程服务？

本地优先原则：开发者在笔记本上就能完整使用 AgentPkg 的所有功能，不依赖任何远程服务。未来可以通过 `RemoteStorage` 适配器对接 S3 或私有注册中心。

### 为什么默认 fail-closed？

Agent 在生产环境中可能产生不可逆操作。fail-closed 模式下，未声明的工具直接拒绝，未签名的能力不允许加载，确保默认安全。开发者可以通过配置切换到 fail-open 模式。

## 开发

```bash
git clone https://github.com/fuxiangting/AgentPkg.git
cd AgentPkg
pip install -e ".[dev]"
pytest
```

## 许可证

MIT License — 详见 [LICENSE](LICENSE)。
