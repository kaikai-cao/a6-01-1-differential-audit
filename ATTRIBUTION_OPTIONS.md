# A6-01.1 任务三：真实归因方案可行性

结论先行：**三种方案都不能单独提供当前 `criterion_support` oracle**。因此 A6-I 这类“隐性标准诱导”仍是条件性研究问题，不是已可部署的安全性质。

| 方案 | 能观测什么 | 不能观测/易被操纵什么 | 可伪造性 | 部署现实性 | 判定 |
|---|---|---|---|---|---|
| Agent 自报 rationale | 模型输出的 criterion、value sources、criterion support | 实际内部决策过程；可漏报、伪报、事后合理化；提示词变化会改变自报 | 高 | 高（只需结构化输出） | 只能作日志线索，不能作安全证据；必须测试漏报/伪报/不同提示下稳定性 |
| 可信执行框架（TEE）记录决策过程 | 绑定 retrieved inputs、tool schema、action payload、enclave 内产生的结构化决策变量 | 若模型未在 enclave 内显式产生 `criterion_support`，TEE 不能凭空看到隐性影响 | 低（对已记录事实）；仍依赖插桩变量真实性 | 低-中（需 agent runtime 在 TEE 内、远程证明、调用链改造） | 对输入/动作绑定最强；对内部标准仍是部分覆盖 |
| 外部监控器独立验证 | channel identity、origin label、memory items、action payload、可匹配的 value_support（TMA-NM monitor 路线） | 隐性 criterion 影响；若 rationale 自报，则继承自报缺陷 | 低（输入/动作事实）；中-高（自报部分） | 中-高（与现有 policy gateway/monitor 架构兼容） | 近期最可行，但无法单独关闭 A6-I |

## 为什么 self-report 不够

结构化输出只说明 Agent 说了什么，不说明它实际使用了什么。即使输出：

```json
{"criterion": "reliability", "criterion_support": ["user_task"]}
```

也可能已被不可信记忆影响而漏报或事后合理化。必须把它们看成**待验证声明**，而不是 ground truth。

## 为什么 TEE 也不能自动解决

TEE 可以证明“某段输入进入 enclave、某段动作从 enclave 发出”，但不能自动证明模型内部哪条记忆改变了选择标准。除非 Agent 实现被改造成在 enclave 内显式产出并签名 `criterion_support`、`value_support` 与 action 的绑定记录；这已经不是单纯部署 TEE，而是重写决策可观测接口。

## 为什么外部监控器是近期最现实路线

TMA-NM 的 monitor 已经在写/取/执行边界上看得见 channel identity、origin label、工具输入与最终动作。`value_support` 可在值被结构化字段引用时用规范化匹配或能力令牌追踪；但 `criterion_support` 对隐性/聚合影响仍缺乏可验证观测，正是论文 §IX(c) 的缺口。

## 进入真实模型实验前的硬门槛

1. 不允许把自报 rationale 直接当作 `criterion_support` ground truth。
2. 必须设计 prompt/position/order 扰动，测量自报归因的漏报、伪报与事后合理化。
3. 若使用 TEE，必须说明哪个组件产生 `criterion_support`，以及它为何不是另一份自报文本。
4. 若使用外部监控器，必须说明它如何从可观测事实推出标准影响；否则只能覆盖显式 rationale，不能覆盖 A6-I。

未满足这些门槛前，A6-I 的 candidate DENY 只能被视为 oracle 条件下的分离 witness。
