# 协作资料外发核验台

跨部门交接资料前，值班人需要知道什么配置获准、合成采集是否显示传给正确端点、有哪些字段不该出现，以及修订后是否补齐了真实复核。这个工具把签名观察当作独立证据，结合冻结的授权目录与发版配置生成审查。它只读本机 JSON 文件，样本使用保留的 `.test` 域名。业务工作区为一个本地 SQLite 文件。

## 运行与验收

使用 Node.js 22.23.4 和 npm 10.9.9。没有第三方依赖。

- `npm test` 检查输入合同、签名和传输证据、恢复承继、复核及发版、账本恢复和 CLI。
- `npm run build` 检查源文件语法。
- `npm run acceptance` 用合成授权、两条路线和签名观察运行拟发布、发现违规、补测、收到迟到证据、重新审查、正式批准及历史复核。
- `npm run acceptance:resume` 用合成连接证据实办两次候选审查：第一次同时给出确实继续、暂待补证、无权承继三类恢复并拒绝批准；补进缺失的原连接证据与新信任条件下的完整握手后，第二次审查清空阻塞、正式批准，并通过重启查询与 `verify-package` 重建核对。
- `node operator/main.js --help` 显示 CLI 操作。

## 授权目录与观察资料

授权目录 JSON 包含 `version: 1`、`workspace`、`fields`、`routes` 和 `collectors`。字段字典的成员为 `name` 和 `class`，类别为 `public`、`case` 或 `restricted`。路线包含 `id`、`sender`、`recipient`、`target`、`pin`、`classes`、`mandatory` 和 `scenarios`。端点形如 `{"origin":"https://review.test","path":"/intake"}`，指纹为 64 个十六进制字符。场景采用 `routine`、`retry`、`large`。每个采集方带 `id`、Ed25519 公钥 `key`（SPKI DER 的 base64url）、有权报告的 `routes` 和毫秒时间区间 `from`、`until`。

策略文件包含 `version: 1`、`id` 和 `rules`。每条规则包含 `route`、`target`、`pin`、`method`、`minTls`、`mutual`、`fields` 和 `enabled`。授权要求 TLS 1.3、确认服务端认定身份及客户端认证，并且只允许向所登记的实际接收端披露获准的字段。路线需要以各场景的明确、合规接收证明通过。没有跟随跳转的单次请求可以作为成功样本。已阻断或超时的合成尝试只表明发生过什么。

采集工具可调用 `evidence/signed.js` 的 `signBatch(document, privateKey)` 生成包。资料形状可查看 `operator/example.js` 的合成例子。证据仅记录字段名称、已观测协议标志与合成端点，输入契约拒绝额外属性。采集端签名用于归责及作用域约束，值班台依本人有权信任的采集端数据作决定。节点时钟、目录分发及私钥保存由使用方管理。

## TLS 会话恢复的认证承继

外发线路在下一次请求时恢复此前建立的 TLS 会话，采集端因此没有新的完整对端认证材料。只核对本次目标地址会为无法证明原连接资格的传输背书；要求每条恢复都出示新证书摘要又会把依据充分的恢复样本一律判缺证。本台把**合成连接证据**组成可核验谱系，由 `evidence/resume.js` 定义签名恢复包、`gate/resume.js` 做承继裁定、`ledger/resumes.js` 负责收录与重建。

恢复包使用签名域 `case-transfer.resumption-evidence.v1`，文档形状为 `version`、`id`、`registry`、`collector`、`policy`、`issuedAt`、`records`。每条记录含 `id`、`route`、`scenario`、`session`（TLS 会话句柄）、`resumedAt`、`original`、`request`、`outbound`：

- `original` 以 `{batch, exchange}` 指向已收录的首轮完整连接签名观察；原连接的跳点携带完整证书摘要 `pin` 与 `peerVerified`、`clientVerified`、TLS 版本。
- `request` 是恢复请求行（目标端点与方法）；`outbound` 是实际外发，恢复通道只记录协议版本，不再携带证书摘要和对端认证标志。
- 裁定要求四者对在**同一条正确的线路**上：原连接所属路线与终点、恢复请求目标、实际外发目标都等于授权路线的登记接收端；方法一致，字段不越类、不超出规则配置，被接受时含全部必填字段。
- 是否可承继还取决于**期间适用的接收方与双方认证条件**：裁定以本次候选策略规则（审查内）或查询显式指定的已登记策略（历史查询）核对原连接的指纹、双向认证与 TLS 版本。信任安排变更（例如登记指纹换代）生效后，原连接指纹与现行规则 `pin` 不一致会给出 `inherited-trust-superseded`：旧连接存在也不能证明当前业务已核验，必须在新条件下补做完整认证。

查询区分三种状态（API 为 `api.resumeQuery`，CLI 为 `resume`）：

| `status` | 中文标记 | 判定含义 |
| --- | --- | --- |
| `continuing` | 确实继续 | 谱系完整、四线对齐、原认证仍被适用条件承认，且实际外发合规 |
| `awaiting-evidence` | 暂待补证 | 恢复记录本身已签名收录，但所指原连接证据尚未进入工作区或引用不可解析；补进后重新查询/审查即可再裁 |
| `no-inheritance` | 无权承继 | 原证据存在但线路不对齐、原连接自身资格不足，或新条件已不再承认旧认证；该恢复不得被背书，需补新的完整验证记录 |

办理与账本约定：

1. `resume-import --input FILE` 收录恢复证据包，批次与记录标识具备幂等和冲突整体回滚语义，准入写入 `resume-admitted` 账本事件并纳入 `verify` 投影。
2. `review` 报告新增 `resumptions`（`active`/`candidate` 两侧逐条裁定与计数，每条路线另附 `resumptions`）。候选侧存在 `awaiting-evidence` 的路线进入 `blockers`；`no-inheritance` 作为该样本的明确否定永久保留在冻结报告中、不计为合规样本。路线是否可发版仍由各场景的完整核验决定——补进的新完整握手与原证据会在第二次审查中改变结论。
3. 冻结审查按其 `reviewedAt` 重建：审查之后才到达的原连接证据对该次冻结裁定不可见，第一次审查的“暂待补证”不会被改写；新证据进入下一次 `review`。
4. `resume --input '{"from":<ms>,"through":<ms>,"policy":"<policy-digest>"}'` 按指定政策代际查询历史恢复。同一条历史恢复在旧政策下可判“确实继续”，在新政策下可判“无权承继”；历史查询是只读的，不能拿既往有效恢复直接批准新策略，批准仍只接受当前无阻塞的 `review` 摘要。
5. `export` 包携带 `resumePackets` 与谱系所需的 `extraPolicies`；`verify-package` 在另一目录独立校验恢复签名并重建裁定，摘要与原审查一致。

`operator/resume-example.js` 提供两轮审查的合成 cast（heritage 路线已换到新指纹 `c`、其旧政策代际仍登记 `a`；accessibility 路线保持旧阶段指纹 `b`），`operator/resume-acceptance.js` 把上述流程实办为带断言的可运行验收，`tests/resume.test.js` 覆盖合同、裁定规则、端到端两轮审查与 CLI。

## 办理流程

1. `init` 建立工作区，输入授权目录及基准策略。用 `stage` 锁定候选策略的指纹，`preview` 查规则差异和静态问题。
2. `import` 接收签名观察。批次和观测标识有幂等范围，出现重复身份的不同内容时拒绝整个事务。用 `observations` 查收录情况。TLS 会话恢复的合成连接证据用 `resume-import` 收录，再用 `resume` 按窗口与政策代际查询确实继续、暂待补证、无权承继三态。
3. `review` 输入 `from`、`through`，均为 UTC 毫秒。范围按观测开始时点左闭右开选取，候选观察至少要在该候选登记之后。按场景列出确认、违规和缺证，晚到且落在同窗口的观察会改变重新审查的结果；报告同时给出恢复谱系的逐条承继裁定，缺原证据的恢复会阻塞候选，补证后重审即可再裁。
4. `approve` 输入 `review`、`expectedActive` 和 `operator`。这一步核对当前候选、原基准和同一窗口下的现有观察，只有当报告仍有效且无阻塞时才推进基准。此操作仅在本地登记已批准策略。
5. `report`、`explain` 和 `compare` 还原过去的报告、看具体路线和复测范围。使用 `export` 导出审查原件，用独立取得的 `registry`、`review` 两个摘要在另一目录执行 `verify-package`。包包含对应签名观察的全部成员，适用于已获准看这些合成材料的完整审查方。`journal` 可分页查登记事件，`verify` 可附上独立保存的账本末端摘要核对。
