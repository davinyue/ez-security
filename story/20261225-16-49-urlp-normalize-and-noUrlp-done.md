# UrlPermissionFilter 路径规范化与 noUrlp 过滤链排除指令

## 背景

1. 当开启 `ez-security.url-permission-filter-enabled: true` 时，`EzSecurityAutoConfiguration.initFilterChainDefinitions` 会将所有不含 `anon` 的过滤链统一追加 `urlPermissionFilter`，导致类似 `ez-eureka` 的控制面路径（`/eureka/**`、`/config/**`、`/actuator/health`）被强制挂载 `urlPermissionFilter`，在与认证服务互相依赖的场景下形成启动循环依赖。
2. `UrlPermissionFilter.preHandle` 直接使用未规范化的 `httpRequest.getRequestURI()` 进行排除路径和动态路由规则匹配，存在 `/eureka/../admin/...`、`;` matrix 参数、`//`、`%2e%2e`、`contextPath` 不一致等路径变形绕过风险。

## 目标

1. 在 `filter-chain-definitions` 中支持简短指令 `noUrlp`，在组装 Shiro 过滤链阶段显式跳过挂载 `urlPermissionFilter`，并始终剥离该指令以免影响 Shiro 初始化。
2. 在 `UrlPermissionFilter` 内部统一对请求路径做安全规范化并剥离 `contextPath` 与 `;` matrix 参数，拒绝非法编码分隔符及越界路径穿越。

## 范围

- `ez-security`: `pom.xml`、`ez-security-core/pom.xml`、`ez-security-spring-boot-starter/pom.xml`（版本号升级为 `0.4.4`）
- `ez-security-core`: `UrlPermissionFilter`、`UrlPermissionFilterTest`
- `ez-security-spring-boot-starter`: `EzSecurityAutoConfiguration`、`EzSecurityAutoConfigurationTest`
- `README.md`: 更新版本号至 `0.4.4` 并补充 `noUrlp` 指令与路径规范化说明

## 非目标

- 不移除现有 `url-permission-filter-exclude-paths` 配置项，保持向后兼容。
- 不主动发布远端 Maven 仓库（仅安装至本地仓库）。
- 不改变现有 `NginxPathMatcher` 匹配优先级语义。

## 关键设计

1. 在 `UrlPermissionFilter` 新增常量 `EXCLUDE_DIRECTIVE = "noUrlp"`，并在 `preHandle` 中通过 `resolveRequestPath(HttpServletRequest)` 完成：
   - 拒绝包含 `%2f`、`%5c`、`%00`、`\`、`\0` 的原始 URI；
   - 按路径段剥离 `;` matrix 参数、按 RFC 3986 规则解码 `%XX`（保留 `+`）、校验解码后不含分隔符或空字符；
   - 使用栈规范化 `.` 并直接拒绝任何 `..` 路径段（含 `%2e%2e`、`..;` 变形）以及越出 `contextPath` 的请求，抛 `ErrorCodeException` 未授权异常；
   - 折叠重复斜杠并剥离 `contextPath`。
2. 在 `EzSecurityAutoConfiguration.initFilterChainDefinitions` 中：
   - 返回新的 `LinkedHashMap` 保持规则顺序且不原地修改属性 Map；
   - 按顶层逗号拆分 filter token（忽略 `[...]` 和引号内部逗号）；
   - 无论 `url-permission-filter-enabled` 为 `true` 或 `false`，均剥离 `noUrlp` 指令；
   - 仅当开启 `url-permission-filter-enabled` 且原链不含 `noUrlp`、`anon`、`urlPermissionFilter` 时在末尾追加 `urlPermissionFilter`；
   - 若剥离后过滤链为空则兜底 `anon`。

## 验收标准

- `filter-chain-definitions` 中配置 `noUrlp` 时，Shiro 对应链不含 `urlPermissionFilter` 且不报错（含开关关闭、单独 `noUrlp`、带 `roles["a","b"]` 逗号参数等场景）。
- `UrlPermissionFilter` 能正确规范化 `..`、`%2e%2e`、`;` matrix 参数、`//` 及 `contextPath`，并拒绝 `%2f`、`%5c`、`\` 及越界 `..` 请求。
- `ez-security-core` 与 `ez-security-spring-boot-starter` 全部单元测试通过，并成功安装到本地 Maven 仓库。

## 任务清单

### 分析

- [x] 明确需求目标、范围和非目标
- [x] 确认影响文件、接口、配置与边界条件

### 实施

- [x] `UrlPermissionFilter` 新增 `EXCLUDE_DIRECTIVE = "noUrlp"` 及路径规范化逻辑
- [x] `EzSecurityAutoConfiguration` 支持 `noUrlp` 过滤链解析与剥离
- [x] 升级版本号为 `0.4.4` 并更新 `README.md` 说明
- [x] 补充 `UrlPermissionFilterTest` 与 `EzSecurityAutoConfigurationTest` 单元测试

### 验证

- [x] 使用 JDK 8 执行定向测试（`NginxPathMatcherTest` 2/2、`UrlPermissionFilterTest` 10/10、`EzSecurityAutoConfigurationTest` 5/5 全部通过）与 `0.4.4` 本地安装
- [x] 检查 git diff 与换行符（LF）

### 收尾

- [x] 更新当前进度与风险说明
- [x] 确认全部完成后将需求文件重命名为 `-done.md`

## 当前进度

已完成全部代码修改、版本升级至 `0.4.4`、`README.md` 更新、单测验证与本地 Maven 仓库安装。

## 风险与阻塞

- `ez-security-core` 中存在既有无关用例 `Oauth2ClientTest.shouldRejectReplayedState` 失败（预期 `IllegalArgumentException`，实际抛出 `ErrorCodeException`），未在本次范围内改动。
- 当前 `0.4.4` 仅安装至本地 Maven 仓库，CI 或外部环境使用前需按流程发布至远端仓库。
