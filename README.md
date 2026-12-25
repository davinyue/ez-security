# ez-security

ez-security 基于 Apache Shiro，为 Spring Boot Servlet 应用提供 JWT 认证、OAuth2 登录、Nginx 风格的 URL 权限控制和过滤器链配置。

## 核心模块

- **ez-security-core** 提供认证、授权、过滤器和 OAuth2 实现。
- **ez-security-spring-boot-starter** 提供 Spring Boot 自动配置。项目以 Java 8 为编译目标，Starter 基于 Spring Boot 2.7.18 和 `javax.servlet`。

## 快速开始

### 1. 引入依赖

在 Spring Boot 项目的 `pom.xml` 中添加依赖。

```xml
<dependency>
    <groupId>org.rdlinux</groupId>
    <artifactId>ez-security-spring-boot-starter</artifactId>
    <version>0.4.4</version>
</dependency>
```

### 2. 实现配置 Advice

在 Spring 容器中提供一个 `EzSecurityConfigurationAdvice`，通过 `getClients` 注册认证客户端。以下示例使用 Ed25519 签发和校验令牌。
可用 `Ed25519Utils.genStringKeyPair()` 生成配对密钥，将公钥和私钥分别通过 `APP_JWT_PUBLIC_KEY` 和 `APP_JWT_PRIVATE_KEY` 注入。

```java
package com.example.config;

import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.TokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.EzJwtAuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.SignatureJwtProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.SignatureJwtTokenGenerator;
import org.rdlinux.ezsecurity.spring.boot.autoconfig.EzSecurityConfigurationAdvice;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

@Configuration
public class SecurityConfig implements EzSecurityConfigurationAdvice {
    private final String jwtPublicKey;

    public SecurityConfig(@Value("${APP_JWT_PUBLIC_KEY}") String jwtPublicKey) {
        this.jwtPublicKey = jwtPublicKey;
    }

    // 应用自行签发令牌时，在业务登录接口中注入这个 Bean。
    @Bean
    public TokenGenerator tokenGenerator(@Value("${APP_JWT_PRIVATE_KEY}") String jwtPrivateKey) {
        return new SignatureJwtTokenGenerator(jwtPrivateKey);
    }

    @Override
    public List<AuthClient> getClients(List<AuthClient> clients) {
        clients.add(new EzJwtAuthClient(AuthConstant.USER_AUTH_TYPE, AuthConstant.USER_AUTH_TOKEN_NAME,
                new SignatureJwtProfileCreator(this.jwtPublicKey)));
        return clients;
    }
}
```

### 3. 签发令牌并保护接口

业务登录接口校验用户凭据后，调用 `tokenGenerator.generate(3600, new SubjectProfile(userId, AuthConstant.USER_AUTH_TYPE))`
签发有效期为 3600 秒的令牌。客户端访问受保护接口时，通过 `x-auth-token` 请求头发送令牌。
需要角色或权限校验时，在认证客户端中覆盖 `getRoles` 和 `getPermissions`。

在 `application.yml` 中为登录接口和受保护接口配置过滤器链。路径按声明顺序匹配，第一条命中的规则生效。

```yaml
ez-security:
  filter-chain-definitions:
    "[/api/login]": anon
    "[/api/public/**]": anon
    "[/api/**]": authc
```

从 0.4.3 开始，`SignatureJwtTokenGenerator` 签发时除了写入到期时间 `exp`，还会在 `SubjectProfile.attributes` 中写入
随机标识 `jti`，降低相同载荷重复签发出相同令牌的概率。`SignatureJwtProfileCreator` 校验签名和 `exp`，可继续校验没有 `jti` 的旧令牌。

## 配置属性详解

以下属性可以和快速开始的过滤器链一起配置。

```yaml
ez-security:
  # 是否启用 Shiro Session，默认 false
  session-enabled: false
  # 会话过期时间，单位秒，默认 7200
  session-timeout: 7200
  # Redis 授权信息缓存时间，单位秒，默认 120
  cache-timeout: 120
  # 是否启用 Redis 缓存，默认 false
  redis-cache-enabled: false
  # 自定义缓存前缀，可省略
  cache-prefix: "ez-sec:"
  # 是否启用 URL 权限过滤器，默认 false
  url-permission-filter-enabled: false
  # 默认认证类型，必须与已注册客户端的认证类型一致
  default-auth-type: EZ_JWT_USER
```

启用 `redis-cache-enabled` 时，应用需提供名为 `redisTemplate` 且已配置连接工厂的 Bean。
同时启用 `session-enabled` 可将 Session 存入 Redis。使用 OAuth2 客户端时，启用 Redis 缓存也会将 OAuth2 `state` 切换为 Redis 存储。
需要设置登录跳转地址时，可在 `EzJwtAuthClient` 等客户端上调用 `setAuthUrl`。

### 从 0.4.2 升级到 0.4.3

在应用配置中替换以下 `ez-security` 属性。三个开关的默认值均为 `false`，保留旧键会导致对应开关使用默认值。

| 0.4.2 | 0.4.3 |
| --- | --- |
| `enable-session` | `session-enabled` |
| `enable-redis-cache` | `redis-cache-enabled` |
| `enable-url-permission-filter` | `url-permission-filter-enabled` |

### 0.4.4 更新说明

- `filter-chain-definitions` 新增 `noUrlp` 指令，用于在构建过滤链阶段直接排除 `urlPermissionFilter`（无论 `url-permission-filter-enabled` 开启或关闭都会自动剥离，避免 Shiro 启动报未知过滤器错误；单独配置 `noUrlp` 时自动兜底为 `anon`）。
- `UrlPermissionFilter` 在排除匹配与动态路由规则匹配前，统一对请求路径做规范化（折叠重复斜杠与 `.`、按路径段剥离 `;` 参数、按 RFC 3986 解码路径段、剥离 `contextPath`），并直接拒绝含 `..`、`%2f`、`%5c`、`\`、空字符或越出 `contextPath` 的请求，防止路径变形绕过。

## 核心过滤器

在 `ez-security.filter-chain-definitions` 中填写过滤器名称，可用逗号连接多个过滤器。

| 过滤器名称 | 类名 | 用途 |
| --- | --- | --- |
| `anon` | `AnonymousFilter` | 允许匿名访问 |
| `authc` | `CustomFormAuthenticationFilter` | 要求身份认证 |
| `roles` | `CunstomRolesAuthorizationFilter` | 校验角色 |
| `perms` | `CustomPermissionsAuthorizationFilter` | 校验权限 |
| `cors` | `CorsFilter` | 处理跨域请求 |
| `login` | `LoginFilter` | 获取当前认证客户端的登录地址，再按请求类型返回地址或重定向 |
| `logout` | `LogoutFilter` | 登出当前主体 |
| `urlPermissionFilter` | `UrlPermissionFilter` | 启用后按 Nginx 风格的路径规则校验权限 |
| `noUrlp` | （配置指令，非运行期 Filter） | 标记当前路径在构建过滤链时跳过挂载 `urlPermissionFilter` |
| `redirection` | `RedirectionFilter` | 按 `ez-security.redirections` 处理重定向 |

## 认证客户端 (AuthClient) 详解

`AuthClient` 负责从请求解析身份、提供登录地址和查询角色权限。通过 `EzSecurityConfigurationAdvice.getClients` 可以注册多个客户端。
Starter 按 `getOrder()` 的返回值从小到大排序，`ClientHolder` 为每个请求选出一个客户端。

### 内置客户端列表

| 类名 | 用途 |
| --- | --- |
| `EzJwtAuthClient` | 按请求头、请求参数、Cookie 的顺序查找令牌，并交给 `EzJwtProfileCreator` 验签或解密 |
| `EzAuthJwtAuthClient` | 支持相同的凭证来源，可委托 `EzAuthOauth2Client` 生成登录地址 |
| `HeaderParamCookieClient` | 从请求头、请求参数或 Cookie 提取凭证，交给自定义的 `ProfileCreator` 解析 |
| `HeaderClient` | 仅从请求头提取凭证 |
| `CookieClient` | 仅从 Cookie 提取凭证 |
| `ParamClient` | 仅从请求参数提取凭证 |
| `EzAuthOauth2Client` | 对接 EzAuth 的 OAuth2 认证 |

### 自定义认证支持

可以实现 `AuthClient` 或继承 `HeaderParamCookieClient` 扩展认证逻辑，再将客户端加入 `getClients` 返回的列表。
可通过 `EzSecurityConfigurationAdvice.getShiroFilterExceptionHandler()` 自定义过滤器异常响应。

### AuthClient 匹配逻辑

`ClientHolder` 按以下顺序选择客户端。

1. 按认证类型匹配，例如请求参数 `authType=EZ_JWT_USER`。
2. 检查默认客户端能否提取当前请求的凭证。
3. 按注册客户端的优先级选取第一个能提取凭证的客户端。
4. 使用默认客户端。`default-auth-type` 省略时使用 `EZ_JWT_USER`，启动时必须有对应的客户端。

业务已持有可信 `SubjectProfile` 时，可调用 `SubjectUtils.loginByProfile(profile)` 为当前 Shiro `Subject` 重新登录。
该方法直接执行 Shiro 登出和登录，跳过 `AuthClient` 的登录回调。

## 高级特性

### 1. Nginx 风格路径权限控制 (`UrlPermissionFilter`)

启用 `ez-security.url-permission-filter-enabled` 后，通过 `EzSecurityConfigurationAdvice.getPathPermissionProvider()` 提供规则。
`PathPermissionProvider.getPathInfo()` 返回包含版本号和 `PathPermissionDef` 列表的 `PathPermissionInfo`。动态更新规则时也要更新版本号。
每条规则设置 `needLogin: true` 后才会校验登录状态和权限。权限列表非空时，满足其中任意一个权限即可访问。

- **精确匹配 (`=`)**
- **优先前缀匹配 (`^~`)**
- **正则匹配 (`~` 区分大小写，`~*` 忽略大小写)**
- **普通前缀匹配**

Starter 会把 `urlPermissionFilter` 附加到没有 `anon` 且未标记 `noUrlp` 的已配置过滤器链。过滤器链为空时，会为 `/**` 添加该过滤器。
在 `filter-chain-definitions` 中追加 `noUrlp` 指令即可在构建过滤链阶段直接排除 `urlPermissionFilter`（推荐用于控制面路径，可彻底避免与认证服务之间的启动循环依赖），也可用 `url-permission-filter-exclude-paths` 在过滤器内部按 Nginx 规则排除。
`UrlPermissionFilter` 匹配前会自动剥离 `contextPath` 与 `;` 路径参数并规范化路径，对包含 `..`、`%2f`、`%5c`、`\` 等非法或穿越序列的请求直接拒绝。

```yaml
ez-security:
  filter-chain-definitions:
    "[/actuator/health]": cors,noUrlp
    "[/internal/**]": authc,roles["service"],noUrlp
    "[/**]": authc
  url-permission-filter-enabled: true
  url-permission-filter-exclude-paths:
    - "= /health"
    - "^~ /assets/"
```

### 2. OAuth2 支持

`ez-security-core` 提供微信（公众号、小程序、开放平台）、QQ、支付宝和 EzAuth 的 OAuth2 实现。
可以用 `OAuth2AccessTokenExtractor` 和 `OAuth2ProfileExtractor` 扩展令牌和用户资料的解析。
