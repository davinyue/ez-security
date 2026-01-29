# ez-security

ez-security 是一个基于 Apache Shiro 的现代安全框架，旨在为 Spring Boot 应用提供简单、灵活且强大的安全集成方案。它提供了 JWT
认证、OAuth2 支持、Nginx 风格的路径权限控制以及灵活的过滤器链管理。

## 核心模块

项目包含以下核心模块：

- **ez-security-core**: 核心库，包含认证、授权、过滤器、OAuth2 等实现。
- **ez-security-spring-boot-starter**: Spring Boot 自动配置模块，简化集成流程。

## 快速开始

### 1. 引入依赖

在你的 Spring Boot 项目的 `pom.xml` 中添加以下依赖：

```xml
<dependency>
    <artifactId>ez-security-spring-boot-starter</artifactId>
    <groupId>org.rdlinux</groupId>
    <version>0.3.6</version>
</dependency>
```

### 2. 实现配置 Advice

引入依赖后，**必须**创建一个配置类实现 `EzSecurityConfigurationAdvice` 接口。这个接口是框架集成的核心，用于自定义认证行为、Token
生成策略以及过滤器配置。

```java
package com.example.config;

import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.TokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.*;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.exception.handler.ShiroFilterExceptionHandler;
import org.rdlinux.ezsecurity.spring.boot.autoconfig.EzSecurityConfigurationAdvice;
import org.rdlinux.luava.servlet.HttpServletUtils;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Component
@Configuration
public class SecurityConfig implements EzSecurityConfigurationAdvice {

    // 1. 配置 Token 生成器 (可选，用于业务登录接口生成凭证)
    // 注意：TokenGenerator 并非框架必须，它通常与特定的 AuthClient 配合使用。
    // 例如：如果您使用的是 EzAuthJwtAuthClient (JWT认证)，则需要配置对应的 JwtTokenGenerator 来生成 Token 给前端。
    @Bean
    public TokenGenerator tokenGenerator() {
        // 传入 Private Key (需与 AuthClient 使用的 Public Key 配对)
        return new SignatureJwtTokenGenerator("your-private-key"); 
    }

    @Bean
    public EzJwtProfileCreator jwtProfileCreator() {
        // 传入 Public Key
        return new SignatureJwtProfileCreator("your-public-key");
    }

    // 2. 配置认证客户端 (定义如何获取角色和权限)
    @Bean
    public EzAuthJwtAuthClient userAuthClient() {
        // AuthConstant.USER_AUTH_TYPE = "u"
        return new EzAuthJwtAuthClient(AuthConstant.USER_AUTH_TYPE, "X-Token", this.jwtProfileCreator()) {
            @Override
            public Set<String> getRoles(SubjectProfile profile) {
                // TODO: 查询数据库返回用户角色
                return new HashSet<>(Collections.singletonList("user"));
            }

            @Override
            public Set<String> getPermissions(SubjectProfile profile) {
                // TODO: 查询数据库返回用户权限
                return new HashSet<>();
            }
        };
    }

    @Override
    public List<AuthClient> getClients(List<AuthClient> clients) {
        clients.add(this.userAuthClient());
        return clients;
    }

    // 3. 配置异常处理
    @Override
    public ShiroFilterExceptionHandler getShiroFilterExceptionHandler() {
        return (request, response, chain, exception) -> {
           // 自定义异常响应格式
           HttpServletUtils.responseJson(request, response, Ret.fail(exception.getMessage()));
        };
    }
}
```

## 配置属性详解

可以在 `application.yml` 或 `application.properties` 中配置 `ez-security` 的行为：

```yaml
ez-security:
  # 登录地址
  login-url: /api/login
  # 会话过期时间 (秒)，默认 2小时
  session-timeout: 7200
  # 用户授权信息缓存时间 (秒)，默认 120秒
  cache-timeout: 120
  # 是否启用 Redis 缓存 (用于分布式 Session)，默认 false
  enable-redis-cache: false
  # 自定义缓存前缀
  cache-prefix: "ez-sec:"
  # 是否启用 URL 权限拦截器 (高级路径匹配)
  enable-url-permission-filter: false
  # 默认认证类型 (当请求未指定认证类型时，默认使用的类型名，如 "u")
  default-auth-type: u
  # Filter Chain 定义 (路径 -> 过滤器名)
  filter-chain-definitions:
    /api/public/**: anon
```

## 核心过滤器

框架内置了多个强大的过滤器，您可以直接在 `Config` 中通过 `getBean` 获取使用：

| 过滤器名称                 | 类名                    | 描述                |
|:----------------------|:----------------------|:------------------|
| `corsFilter`          | `CorsFilter`          | 处理跨域请求 (CORS)     |
| `loginFilter`         | `LoginFilter`         | 处理登录请求            |
| `logoutFilter`        | `LogoutFilter`        | 处理登出请求            |
| `urlPermissionFilter` | `UrlPermissionFilter` | Nginx 风格的高级路径权限控制 |
| `redirectionFilter`   | `RedirectionFilter`   | 处理重定向逻辑           |

## 认证客户端 (AuthClient) 详解

`AuthClient` 是框架中负责执行具体认证逻辑的核心组件。ez-security 的设计理念是**支持多端多方式认证**，因此您可以在
`EzSecurityConfigurationAdvice` 中注册多个 `AuthClient`，它们会按顺序尝试认证请求。

### 内置客户端列表

框架内置了以下常用实现，可以直接开箱使用：

| 类名                            | 描述                                                                        | 适用场景                        |
|:------------------------------|:--------------------------------------------------------------------------|:----------------------------|
| **`EzAuthJwtAuthClient`**     | **(核心)** 专为 JWT 设计的认证客户端。支持从 Header、Cookie、URL 参数中提取 Token，并验证 JWT 签名/解密。 | 绝大多数 Web/App 应用的标准 JWT 认证。  |
| **`EzJwtAuthClient`**         | `EzAuthJwtAuthClient` 的简化版本，仅包含基础 JWT 逻辑。                                 | 不需要复杂 OAuth2 集成的纯 JWT 场景。   |
| **`HeaderParamCookieClient`** | **(通用)** 提供了从请求头、参数或 Cookie 中提取凭证的通用逻辑。                                   | 作为自定义客户端的父类使用，也可直接使用。       |
| **`HeaderClient`**            | 仅从 Http Header 中提取凭证。                                                     | 纯 Header 认证场景 (如 API Key)。  |
| **`CookieClient`**            | 仅从 Cookie 中提取凭证。                                                          | 纯 Cookie 认证场景 (如传统 Web 应用)。 |
| **`ParamClient`**             | 仅从 URL 参数中提取凭证。                                                           | 纯参数认证场景 (如一次性 Token)。       |
| **`EzAuthOauth2Client`**      | 集成了 EzAuth 服务的 OAuth2 客户端。                                                | 使用 EzAuth 作为统一认证中心的场景。      |

### 自定义认证支持

如果内置客户端无法满足需求（例如需要支持较旧的 Session 认证、特殊的硬件 Key 认证等），您可以通过实现 `AuthClient` 接口或继承
`HeaderParamCookieClient` 来扩展。

**扩展步骤：**

1. 定义自定义 Client (例如 `ApiKeyAuthClient`)。
2. 在配置类中注册：

```java
@Override
public List<AuthClient> getClients(List<AuthClient> clients) {
    // 1. 添加标准 JWT 认证
    clients.add(this.userAuthClient());
    
    // 2. 添加自定义 API Key 认证 (支持多种认证方式并存)
    clients.add(new ApiKeyAuthClient("api-key-auth"));
    
    return clients;
}
```

### AuthClient 匹配逻辑

系统在处理请求时，会通过 `ClientHolder` 按照以下优先级顺序确定当前请求使用的 `AuthClient`：

1. **按名称匹配**：遍历注册的所有 Client，检查请求是否携带了明确的认证类型标识 (如 URL 参数 `authType=u`)，且该 Client
   声明支持该类型。
2. **默认 Client 令牌匹配**：检查**默认 Client** 是否能识别当前请求的 Token (如 Header 或 Cookie 中存在对应 Token)。
3. **按令牌匹配**：遍历注册的所有 Client，检查是否有 Client 能识别当前请求的 Token。
4. **兜底**：如果以上均不匹配，强制使用**默认 Client**。

> **提示**：建议将最常用的认证方式配置为默认 Client (`default-auth-type`)，以减少遍历开销。

## 高级特性

### 1. Nginx 风格路径权限控制 (`UrlPermissionFilter`)

`UrlPermissionFilter` 允许你使用类似 Nginx 的规则来定义路径权限。这比传统的 AntPathMatcher 更强大且符合运维习惯。

**启用方式**：

1. 设置 `ez-security.enable-url-permission-filter: true`。
2. 实现 `PathPermissionProvider` 接口并注入 Bean。

**PathPermissionProvider** 需要返回包含匹配规则的 `PathPermissionDef`：

- **精确匹配 (`=`)**
- **前缀精确匹配 (`^~`)**
- **正则匹配 (`~`, `~*`)**
- **普通前缀匹配**

### 2. OAuth2 支持

`ez-security-core` 提供了完整的 OAuth2 客户端支持，开箱即用：

- **微信 (WeChat)**: 公众号、小程序、开放平台
- **QQ**: 互联登录
- **支付宝 (AliPay)**

你可以直接使用 `OAuth2AccessTokenExtractor` 和 `OAuth2ProfileExtractor` 来处理第三方登录流程。