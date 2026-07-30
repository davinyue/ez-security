package org.rdlinux.ezsecurity.oauth2.service.impl;

import lombok.Data;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.util.EntityUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.impl.WeChatMpOAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.profile.impl.WeChatMpOauthResource;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.http.ConnectPool;
import org.rdlinux.luava.http.HttpRequestSpec;
import org.rdlinux.luava.http.HttpRequestUtils;
import org.rdlinux.luava.json.JacksonUtils;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * 微信小程序 oauth2 service
 */
public class WeChatMpOauth2Service extends DefaultOauth2Service {
    public WeChatMpOauth2Service(String clientId, String clientSecret) {
        Assert.notNull(clientId, "clientId can not be null");
        Assert.notNull(clientSecret, "clientSecret can not be null");
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setProfileRequestScheme(ProfileRequestScheme.URL);
        this.setProfileExtractor(new WeChatMpOAuth2ProfileExtractor());
        this.setResourceUrl("https://api.weixin.qq.com/sns/jscode2session");
    }

    /**
     * 解密数据
     */
    public static String decrypt(String sessionKey, String encryptedData, String iv) {
        try {
            byte[] encryptData = Base64.decodeBase64(encryptedData);
            byte[] ivData = Base64.decodeBase64(iv);
            byte[] sessionKeyB = Base64.decodeBase64(sessionKey);
            Security.addProvider(new BouncyCastleProvider());
            AlgorithmParameterSpec ivSpec = new IvParameterSpec(ivData);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS7Padding", "BC");
            SecretKeySpec keySpec = new SecretKeySpec(sessionKeyB, "AES");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
            byte[] doFinal = cipher.doFinal(encryptData);
            return new String(doFinal);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public String getGrantType() {
        return "authorization_code";
    }

    @Override
    public OAuth2AccessToken getAccessToken(String code) {
        return new OAuth2AccessToken(code);
    }

    @Override
    public WeChatMpOauthResource getOauthResource(OAuth2AccessToken accessToken) {
        Map<String, Object> urlParam = new HashMap<>();
        urlParam.put("appid", this.getClientId());
        urlParam.put("secret", this.getClientSecret());
        urlParam.put("js_code", accessToken.getAccessToken());
        urlParam.put("grant_type", this.getGrantType());
        CloseableHttpResponse response = this.sendProfileRequest("GET", this.getResourceUrl(), urlParam, null, false);
        return (WeChatMpOauthResource) this.getProfileExtractor().extract(response);
    }

    /**
     * 应该缓存该接口的结果,一天可调用200次
     */
    public WeChatAccessToken getAccessToken() {
        HttpRequestUtils requestUtils = new HttpRequestUtils(new ConnectPool()
                .setSingleMaxActive(100).setAllMaxActive(200));
        Map<String, String> param = new HashMap<>(3);
        param.put("grant_type", "client_credential");
        param.put("appid", this.getClientId());
        param.put("secret", this.getClientSecret());
        CloseableHttpResponse request = requestUtils.execute(HttpRequestSpec.builder(HttpGet.METHOD_NAME,
                        "https://api.weixin.qq.com/cgi-bin/token")
                .query(param).build());
        String bodyString;
        try {
            bodyString = EntityUtils.toString(request.getEntity());
        } catch (IOException e) {
            throw new RuntimeException(e);
        } finally {
            try {
                request.close();
            } catch (IOException ignored) {
            }
        }
        WeChatAccessToken accessToken = JacksonUtils.conversion(bodyString, WeChatAccessToken.class);
        if (accessToken.getErrcode() != null && accessToken.getErrcode() != 0) {
            throw new ErrorCodeException(accessToken.getErrcode(), accessToken.getErrmsg());
        }
        return accessToken;
    }

    /**
     * 获取js api ticket
     *
     * @param accessToken 微信accessToken
     */
    public JsApiTicket getJsApiTicket(String accessToken) {
        Map<String, String> param = new HashMap<>(1);
        param.put("access_token", accessToken);
        param.put("type", "jsapi");
        CloseableHttpResponse request = this.httpRequestUtils.execute(HttpRequestSpec.builder(HttpGet.METHOD_NAME,
                        "https://api.weixin.qq.com/cgi-bin/ticket/getticket")
                .query(param).build());
        String bodyString;
        try {
            bodyString = EntityUtils.toString(request.getEntity());
        } catch (IOException e) {
            throw new RuntimeException(e);
        } finally {
            try {
                request.close();
            } catch (IOException ignored) {
            }
        }
        JsApiTicket jsApiTicket = JacksonUtils.conversion(bodyString, JsApiTicket.class);
        if (jsApiTicket.getErrcode() != null && jsApiTicket.getErrcode() != 0) {
            throw new ErrorCodeException(jsApiTicket.getErrcode(), jsApiTicket.getErrmsg());
        }
        return jsApiTicket;
    }

    /**
     * 获取js api签名
     */
    public JsApiSignature getJsApiSignature(String jsApiTicket, String url, boolean useSha1) {
        JsApiSignature signature = new JsApiSignature();
        signature.setNoncestr(DigestUtils.md5Hex(UUID.randomUUID().toString()).substring(8, 24));
        signature.setTimestamp(System.currentTimeMillis() / 1000);
        signature.setUrl(url);
        Map<String, String> params = new TreeMap<>();
        params.put("noncestr", signature.getNoncestr());
        params.put("jsapi_ticket", jsApiTicket);
        params.put("timestamp", signature.getTimestamp() + "");
        params.put("url", url);
        StringBuilder signatureStr = new StringBuilder();
        int loop = 0;
        for (String param : params.keySet()) {
            if (loop != 0) {
                signatureStr.append("&");
            }
            signatureStr.append(param).append("=").append(params.get(param));
            loop++;
        }
        if (useSha1) {
            signature.setSignature(DigestUtils.sha1Hex(signatureStr.toString()));
        } else {
            signature.setSignature(DigestUtils.md5Hex(signatureStr.toString()));
        }
        return signature;
    }

    @Data
    public static class WeChatAccessToken {
        /**
         * 错误码
         */
        private Integer errcode;
        /**
         * 错误信息
         */
        private String errmsg;
        /**
         * access_token,长度最大512
         */
        private String access_token;
        /**
         * 有效期,单位秒,目前为7200s两小时
         */
        private Integer expires_in;
    }

    @Data
    public static class JsApiTicket {
        /**
         * 错误码
         */
        private Integer errcode;
        /**
         * 错误信息
         */
        private String errmsg;
        /**
         * ticket,长度最大512
         */
        private String ticket;
        /**
         * 有效期,单位秒,目前为7200s两小时
         */
        private Integer expires_in;
    }

    @Data
    public static class JsApiSignature {
        /**
         * 随机值
         */
        private String noncestr;
        /**
         * 时间戳
         */
        private Long timestamp;
        /**
         * url
         */
        private String url;
        /**
         * 签名
         */
        private String signature;
    }
}
