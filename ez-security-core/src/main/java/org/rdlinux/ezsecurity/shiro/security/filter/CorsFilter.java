package org.rdlinux.ezsecurity.shiro.security.filter;

import org.apache.shiro.web.filter.PathMatchingFilter;
import org.apache.shiro.web.util.WebUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Shiro跨域请求过滤：不再执行其它拦截器，直接返回OK;
 * 如果是跨域请求，则在response的Headers中设置安全控制信息，否则axios不能正确检测。
 */
public class CorsFilter extends PathMatchingFilter {
    public static final String name = "cors";

    /**
     * 如果返回 true 则继续拦截器链；否则中断后续的拦截器链的执行直接返回
     */

    @Override
    protected boolean onPreHandle(ServletRequest request, ServletResponse response, Object mappedValue) throws Exception {

        HttpServletRequest httpRequest = WebUtils.toHttp(request);
        HttpServletResponse httpResponse = WebUtils.toHttp(response);
        String origin = httpRequest.getHeader("Origin");
        // 如果是跨域请求，在响应中设置安全Headers
        if (origin != null && !origin.isEmpty()) {
            //允许跨域的主机地址
            httpResponse.setHeader("Access-control-Allow-Origin", origin);
            //允许跨域的请求方法GET, POST, HEAD 等
            String allowMethod = httpRequest.getHeader("Access-Control-Request-Method");
            if (allowMethod == null || allowMethod.isEmpty()) {
                allowMethod = "*";
            }
            httpResponse.setHeader("Access-Control-Allow-Methods", allowMethod);
            //允许跨域的请求头
            String accessControlRequestHeaders = httpRequest.getHeader("access-control-request-headers");
            if (accessControlRequestHeaders == null || accessControlRequestHeaders.isEmpty()) {
                accessControlRequestHeaders = "*";
            }
            httpResponse.setHeader("Access-Control-Allow-Headers", accessControlRequestHeaders);
            if (mappedValue != null) {
                String[] acehArray = (String[]) mappedValue;
                //允许跨域时指定哪些响应头可以暴漏给前端
                httpResponse.setHeader("Access-Control-Expose-Headers", String.join(",", acehArray));
            }
            //是否允许携带cookie
            httpResponse.setHeader("Access-Control-Allow-Credentials", "true");
            //重新预检验跨域的缓存时间,单位秒
            httpResponse.setHeader("Access-Control-Max-Age", "3600");
        }
        // 如果是跨域的Options请求，不再执行其它拦截器，直接返回OK
        if (httpRequest.getMethod().equalsIgnoreCase("OPTIONS")) {
            httpResponse.setStatus(200);
            return false;
        }
        return super.preHandle(request, response);
    }
}
